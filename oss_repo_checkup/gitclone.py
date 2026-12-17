"""安全克隆封装：只读克隆公开仓库到「本地缓存」做静态分析，**永不执行仓库里的任何代码**。

设计要点（均有测试，见 tests/test_gitclone.py）：
- 只克隆 https://github.com/{owner}/{repo}.git（主机在 hosts.GIT_HOSTS 白名单内）；owner/repo 经严格正则校验，杜绝参数注入；
- 默认只做 **bare 克隆**（没有工作区，因此没有 checkout，也就没有 post-checkout 钩子、smudge/clean 过滤器、符号链接落地等攻击面）；
  文件内容通过 git cat-file / ls-tree 以字节形式读取，从不落盘成可执行文件；
- git 以全新环境运行：不继承环境变量与全局/系统配置（GIT_CONFIG_GLOBAL/SYSTEM=/dev/null，HOME 指向空目录），
  并强制 core.hooksPath=/dev/null、core.fsmonitor=false、filter.lfs.*=空、submodule.recurse=false、协议白名单 https、
  GIT_LFS_SKIP_SMUDGE=1、GIT_TERMINAL_PROMPT=0、空模板目录；
- 大小：先用 API 的 size 预检（超限直接不克隆），克隆中用目录占用（等价 du）轮询，并设 RLIMIT_FSIZE 作为硬上限，结束后再检一次；
- 时间：超时则杀死整个进程组；
- 失败/超限/超时一律删除半成品；克隆只写在 <cache>/clones/ 下，缓存只留本地（cache/ 已在 .gitignore），不入库、不发布。
"""
import os
import re
import resource
import shutil
import signal
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass

from .hosts import GIT_HOSTS

MAX_BYTES = 500 * 1024 * 1024
DEFAULT_TIMEOUT_S = 600
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")

_FSCK_RELAXED = ("badTimezone", "badDate", "badDateOverflow", "zeroPaddedDate", "missingEmail", "badEmail", "missingSpaceBeforeEmail", "missingSpaceBeforeDate",
                 "missingNameBeforeEmail", "badName", "multipleAuthors", "zeroPaddedFilemode")

# 所有 git 调用都带的硬化配置
HARDENING = [
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.symlinks=false",
    "core.protectNTFS=true",
    "core.protectHFS=true",
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.clean=",
    "filter.lfs.required=false",
    "submodule.recurse=false",
    "fetch.recurseSubmodules=false",
    "transfer.fsckObjects=true",
    # 只放宽“历史提交头格式”类检查：老仓库里大量合法历史提交有畸形时区/日期/邮箱（例如 psf/requests），严格 fsck 会让整个克隆失败。
    # 与路径/子模块/符号链接安全相关的检查（gitmodules*、hasDotgit、symlink 等）保持默认的严格。
    *[f"fetch.fsck.{k}=ignore" for k in _FSCK_RELAXED],  # 注意：git fetch/clone 只认 fetch.fsck.*，不认 fsck.*
    "credential.helper=",
    "advice.detachedHead=false",
    "protocol.allow=never",
]


@dataclass
class CloneResult:
    status: str  # ok | cached | skipped_oversize | oversize | timeout | failed | invalid
    path: str | None
    size_bytes: int | None
    seconds: float
    reason: str | None = None
    head: str | None = None

    @property
    def usable(self):
        return self.status in ("ok", "cached")

    def unknown_reason(self):
        """对应报告里「无法判断」的原因文案。"""
        return None if self.usable else f"未克隆（{self.status}）：{self.reason}"


def valid_name(x):
    return bool(isinstance(x, str) and _NAME_RE.match(x) and ".." not in x)


def clones_root(cache_dir):
    root = os.path.join(os.path.abspath(cache_dir), "clones")  # 必须是绝对路径：git 在临时目录里运行，相对路径会把克隆写到临时目录
    os.makedirs(root, mode=0o700, exist_ok=True)
    return root


def dir_size(path):
    """目录磁盘占用（等价 du -s，按块计）。"""
    total = 0
    for dp, dn, fn in os.walk(path):
        for n in dn + fn:
            try:
                total += os.lstat(os.path.join(dp, n)).st_blocks * 512
            except OSError:
                continue
    return total


def resolve_git(git_bin=None):
    g = git_bin or shutil.which("git")
    if not g or not os.path.isabs(g) or not os.access(g, os.X_OK):
        raise FileNotFoundError("找不到 git 可执行文件")
    return g


def safe_env(home, protocol="https"):
    """全新环境：不继承调用者的环境变量（避免 GIT_CONFIG_*、GIT_EXEC_PATH、GIT_SSH_COMMAND 等注入）。"""
    return {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "HOME": home,
        "XDG_CONFIG_HOME": home,
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "GIT_ALLOW_PROTOCOL": protocol,
        "GIT_PROTOCOL_FROM_USER": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",   # 部分克隆缺失的对象不得在读取时悄悄联网补取
    }


def _cfg_args(protocol, extra=()):
    cfg = list(HARDENING) + [f"protocol.{protocol}.allow=always"] + list(extra)
    out = []
    for c in cfg:
        out += ["-c", c]
    return out


def _limits(max_bytes):
    def f():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if max_bytes:
            resource.setrlimit(resource.RLIMIT_FSIZE, (max_bytes, max_bytes))
    return f


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _clean_msg(text, n=240):
    t = re.sub(r"\s+", " ", text or "").strip()
    return t[-n:] if t else ""


# 部分克隆过滤器白名单：tree:0 = 只要提交对象（不下载目录树和文件内容），足够读提交历史（块 D）；blob:none = 提交+目录树，不含文件内容
FILTERS = {"tree:0": "tree0", "blob:none": "blobnone"}


def _clone(url, dest, *, protocol="https", max_bytes=MAX_BYTES, timeout_s=DEFAULT_TIMEOUT_S, depth=None, git_bin=None, poll_s=0.2, filter=None):
    """内部实现：把 url 克隆（bare）到 dest。protocol 只在测试里改成 file；公开入口 safe_clone 恒为 https。"""
    t0 = time.time()
    git = resolve_git(git_bin)
    with tempfile.TemporaryDirectory(prefix="orc-git-") as home:
        empty_tpl = os.path.join(home, "empty-template")
        os.makedirs(empty_tpl)
        err_path = os.path.join(home, "stderr.txt")
        # 实测（git 2.47）：带 --filter 的克隆不认 fetch.fsck.* 的放宽项，老仓库里畸形时区的历史提交会让严格 fsck 失败（psf/requests）。
        # tree:0 只下载提交对象，没有目录树/文件，fsck 保护的“路径/子模块/符号链接”类风险无从谈起（且永不检出），所以此模式关闭 fsckObjects；其余模式保持开启。
        extra = ["transfer.fsckObjects=false"] if filter == "tree:0" else []
        cmd = [git, *_cfg_args(protocol, extra), "clone", "--bare", "--single-branch", "--no-tags", f"--template={empty_tpl}"]
        if depth:
            cmd += ["--depth", str(int(depth))]
        if filter:
            if filter not in FILTERS:
                raise ValueError(f"不允许的过滤器 {filter!r}")
            cmd += [f"--filter={filter}"]
        cmd += ["--", url, dest]
        with open(err_path, "wb") as ef:
            proc = subprocess.Popen(cmd, cwd=home, env=safe_env(home, protocol), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=ef, start_new_session=True, preexec_fn=_limits(max_bytes))
            status, reason = None, None
            while proc.poll() is None:
                if time.time() - t0 > timeout_s:
                    _kill_group(proc)
                    status, reason = "timeout", f"超过时间上限 {timeout_s} 秒，已终止"
                    break
                if os.path.exists(dest) and dir_size(dest) > max_bytes:
                    _kill_group(proc)
                    status, reason = "oversize", f"克隆中占用超过上限 {max_bytes // 2**20} MB，已终止"
                    break
                time.sleep(poll_s)
        rc = proc.returncode
        if status is None and rc != 0:
            if rc == -signal.SIGXFSZ:
                status, reason = "oversize", f"单文件写入超过上限 {max_bytes // 2**20} MB（RLIMIT_FSIZE），已终止"
            else:
                with open(err_path, "rb") as ef:
                    msg = _clean_msg(ef.read().decode("utf-8", "replace"))
                if "fsck" in msg.lower() or "badtree" in msg.lower():
                    status, reason = "failed", f"对象校验（fsck）失败，已拒绝：{msg}"
                elif "too large" in msg.lower() or "invalid index-pack output" in msg.lower():  # 子进程 index-pack 被 SIGXFSZ 终止的典型表现
                    status, reason = "oversize", f"写入被硬上限 {max_bytes // 2**20} MB 中断（RLIMIT_FSIZE），按超限处理"
                else:
                    status, reason = "failed", f"git 退出码 {rc}：{msg}"
    size = dir_size(dest) if os.path.exists(dest) else None
    if status is None and (size is None or not os.path.isdir(dest)):
        status, reason = "failed", "git 未产生克隆目录"
    if status is None and size is not None and size > max_bytes:
        status, reason = "oversize", f"克隆后占用 {size // 2**20} MB，超过上限 {max_bytes // 2**20} MB"
    if status is not None:
        shutil.rmtree(dest, ignore_errors=True)
        return CloneResult(status, None, size, time.time() - t0, reason)
    return CloneResult("ok", dest, size, time.time() - t0)


def safe_clone(owner, repo, cache_dir, *, api_size_kb=None, max_bytes=MAX_BYTES, timeout_s=DEFAULT_TIMEOUT_S, depth=None, refresh=False, git_bin=None,
               filter=None, max_age_s=None):
    """克隆 https://github.com/{owner}/{repo}.git 到 <cache>/clones/{owner}__{repo}[.<过滤器>].git（bare，只读使用）。
    filter 见 FILTERS（部分克隆；此时 API 的整库 size 预检不适用，大小仍受 max_bytes 的轮询与硬上限约束）。
    max_age_s：缓存克隆超过该年龄则重新克隆。"""
    t0 = time.time()
    if not (valid_name(owner) and valid_name(repo)):
        return CloneResult("invalid", None, None, 0.0, "owner/repo 含非法字符")
    if "github.com" not in GIT_HOSTS:  # 防御：白名单被改动时拒绝
        return CloneResult("invalid", None, None, 0.0, "github.com 不在 git 主机白名单")
    if filter is not None and filter not in FILTERS:
        return CloneResult("invalid", None, None, 0.0, f"不允许的过滤器 {filter!r}")
    if filter is None and depth is None and api_size_kb is not None and api_size_kb * 1024 > max_bytes:
        return CloneResult("skipped_oversize", None, None, 0.0,
                           f"API 报告仓库约 {api_size_kb // 1024} MB，超过上限 {max_bytes // 2**20} MB，未克隆")
    root = clones_root(cache_dir)
    suffix = ("." + FILTERS[filter] if filter else "") + (f".d{int(depth)}" if depth else "")
    final = os.path.join(root, f"{owner}__{repo}{suffix}.git")
    if os.path.isdir(final) and max_age_s is not None and time.time() - os.path.getmtime(final) > max_age_s:
        refresh = True
    if os.path.isdir(final) and not refresh:
        size = dir_size(final)
        if size <= max_bytes:
            return CloneResult("cached", final, size, time.time() - t0, "使用本地缓存克隆", head_of(final, git_bin))
        shutil.rmtree(final, ignore_errors=True)
    tmp = os.path.join(root, f".tmp-{uuid.uuid4().hex[:10]}.git")
    res = _clone(f"https://github.com/{owner}/{repo}.git", tmp, max_bytes=max_bytes, timeout_s=timeout_s, depth=depth, git_bin=git_bin, filter=filter)
    if res.usable:
        shutil.rmtree(final, ignore_errors=True)
        os.replace(tmp, final)
        res.path = final
        res.head = head_of(final, git_bin)
    return res


# ---------- 只读访问（不检出、不执行） ----------
def git_read(repo_path, args, *, max_output=8 * 2**20, timeout_s=60, git_bin=None):
    """在 bare 仓库上运行只读 git 子命令，返回 bytes。使用与克隆相同的隔离环境。"""
    git = resolve_git(git_bin)
    with tempfile.TemporaryDirectory(prefix="orc-git-") as home:
        cmd = [git, *_cfg_args("https"), f"--git-dir={repo_path}", "--no-pager", *args]
        errf = open(os.path.join(home, "stderr.txt"), "wb")  # noqa: SIM115  # 失败时把 git 的错误信息带进异常，便于诊断
        proc = subprocess.Popen(cmd, cwd=home, env=safe_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=errf, start_new_session=True)
        try:
            out = proc.stdout.read(max_output + 1)
            if len(out) > max_output:  # 超过上限立即结束 git（否则 git 写满管道阻塞，要等到超时才返回）
                _kill_group(proc)
                raise ValueError("git 输出超过上限")
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as e:
            _kill_group(proc)
            raise RuntimeError(f"git {args[0]} 超时（{timeout_s} 秒）") from e
        finally:
            if proc.poll() is None:
                _kill_group(proc)
            errf.close()
            with open(errf.name, "rb") as ef:
                err_msg = _clean_msg(ef.read(4096).decode("utf-8", "replace"))
    if len(out) > max_output:
        raise ValueError("git 输出超过上限")
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} 失败（{proc.returncode}）：{err_msg}")
    return out


def head_of(repo_path, git_bin=None):
    try:
        return git_read(repo_path, ["rev-parse", "HEAD"], git_bin=git_bin).decode().strip()
    except (RuntimeError, ValueError, subprocess.TimeoutExpired, FileNotFoundError):
        return None


LIST_TREE_MAX_OUTPUT = 128 * 2**20


def list_tree(repo_path, rev="HEAD", limit=200_000, git_bin=None, timeout_s=300, include_special=False):
    """列出文件：[{path, size, mode, sha}]（blob 与符号链接都只当作数据读，不跟随）。include_special=True 时也列出子模块（size=None）。"""
    # 输出上限按条目上限放宽（每条约 60 字节元数据 + 路径；大仓库 8 万文件的 -l 输出就超过 8 MiB）
    raw = git_read(repo_path, ["ls-tree", "-r", "-l", "-z", rev], git_bin=git_bin, timeout_s=timeout_s, max_output=LIST_TREE_MAX_OUTPUT)
    out = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        parts = meta.split()
        if len(parts) < 4 or not (parts[1] == b"blob" or (include_special and parts[1] == b"commit")):
            continue
        out.append({"path": path.decode("utf-8", "replace"), "size": int(parts[3]) if parts[3] != b"-" else None, "mode": parts[0].decode(), "sha": parts[2].decode()})
        if len(out) >= limit:
            break
    return out


def read_blob(repo_path, path, rev="HEAD", max_bytes=1 * 2**20, git_bin=None):
    """读取单个文件内容（bytes）；超过 max_bytes 返回 None。"""
    spec = f"{rev}:{path}"
    size = int(git_read(repo_path, ["cat-file", "-s", spec], git_bin=git_bin).strip())
    if size > max_bytes:
        return None
    return git_read(repo_path, ["cat-file", "blob", spec], max_output=max_bytes, git_bin=git_bin)


MAX_BLOB_BYTES = 64 * 2**20  # read_blobs 默认只读取不超过此大小的 blob（更大的在读取前就过滤掉，不读也不排空）


def blob_sizes(repo_path, shas, *, timeout_s=60, git_bin=None):
    """git cat-file --batch-check：只取对象类型与大小（不输出内容）。返回 {sha: size}（只含 blob）。"""
    if not shas:
        return {}
    git = resolve_git(git_bin)
    with tempfile.TemporaryDirectory(prefix="orc-git-") as home:
        inp = os.path.join(home, "in.txt")
        with open(inp, "w") as f:
            f.write("\n".join(shas) + "\n")
        with open(inp, "rb") as fin:
            r = subprocess.run([git, *_cfg_args("https"), f"--git-dir={repo_path}", "--no-pager", "cat-file", "--batch-check"], cwd=home, env=safe_env(home),
                               stdin=fin, capture_output=True, timeout=timeout_s, check=False, start_new_session=True)
    out = {}
    for ln in r.stdout.splitlines()[: len(shas) + 1]:
        parts = ln.split()
        if len(parts) == 3 and parts[1] == b"blob" and parts[2].isdigit():
            out[parts[0].decode()] = int(parts[2])
    return out


def read_blobs(repo_path, shas, head_bytes=4096, *, timeout_s=300, git_bin=None, sizes=None, max_blob_bytes=MAX_BLOB_BYTES):
    """用一个 git cat-file --batch 进程批量读取多个 blob 的开头 head_bytes 字节（其余字节读出后丢弃，不落盘、不解释、不执行）。
    返回 {sha: bytes}；缺失对象不出现在结果里。只接受 40/64 位十六进制 sha。

    读取前先按大小过滤：sizes（调用方从 ls-tree -l 得到的 {sha: size}）缺项时用 cat-file --batch-check 补齐；大于 max_blob_bytes 的 blob
    不进入读取进程（不读也不排空）。整个读取（含丢弃多余字节的排空循环）有硬超时：看门狗到点直接杀掉进程组，循环内也逐块检查时间。"""
    import re as _re
    import threading
    shas = [x for x in dict.fromkeys(shas) if _re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", x or "")]
    out = {}
    if not shas:
        return out
    known = {k: v for k, v in (sizes or {}).items() if isinstance(v, int)}
    missing = [x for x in shas if x not in known]
    if missing:
        known.update(blob_sizes(repo_path, missing, timeout_s=min(timeout_s, 120), git_bin=git_bin))
    shas = [x for x in shas if x in known and known[x] <= max_blob_bytes]
    if not shas:
        return out
    git = resolve_git(git_bin)
    with tempfile.TemporaryDirectory(prefix="orc-git-") as home:
        inp = os.path.join(home, "in.txt")
        with open(inp, "w") as f:
            f.write("\n".join(shas) + "\n")
        cmd = [git, *_cfg_args("https"), f"--git-dir={repo_path}", "--no-pager", "cat-file", "--batch"]
        t0 = time.time()
        with open(inp, "rb") as fin:
            proc = subprocess.Popen(cmd, cwd=home, env=safe_env(home), stdin=fin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
            fired = []

            def _watchdog():
                fired.append(True)
                _kill_group(proc)
            dog = threading.Timer(timeout_s, _watchdog)
            dog.daemon = True
            dog.start()

            def _check():
                if fired or time.time() - t0 > timeout_s:
                    raise subprocess.TimeoutExpired(cmd, timeout_s)
            try:
                rd = proc.stdout
                while True:
                    _check()
                    hdr = rd.readline()
                    if not hdr:
                        break
                    parts = hdr.split()
                    if len(parts) == 2 and parts[1] == b"missing":
                        continue
                    if len(parts) != 3:
                        break
                    sha, size = parts[0].decode(), int(parts[2])
                    keep = b""
                    while len(keep) < min(size, head_bytes):
                        _check()
                        chunk = rd.read(min(min(size, head_bytes) - len(keep), 1 << 20))
                        if not chunk:
                            break
                        keep += chunk
                    left = size - len(keep)
                    while left > 0:
                        _check()
                        chunk = rd.read(min(left, 1 << 20))
                        if not chunk:
                            break
                        left -= len(chunk)
                    rd.read(1)  # 记录末尾换行
                    _check()
                    out[sha] = keep
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                raise
            finally:
                dog.cancel()
                if proc.poll() is None:
                    _kill_group(proc)
                else:
                    proc.wait()
    return out


LOG_FORMAT = "%at%x1f%ct%x1f%ae%x1f%an%x1f%P%x1e"


def git_log_raw(repo_path, rev="HEAD", max_count=100_000, git_bin=None, timeout_s=300):
    """提交记录原始输出（作者时间/提交者时间/邮箱/姓名/父提交，不含提交信息正文）。由 activity.parse_log 立刻哈希处理。"""
    return git_read(repo_path, ["log", "--no-color", "--no-show-signature", f"--max-count={int(max_count)}", f"--format={LOG_FORMAT}", rev],
                    max_output=160 * 2**20, timeout_s=timeout_s, git_bin=git_bin)


def commit_count(repo_path, rev="HEAD", git_bin=None):
    return int(git_read(repo_path, ["rev-list", "--count", rev], git_bin=git_bin).strip())


def purge(cache_dir, owner=None, repo=None):
    """删除本地克隆缓存（默认全部）。只会删 <cache>/clones/ 下的内容。"""
    root = os.path.join(cache_dir, "clones")
    if not os.path.isdir(root):
        return 0
    n = 0
    for name in sorted(os.listdir(root)):
        if owner and repo and name != f"{owner}__{repo}.git":
            continue
        p = os.path.join(root, name)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
            n += 1
    return n
