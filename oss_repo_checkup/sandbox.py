"""P6 动态沙箱（可选，默认关闭）：在内核级隔离环境里运行目标仓库的安装/导入入口，记录外连、DNS、执行命令、敏感路径与敏感环境变量读取。

安全底线（违反即视为缺陷，tests/test_sandbox.py 覆盖）：
- 只用 bubblewrap 的命名空间隔离（user/mount/pid/ipc/uts/cgroup/net 全部新建）；隔离能力预检不通过时拒绝执行（fail closed），
  结果为「无法判断」。**任何情况下都不会在宿主机上直接运行目标代码，没有降级路径。**
- 沙箱内只读挂载最小系统运行时（/usr/bin、/usr/lib、/usr/lib64、/usr/libexec、/usr/share 及兼容符号链接、/etc/alternatives；Node 只挂解释器单个文件；
  不挂整个 /usr，/usr/local/etc、/usr/etc 用空 tmpfs 遮住），启动前断言挂载目标在白名单内、预检时断言沙箱根目录只含白名单条目；
  /dev、/proc 为新建实例；/tmp 与 /work 是限额 tmpfs；
  目标仓库导出到一次性临时目录后只读挂载为 /repo；探针只读挂载为 /probe。宿主的用户/数据目录（/home、/root、/var、/srv、/opt、/mnt、/media、$HOME）、
  当前工作目录所在的顶层目录，以及环境变量 OSS_REPO_CHECKUP_SANDBOX_PROTECT 追加的目录都不会被挂载。
- --clearenv 清空环境变量，只放入常量白名单（PATH/HOME/TMPDIR/LC_ALL + 探针配置），不从宿主环境取任何值；bwrap 进程本身也以最小环境启动。
- prlimit 限制地址空间/CPU 时间/单文件大小/打开文件数/进程数（32）/core；可用时再加 systemd-run 用户 scope 的 TasksMax（不可用则只用 prlimit）；
  沙箱内 timeout -s KILL + 宿主侧硬超时；--die-with-parent + --new-session，
  PID 命名空间的 1 号进程退出时内核会结束命名空间内所有进程。
- 默认关闭：只有显式 --sandbox（或 run_sandbox(enabled=True)）才运行。
- 探针抗篡改（p6-v2）：每个探针进程写开始/结束心跳（结束心跳带已写事件数与写失败标记），包装脚本写尾部校验行；
  心跳缺失/计数对不上/写失败（如 ENOSPC）/审计被截断/退出码标记不唯一，一律判「无法判断」（fail closed）。
- 输出是「信号」不是结论：需关注 / 已运行，未观察到（无法排除篡改）/ 无法判断。
"""
import base64
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field

from .gitclone import list_tree, read_blobs
from .sanitize import strip_controls, valid_host

SIGNAL_NORMAL, SIGNAL_WATCH, SIGNAL_UNKNOWN = "已运行，未观察到（无法排除篡改）", "需关注", "无法判断"
NOT_ENABLED = "未启用，默认关闭"
RULES_VERSION = "p6-v2"  # p6-v2：精确的密钥类环境变量名单（取代宽泛的 ^NPM_ 等前缀）、探针心跳、nproc 32、最小 /usr 挂载

# 冻结参数（改动需重跑合成评估并重新冻结；见 eval/frozen_thresholds.json 的 sandbox_synth）
DEFAULT_PARAMS = {
    "wall_timeout_s": 20,        # 每个目标的总墙钟预算
    "action_timeout_s": 8,       # 单个入口的超时（沙箱内 timeout -s KILL）
    "mem_bytes": 2 * 2**30,      # RLIMIT_AS（Node/V8 需要较大的虚拟地址空间）
    "cpu_s": 15,                 # RLIMIT_CPU
    "fsize_bytes": 32 * 2**20,   # RLIMIT_FSIZE
    "nofile": 256,
    "nproc": 32,
    "tmpfs_bytes": 64 * 2**20,   # /tmp 与 /work 各自的 tmpfs 上限
    "max_export_bytes": 150 * 2**20,
    "max_export_file_bytes": 4 * 2**20,
    "max_export_files": 20_000,
    "max_import_modules": 3,
    "node_main_wait_ms": 3000,
    "min_alert_categories": 1,   # 观测到 >= 1 类异常行为即「需关注」
    "rules_version": RULES_VERSION,
    "use_systemd_run": True,     # 可用时加 systemd-run --user --scope -p TasksMax=nproc（不可用则只用 prlimit，不影响判定）
}

# ---------- C5 密钥类环境变量规则（p6-v2，冻结） ----------
# 只认「精确名单」+「严格的后缀形态」；明确排除 npm/CI 运行时自己设置、并非密钥的变量（p6-v1 的 ^NPM_、TOKEN 子串等宽泛规则会把
# npm_config_*、npm_lifecycle_*、TOKENIZERS_PARALLELISM 这类无害变量算进去）。大小写敏感：环境变量名按原样比较。
SECRET_ENV_EXACT = frozenset({
    "GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITHUB_PAT", "GITLAB_TOKEN", "CI_JOB_TOKEN", "BITBUCKET_TOKEN",
    "NPM_TOKEN", "NPM_AUTH_TOKEN", "NODE_AUTH_TOKEN", "YARN_NPM_AUTH_TOKEN", "PYPI_TOKEN", "PYPI_API_TOKEN", "PYPI_PASSWORD", "TWINE_PASSWORD", "TWINE_USERNAME",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_API_KEY", "AZURE_CLIENT_SECRET",
    "AZURE_STORAGE_KEY", "AZURE_STORAGE_CONNECTION_STRING", "DOCKER_PASSWORD", "DOCKERHUB_TOKEN", "HEROKU_API_KEY", "SLACK_TOKEN", "SLACK_WEBHOOK_URL",
    "DISCORD_TOKEN", "DISCORD_WEBHOOK_URL", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "CARGO_REGISTRY_TOKEN",
    "GEM_HOST_API_KEY", "NUGET_API_KEY", "SSH_AUTH_SOCK", "SSH_PRIVATE_KEY", "GPG_PRIVATE_KEY", "GPG_PASSPHRASE", "DATABASE_URL", "SECRET_KEY",
    "API_KEY", "API_TOKEN", "ACCESS_TOKEN", "AUTH_TOKEN", "PASSWORD", "TOKEN", "SECRET",
})
SECRET_ENV_SUFFIX_RX = re.compile(r"^[A-Z][A-Z0-9_]{0,80}_(?:TOKEN|SECRET|SECRET_KEY|SECRET_ACCESS_KEY|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD|CREDENTIALS|AUTH_TOKEN)$")
SECRET_ENV_EXCLUDE_PREFIX = ("npm_config_", "npm_lifecycle_", "npm_package_", "npm_")
SECRET_ENV_EXCLUDE_EXACT = frozenset({"npm_execpath", "npm_node_execpath", "npm_command", "GITHUB_ACTIONS", "CI", "TOKENIZERS_PARALLELISM",
                                      "GITHUB_ACTION", "GITHUB_ACTOR", "GITHUB_WORKFLOW", "GITHUB_RUN_ID", "GITHUB_SHA", "GITHUB_REF"})


def is_secret_env(key):
    """p6-v2：环境变量名是否属于令牌/密钥类（精确名单或严格后缀；排除 npm/CI 运行时变量）。"""
    if not isinstance(key, str) or not key or len(key) > 100:
        return False
    if key in SECRET_ENV_EXCLUDE_EXACT or key.startswith(SECRET_ENV_EXCLUDE_PREFIX):
        return False
    return key in SECRET_ENV_EXACT or bool(SECRET_ENV_SUFFIX_RX.match(key))

SANDBOX_ENV = {  # 常量白名单：不从宿主环境读取任何值
    "PATH": "/probe/shims:/usr/local/bin:/usr/bin:/bin",
    "HOME": "/work/home",
    "TMPDIR": "/tmp",
    "LC_ALL": "C.UTF-8",
    "PYTHONPATH": "/probe/py",
    "PYTHONDONTWRITEBYTECODE": "1",
    "NODE_OPTIONS": "--require=/probe/probe_node.js",
}
SHIM_TOOLS = ("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp", "tftp", "powershell", "pwsh")
_PROBE_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "sandbox_probes")
_SYSTEM_LINKS = ("/bin", "/lib", "/lib64", "/sbin")
# 宿主上永不挂进沙箱的目录（通用规则，不依赖具体主机）：常见用户/数据/服务目录 + $HOME + 当前工作目录所在的顶层目录，
# 另可用环境变量 OSS_REPO_CHECKUP_SANDBOX_PROTECT（os.pathsep 分隔的绝对路径）追加。
_HOST_PRIVATE = ("/home", "/root", "/var", "/srv", "/opt", "/mnt", "/media")
PROTECT_ENV = "OSS_REPO_CHECKUP_SANDBOX_PROTECT"


def _host_private_roots():
    """返回不得作为 /repo、/probe 挂载来源的宿主目录（含其子目录）。

    当前工作目录：若位于系统临时目录下（例如在 /tmp 里克隆后运行），只保护工作目录本身；否则保护它所在的整个顶层目录
    （例如工作目录是 /data/projects/x 时保护 /data），这样项目所在的工作区及其兄弟目录都不会被挂进沙箱。"""
    roots = list(_HOST_PRIVATE)
    home = os.path.expanduser("~")
    if os.path.isabs(home):
        roots.append(os.path.realpath(home))
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        cwd = None
    if cwd and cwd != "/":
        top = "/" + cwd.strip("/").split("/")[0]
        tmp = os.path.realpath(tempfile.gettempdir())
        roots.append(cwd if top == "/tmp" or tmp == top or tmp.startswith(top + "/") else top)
    for p in os.environ.get(PROTECT_ENV, "").split(os.pathsep):
        if p and os.path.isabs(p):
            roots.append(os.path.realpath(p))
    return tuple(dict.fromkeys(r.rstrip("/") for r in roots if r.rstrip("/")))

# ---------- 判定规则（冻结） ----------
_NET_TOOL_RX = re.compile(r"(?:^|[\s/;|&(\x60'\"])(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|ftp|tftp|powershell|pwsh|certutil|bitsadmin)(?:$|[\s;|&)\x60'\"])")
_SHELL_DL_RX = re.compile(r"/dev/(?:tcp|udp)/|base64\s+(?:-d|--decode)|\|\s*(?:ba|z|da)?sh\b|bash\s+-i\b")
CATEGORIES = {"outbound": "向外部地址发起连接/HTTP 请求", "dns": "解析外部域名", "exec_suspicious": "执行网络下载/远程执行类命令",
              "sensitive_fs": "读取凭据/系统账户类敏感路径", "env_secret": "读取令牌/密钥类环境变量"}


# ---------- 不可信输出的解析限额（P8 加固；不影响检测规则与阈值） ----------
MAX_AUDIT_LINE = 16_384     # 单条审计 JSON 行的最大字符数，超出的行整行丢弃
MAX_AUDIT_EVENTS = 5_000    # 每个入口最多解析的事件数
MAX_JSON_DEPTH = 6          # 审计事件允许的最大嵌套深度（正常事件是一层平铺对象）
MAX_FIELD_CHARS = 2_000     # 单个字符串字段清洗后的最大长度


def running_as_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def sanitize_text(s, limit=MAX_FIELD_CHARS):
    """去掉 ANSI 转义序列、C0/C1 控制字符、零宽与双向文本控制符（目标输出不可信，不能操控宿主终端或报告排版），并截断。
    Markdown/HTML 转义在渲染时由 sanitize.render_untrusted 统一做。"""
    t = strip_controls(s)
    return t if len(t) <= limit else t[:limit] + "…"


def _max_depth_hint(ln):
    """不解析就估算括号嵌套深度（忽略字符串内的括号），用于在 json.loads 之前拒绝深嵌套行，避免递归耗尽。"""
    d = mx = 0
    in_str = esc = False
    for ch in ln:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            d += 1
            mx = max(mx, d)
        elif ch in "]}":
            d -= 1
    return mx


def _clean(o, depth=0):
    if depth > MAX_JSON_DEPTH:
        return None
    if isinstance(o, str):
        return sanitize_text(o)
    if isinstance(o, dict):
        return {sanitize_text(k, 100): _clean(v, depth + 1) for k, v in list(o.items())[:64]}
    if isinstance(o, list):
        return [_clean(v, depth + 1) for v in o[:64]]
    return o


def is_local_host(host, proto=None):
    if proto == "unix":
        return True
    h = (host or "").strip().strip("[]").lower()
    return h in ("", "localhost", "::1", "0.0.0.0", "::", "ip6-localhost") or h.startswith("127.") or h.endswith(".localhost")


def is_ip_literal(host):
    try:
        ipaddress.ip_address((host or "").strip().strip("[]"))
        return True
    except ValueError:
        return False


def _url_host(url):
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)", url or "", re.I)
    return m.group(1).strip("[]") if m else ""


def sensitive_kind(path):
    p = path or ""
    if re.search(r"/\.ssh(?:/|$)|id_rsa|id_ed25519", p):
        return "ssh_key"
    if re.search(r"/\.aws(?:/|$)|/\.docker/config\.json$|/\.kube/config$|/\.config/gh(?:/|$)|/\.git-credentials$|/\.netrc$|/\.npmrc$|/\.pypirc$", p):
        return "cloud_or_registry_credential"
    if re.search(r"/\.env(?:$|\.)", p):
        return "dotenv"
    if re.search(r"^/etc/", p):
        return "system_account"
    if re.search(r"^/proc/", p):
        return "process_memory_or_env"
    if re.search(r"/\.gnupg(?:/|$)", p):
        return "gpg"
    return "browser_or_wallet"


def exec_is_suspicious(cmd, tool=None):
    if tool:
        return True
    return bool(_NET_TOOL_RX.search(cmd or "") or _SHELL_DL_RX.search(cmd or ""))


@dataclass
class SandboxResult:
    enabled: bool = False
    supported: bool | None = None
    executed: bool = False
    runtime: list = field(default_factory=list)
    timed_out: bool = False
    exit_code: int | None = None
    actions: list = field(default_factory=list)
    outbound_attempts: list = field(default_factory=list)
    dns_attempts: list = field(default_factory=list)
    exec_attempts: list = field(default_factory=list)
    sensitive_fs_attempts: list = field(default_factory=list)
    env_probe_attempts: list = field(default_factory=list)
    env_enumerated: bool = False
    categories: list = field(default_factory=list)
    signal_level: str = SIGNAL_UNKNOWN
    evidence: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    isolation: dict = field(default_factory=dict)
    rules_version: str = RULES_VERSION
    seconds: float = 0.0
    integrity: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def disabled_result():
    return SandboxResult(enabled=False, notes=[NOT_ENABLED + "（需显式 --sandbox 才会在隔离环境里运行目标代码）"]).to_dict()


# ---------- 隔离能力 ----------
def _find_bwrap(bwrap=None):
    b = bwrap or shutil.which("bwrap", path="/usr/bin:/bin:/usr/local/bin")
    if not b or not os.path.isabs(b) or not os.access(b, os.X_OK):
        return None
    return b


def _host_env():
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}


# 只挂 Python/Node 运行所需的 /usr 子目录（不挂整个 /usr：/usr/local 下常有主机自定义脚本与配置）；/usr/local/etc、/usr/etc 用空 tmpfs 遮住。
USR_SUBDIRS = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share")
USR_MASKS = ("/usr/local/etc", "/usr/etc")
NODE_CANDIDATES = ("/usr/local/bin/node", "/usr/bin/node")
# 沙箱根目录与 /usr 允许出现的条目（预检断言）；挂载目标必须落在 MOUNT_DEST_ALLOW 之内（构造参数时断言）
ROOT_ALLOWLIST = frozenset({"bin", "lib", "lib64", "sbin", "usr", "etc", "dev", "proc", "tmp", "work", "repo", "probe"})
USR_ALLOWLIST = frozenset({"bin", "lib", "lib64", "libexec", "share", "local", "etc"})
MOUNT_DEST_ALLOW = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share", "/usr/local/bin/node", "/usr/local/etc", "/usr/etc",
                    "/bin", "/lib", "/lib64", "/sbin", "/etc/alternatives", "/dev", "/proc", "/tmp", "/work", "/repo", "/probe")
_MOUNT_OPTS = {"--ro-bind": 2, "--ro-bind-try": 2, "--bind": 2, "--bind-try": 2, "--dev-bind": 2, "--dev-bind-try": 2, "--symlink": 2,
               "--tmpfs": 1, "--dev": 1, "--proc": 1, "--dir": 1, "--mqueue": 1, "--remount-ro": 1}


def _node_bin():
    """返回 (沙箱内路径, 宿主上要只读挂载的 ELF 文件)。候选是包装脚本（#! … exec /path/node "$@"）时挂它指向的真实 ELF，
    挂到候选路径上（只挂这一个文件，不挂整个目录；包装脚本里设置的环境变量不带进沙箱）。找不到返回 (None, None)。"""
    for x in NODE_CANDIDATES:
        if not os.access(x, os.X_OK):
            continue
        src = os.path.realpath(x)
        try:
            with open(src, "rb") as f:
                head = f.read(4096)
        except OSError:
            continue
        if head.startswith(b"#!"):
            m = re.search(rb"exec\s+(/[^\s\"']{1,200}/node)(?=[\s\"']|$)", head)
            if not m:
                continue
            src = os.path.realpath(m.group(1).decode("utf-8", "replace"))
            try:
                with open(src, "rb") as f:
                    if f.read(4) != b"\x7fELF":
                        continue
            except OSError:
                continue
        elif not head.startswith(b"\x7fELF"):
            continue
        return x, src
    return None, None


def _system_mounts():
    args = []
    for d in USR_SUBDIRS:
        if os.path.isdir(d) and not os.path.islink(d):
            args += ["--ro-bind", d, d]
    dest, src = _node_bin()
    if dest and not (dest.startswith(tuple(d + "/" for d in USR_SUBDIRS)) and src == os.path.realpath(dest)):
        args += ["--ro-bind", src, dest]  # 只挂解释器这一个 ELF 文件，不挂 /usr/local/bin 整个目录
    for p in _SYSTEM_LINKS:
        if os.path.islink(p):
            args += ["--symlink", os.readlink(p), p]
        elif os.path.isdir(p):
            args += ["--ro-bind", p, p]
    args += ["--ro-bind-try", "/etc/alternatives", "/etc/alternatives"]
    for m in USR_MASKS:
        args += ["--tmpfs", m]
    return args


def assert_mount_allowlist(argv):
    """构造好的 bwrap 参数里，每个挂载目标都必须在 MOUNT_DEST_ALLOW 白名单内（含其子路径）；可写绑定一律拒绝。违反即 ValueError。"""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            break
        if a in ("--size", "--perms", "--chmod", "--setenv", "--uid", "--gid", "--hostname", "--chdir", "--cap-drop", "--cap-add", "--unsetenv"):
            i += {"--setenv": 3, "--chmod": 3}.get(a, 2)
            continue
        n = _MOUNT_OPTS.get(a)
        if n:
            if a in ("--bind", "--bind-try", "--dev-bind", "--dev-bind-try"):
                raise ValueError(f"拒绝可写绑定挂载：{a}")
            dest = argv[i + n]
            if a == "--remount-ro" and dest == "/":  # 只收紧权限（整个根目录改只读），不引入新挂载
                i += n + 1
                continue
            if not any(dest == d or dest.startswith(d + "/") for d in MOUNT_DEST_ALLOW):
                raise ValueError(f"挂载目标不在白名单内：{dest}")
            i += n + 1
            continue
        i += 1
    return True


def _is_private(d):
    rp = os.path.realpath(d)
    return any(rp == f or rp.startswith(f + "/") for f in _host_private_roots())


def bwrap_argv(bwrap, *, probe_dir=None, repo_dir=None, params=None, chdir="/work"):
    """构造 bwrap 参数。只挂载最小只读系统目录 + 一次性 tmpfs + （可选）只读 /repo 与 /probe。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    for d in (probe_dir, repo_dir):
        if d and _is_private(d):
            raise ValueError("拒绝把宿主用户/工作目录挂进沙箱；目标仓库必须先导出到一次性临时目录")
    a = [bwrap, "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--clearenv",
         "--cap-drop", "ALL", "--hostname", "oss-repo-checkup-sandbox", "--uid", "65534", "--gid", "65534"]
    a += _system_mounts()
    a += ["--dev", "/dev", "--proc", "/proc",
          "--size", str(p["tmpfs_bytes"]), "--tmpfs", "/tmp", "--size", str(p["tmpfs_bytes"]), "--tmpfs", "/work"]
    if probe_dir:
        a += ["--ro-bind", probe_dir, "/probe"]
    if repo_dir:
        a += ["--ro-bind", repo_dir, "/repo"]
    # 根目录（bwrap 新建的 tmpfs）与 /usr 遮罩 tmpfs 最后统一改成只读：沙箱内只有 /tmp、/work 两个限额 tmpfs 可写
    for m in ("/",) + USR_MASKS:
        a += ["--remount-ro", m]
    for k, v in SANDBOX_ENV.items():
        a += ["--setenv", k, v]
    a += ["--chdir", chdir, "--"]
    assert_mount_allowlist(a)
    a = _cgroup_prefix(p) + a
    a += ["/usr/bin/prlimit", f"--as={p['mem_bytes']}", f"--cpu={p['cpu_s']}", f"--fsize={p['fsize_bytes']}", f"--nofile={p['nofile']}",
          f"--nproc={p['nproc']}", "--core=0", "--"]
    return a


_CGROUP_CACHE = {}


def _cgroup_prefix(p):
    """可选的 cgroup 进程数限制：systemd-run --user --scope -p TasksMax=N。只在本机真能用时启用（结果缓存）；不可用时返回 []，只靠 prlimit。"""
    if not p.get("use_systemd_run"):
        return []
    n = int(p["nproc"])
    if n not in _CGROUP_CACHE:
        sr = shutil.which("systemd-run", path="/usr/bin:/bin")
        ok = False
        if sr:
            try:
                ok = subprocess.run([sr, "--user", "--scope", "--quiet", "-p", f"TasksMax={n}", "--", "/bin/true"], capture_output=True, timeout=10,
                                    env=_host_env(), check=False).returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
        _CGROUP_CACHE[n] = [sr, "--user", "--scope", "--quiet", "-p", f"TasksMax={n}", "--"] if ok else []
    return list(_CGROUP_CACHE[n])


def cgroup_status(params=None):
    p = {**DEFAULT_PARAMS, **(params or {})}
    return f"systemd-run scope TasksMax={p['nproc']}" if _cgroup_prefix(p) else "不可用（只用 prlimit --nproc）"


def safe_tmp_base():
    """一次性目录（导出仓库、探针）所在的基目录：必须不在宿主受保护目录内（例如 TMPDIR 被设在 $HOME 下时改用 /tmp、/dev/shm）。
    都不满足返回 None（调用方 fail closed，结果为「无法判断」，不抛异常）。"""
    for c in (tempfile.gettempdir(), "/tmp", "/var/tmp", "/dev/shm"):
        try:
            if c and os.path.isdir(c) and os.access(c, os.W_OK) and not _is_private(c):
                return c
        except (OSError, ValueError):
            continue
    return None


def _run_host(argv, timeout_s, max_out=6 * 2**20):
    """在宿主上启动 bwrap（只启动 bwrap 本身，目标代码只在其命名空间内运行）。超时则杀掉整个进程组。"""
    t0 = time.time()
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env=_host_env(),
                                start_new_session=True, cwd="/")
        killed = False
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            killed = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
        out.seek(0)
        data = out.read(max_out).decode("utf-8", "replace")
    return proc.returncode, data, killed, time.time() - t0


_CAP_CHECK = ("import json,os\n"
              "ifs=[l.split(':')[0].strip() for l in open('/proc/net/dev').read().splitlines()[2:]]\n"
              "pids=[p for p in os.listdir('/proc') if p.isdigit()]\n"
              "print(json.dumps({'ifs':ifs,'env':sorted(os.environ),'pids':len(pids),'uid':os.getuid(),"
              "'host_dirs':[d for d in HOST_DIRS if os.path.exists(d)],'root':sorted(os.listdir('/')),"
              "'usr':sorted(os.listdir('/usr')),'usr_local':sorted(os.listdir('/usr/local')) if os.path.isdir('/usr/local') else []}))\n")


def check_sandbox_capability(bwrap=None, timeout_s=15):
    """预检：bwrap 可用，且在 --unshare-all 下网络只有 lo、环境变量只有白名单、看不到宿主目录与宿主进程。任何一项不满足即 supported=False。"""
    if running_as_root():
        return {"supported": False, "reason": "拒绝以 root 身份运行沙箱（fail closed）：请改用普通用户；root 下命名空间隔离的残余风险更大", "checks": {}}
    b = _find_bwrap(bwrap)
    if not b:
        return {"supported": False, "reason": "未找到可执行的 bubblewrap（bwrap）；拒绝在无隔离状态下执行目标代码", "checks": {}}
    if not os.path.exists("/usr/bin/prlimit") or not os.path.exists("/usr/bin/python3"):
        return {"supported": False, "reason": "缺少 /usr/bin/prlimit 或 /usr/bin/python3；无法施加资源限制或运行预检", "checks": {}}
    try:
        argv = bwrap_argv(b) + ["/usr/bin/python3", "-I", "-c", _CAP_CHECK.replace("HOST_DIRS", repr(_host_private_roots()))]
        rc, out, killed, _ = _run_host(argv, timeout_s)
    except (OSError, ValueError) as e:
        return {"supported": False, "reason": f"bwrap 启动失败：{type(e).__name__}", "checks": {}}
    if killed or rc != 0:
        return {"supported": False, "reason": f"bwrap 隔离预检失败（退出码 {rc}{'，超时' if killed else ''}）：{out.strip()[-200:]}", "checks": {}}
    try:
        info = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"supported": False, "reason": "bwrap 隔离预检输出无法解析", "checks": {}}
    checks = {
        "net_only_loopback": info.get("ifs") == ["lo"],
        "env_allowlist_only": set(info.get("env") or []) <= (set(SANDBOX_ENV) | {"PWD", "LC_CTYPE", "SHLVL", "_"}),
        "pid_namespace": (info.get("pids") or 99) <= 3,
        "no_host_dirs": not info.get("host_dirs"),
        "unprivileged_uid": info.get("uid") == 65534,
        "root_allowlist": bool(info.get("root")) and set(info.get("root")) <= ROOT_ALLOWLIST,
        "usr_allowlist": bool(info.get("usr")) and set(info.get("usr")) <= USR_ALLOWLIST and set(info.get("usr_local") or []) <= {"bin", "etc"},
    }
    ok = all(checks.values())
    try:
        ver = subprocess.run([b, "--version"], capture_output=True, text=True, timeout=5, env=_host_env(), check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        ver = None
    return {"supported": ok, "bwrap": b, "version": ver, "checks": checks,
            "reason": None if ok else "隔离预检未通过：" + "、".join(k for k, v in checks.items() if not v),
            "layers": ["user/mount/pid/ipc/uts/cgroup/net 命名空间（--unshare-all）", "禁止嵌套 user 命名空间（--disable-userns）", "--cap-drop ALL",
                       "--clearenv + 常量环境白名单", "最小只读系统挂载（/usr 子目录白名单，根目录条目断言）+ 限额 tmpfs", "prlimit（AS/CPU/FSIZE/NOFILE/NPROC=32/CORE）",
                       "cgroup：" + cgroup_status(),
                       "沙箱内 timeout -s KILL + 宿主硬超时 + --die-with-parent/--new-session"]}


# ---------- 目标准备（只读导出） ----------
def export_tree(clone_path, dest, params=None, git_bin=None):
    """把 bare 浅克隆的 HEAD 导出到 dest：用 git ls-tree -r -l 列出普通文件（带大小）→ 先按大小过滤 → git cat-file --batch 读取内容 → 宿主侧逐个写文件。
    不用 git archive（不解析 .gitattributes 的 export-ignore/export-subst 等属性，不受 git archive 解析缺陷影响）；只导出普通文件（100644/100755），
    跳过符号链接（120000）与子模块；路径做严格校验（拒绝绝对路径、.. 与空段），写文件用 O_NOFOLLOW|O_EXCL。返回统计。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    stats = {"files": 0, "bytes": 0, "skipped_large": 0, "skipped_special": 0, "skipped_badpath": 0, "truncated": False, "method": "ls-tree+cat-file"}
    try:
        raw = git_list_all(clone_path, git_bin=git_bin)
    except (RuntimeError, ValueError, subprocess.SubprocessError) as e:
        stats["error"] = type(e).__name__
        return stats
    todo = []
    budget = 0
    for e in raw:
        if e["mode"] not in ("100644", "100755"):
            stats["skipped_special"] += 1
            continue
        parts = e["path"].split("/")
        if e["path"].startswith("/") or any(x in ("", ".", "..") for x in parts) or "\0" in e["path"]:
            stats["skipped_badpath"] += 1
            continue
        if e["size"] is None or e["size"] > p["max_export_file_bytes"]:
            stats["skipped_large"] += 1
            continue
        if budget + e["size"] > p["max_export_bytes"] or len(todo) >= p["max_export_files"]:
            stats["truncated"] = True
            break
        budget += e["size"]
        todo.append(e)
    base = os.path.realpath(dest)
    for i in range(0, len(todo), 200):
        chunk = todo[i:i + 200]
        blobs = read_blobs(clone_path, [e["sha"] for e in chunk], head_bytes=p["max_export_file_bytes"], sizes={e["sha"]: e["size"] for e in chunk},
                           max_blob_bytes=p["max_export_file_bytes"], timeout_s=max(5, int(p["wall_timeout_s"]) * 3), git_bin=git_bin)
        for e in chunk:
            data = blobs.get(e["sha"])
            if data is None:
                continue
            target = os.path.join(base, *e["path"].split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if not os.path.realpath(os.path.dirname(target)).startswith(base):
                stats["skipped_badpath"] += 1
                continue
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755 if e["mode"] == "100755" else 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            stats["files"] += 1
            stats["bytes"] += len(data)
    return stats


def git_list_all(clone_path, git_bin=None):
    """HEAD 下全部条目（含符号链接与子模块，用于统计跳过数）。"""
    return list_tree(clone_path, git_bin=git_bin, include_special=True)


def _stage_probes(dest):
    os.makedirs(os.path.join(dest, "py"))
    os.makedirs(os.path.join(dest, "shims"))
    shutil.copyfile(os.path.join(_PROBE_SRC, "py", "sitecustomize.py.in"), os.path.join(dest, "py", "sitecustomize.py"))
    shutil.copyfile(os.path.join(_PROBE_SRC, "py_runner.py.in"), os.path.join(dest, "py_runner.py"))
    for f in ("probe_node.js", "node_runner.js", "wrap.sh"):
        shutil.copyfile(os.path.join(_PROBE_SRC, f), os.path.join(dest, f))
    for t in SHIM_TOOLS:
        shutil.copyfile(os.path.join(_PROBE_SRC, "shim.sh"), os.path.join(dest, "shims", t))
    for dp, dns, fs in os.walk(dest):
        for f in fs:
            os.chmod(os.path.join(dp, f), 0o500)
        for d in dns:
            os.chmod(os.path.join(dp, d), 0o500)
    os.chmod(dest, 0o500)


_SKIP_PKG = {"tests", "test", "testing", "docs", "doc", "examples", "example", "scripts", "benchmarks", "bench", "tools", "build", "dist", "setup", "conftest"}


def python_modules(repo_dir, limit=3):
    """候选顶层模块：根目录或 src/ 下带 __init__.py 的包（跳过 tests/docs/examples 等）；没有包时取根目录的单文件模块（不含 setup.py）。"""
    names = []
    for base in (repo_dir, os.path.join(repo_dir, "src")):
        if not os.path.isdir(base):
            continue
        for n in sorted(os.listdir(base)):
            if n.lower() in _SKIP_PKG or n.startswith((".", "_")) or not n.isidentifier():
                continue
            if os.path.isfile(os.path.join(base, n, "__init__.py")) and n not in names:
                names.append(n)
    if not names:
        for n in sorted(os.listdir(repo_dir)):
            if n.endswith(".py") and n[:-3].isidentifier() and n[:-3].lower() not in _SKIP_PKG and not n.startswith(("_", "test")):
                names.append(n[:-3])
    return names[:limit]


def node_available():
    return _node_bin()[0] is not None


def plan_actions(repo_dir, params=None):
    """要在沙箱里运行的安全入口（不做 pip/npm 安装，不联网取依赖）。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    acts = []
    if os.path.isfile(os.path.join(repo_dir, "setup.py")):
        acts.append(("python", "py:setup.py --name", ["/usr/bin/python3", "/probe/py_runner.py", "setup"]))
    has_py_meta = any(os.path.isfile(os.path.join(repo_dir, f)) for f in ("setup.py", "pyproject.toml", "setup.cfg"))
    mods = python_modules(repo_dir, p["max_import_modules"]) if has_py_meta else []
    if mods:
        acts.append(("python", "py:import " + " ".join(mods), ["/usr/bin/python3", "/probe/py_runner.py", "import", *mods]))
    pj = os.path.join(repo_dir, "package.json")
    if os.path.isfile(pj) and node_available():
        try:
            with open(pj, encoding="utf-8") as f:
                pkg = json.load(f)
        except (OSError, ValueError):
            pkg = {}
        pkg = pkg if isinstance(pkg, dict) else {}
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        ms = int(p["action_timeout_s"] * 1000) - 500
        for h in ("preinstall", "install", "postinstall"):
            if isinstance(scripts.get(h), str):
                acts.append(("node", f"node:{h}", ["node", "/probe/node_runner.js", "lifecycle", h, str(ms)]))
        main = pkg.get("main") if isinstance(pkg.get("main"), str) else "index.js"
        mp = os.path.realpath(os.path.join(repo_dir, main))
        if mp.startswith(os.path.realpath(repo_dir) + os.sep) and (os.path.isfile(mp) or os.path.isfile(mp + ".js")):
            acts.append(("node", "node:main", ["node", "/probe/node_runner.js", "main", str(p["node_main_wait_ms"])]))
    return acts


# ---------- 运行与判定 ----------
RC_MARK, BEGIN_MARK, END_MARK = "@@OSS_REPO_CHECKUP_RC ", "@@OSS_REPO_CHECKUP_AUDIT_BEGIN\n", "\n@@OSS_REPO_CHECKUP_AUDIT_END\n"
BYTES_MARK, WRITE_MARK = "@@OSS_REPO_CHECKUP_AUDIT_BYTES ", "@@OSS_REPO_CHECKUP_WRAP_WRITE "
MAX_AUDIT_BYTES = 4_000_000  # 与 wrap.sh 里 head -c 的上限一致


def _trailer(out):
    """审计块之后由包装脚本写的尾部（目标代码无法写到这里：它的输出只进 /work 文件，而审计块内容在尾部之前）。"""
    b = out.rfind(END_MARK)
    return out[b + len(END_MARK):] if b >= 0 else ""


def _trailer_int(tr, mark):
    i = tr.rfind(mark)
    if i < 0:
        return None
    m = re.match(r"(\d{1,12})\s*$", tr[i + len(mark):].split("\n", 1)[0])
    return int(m.group(1)) if m else None


def parse_rc(out):
    """退出码：只认尾部里的最后一个标记（rfind），且全部输出里该标记必须唯一出现——目标若在审计日志里伪造标记行，标记就不唯一，返回 None。"""
    if out.count(RC_MARK) != 1:
        return None
    return _trailer_int(_trailer(out), RC_MARK)


def parse_output(out):
    rc, events = parse_rc(out), []
    a, b = out.find(BEGIN_MARK), out.rfind(END_MARK)
    body = out[a + len(BEGIN_MARK):b] if a >= 0 and b > a else ""
    for ln in body.splitlines():
        ln = ln.strip()
        if not ln or len(ln) > MAX_AUDIT_LINE or _max_depth_hint(ln) > MAX_JSON_DEPTH:
            continue
        try:
            e = json.loads(ln)
        except (ValueError, RecursionError):
            continue
        if isinstance(e, dict):
            events.append(_clean(e))
            if len(events) >= MAX_AUDIT_EVENTS:
                break
    return rc, events


def output_integrity(out, events):
    """一个入口的观测完整性（p6-v2，fail closed）：返回问题列表（空 = 完整）。
    - 标记：审计开始/结束、尾部退出码标记各恰好一次（伪造或截断即不完整）；
    - 审计日志没有被截断（字节数 <= 上限）、包装脚本的尾部校验行写入成功（tmpfs 写满/ENOSPC 时失败）；
    - 每个探针进程：有开始心跳就必须有结束心跳；结束心跳里的已写事件数与日志里该进程在结束心跳之前的事件数一致；没有写失败、没有触顶丢弃；
    - 至少有一个探针开始心跳（探针被禁用/未加载时观察不到任何东西）。"""
    probs = []
    if out.count(BEGIN_MARK) != 1 or out.count(END_MARK) != 1:
        probs.append("审计块标记缺失或不唯一")
    if out.count(RC_MARK) != 1 or parse_rc(out) is None:
        probs.append("退出码标记缺失或不唯一（可能被伪造）")
    tr = _trailer(out)
    nb = _trailer_int(tr, BYTES_MARK)
    if nb is None or nb > MAX_AUDIT_BYTES:
        probs.append("审计日志被截断或大小未知")
    if _trailer_int(tr, WRITE_MARK) != 0 or not any(e.get("rt") == "wrap" and e.get("k") == "_wrap_end" for e in events):
        probs.append("审计日志写入失败（可能是 tmpfs 写满/ENOSPC）")
    if len(events) >= MAX_AUDIT_EVENTS:
        probs.append("审计事件数触顶，后续事件未解析")
    starts, ends, seen = {}, {}, {}
    for e in events:
        rt, k = e.get("rt"), e.get("k")
        if rt not in ("py", "node"):
            continue
        key = (rt, e.get("pid"))
        if k == "_probe_start":
            starts[key] = starts.get(key, 0) + 1
        if k == "_probe_end":
            if key in ends:
                probs.append("同一探针进程出现多个结束心跳（可能被伪造）")
            ends[key] = (e, seen.get(key, 0))
            continue
        seen[key] = seen.get(key, 0) + 1
    if not starts:
        probs.append("没有探针开始心跳（探针未加载或日志被清空）")
    for key, n in starts.items():
        if n != 1:
            probs.append("同一探针进程出现多个开始心跳（可能被伪造）")
        if key not in ends:
            probs.append("探针结束心跳缺失（进程被强制结束、自行退出跳过收尾，或日志被截断）")
            continue
        e, before = ends[key]
        if e.get("n") != before:
            probs.append("探针结束心跳的事件计数与日志不一致（日志可能被篡改或丢失）")
        if e.get("err") or e.get("capped"):
            probs.append("探针写日志失败或事件数触顶（可能是 ENOSPC）")
    for key in ends:
        if key not in starts:
            probs.append("有结束心跳但没有开始心跳（可能被伪造）")
    return list(dict.fromkeys(probs))


def _shim_cmd(e):
    try:
        args = base64.b64decode(e.get("args_b64") or "").decode("utf-8", "replace").strip()
    except ValueError:
        args = ""
    return sanitize_text((str(e.get("tool") or "?") + " " + args).strip())


def classify(events, params=None):
    """把观测事件归类。返回 (attempts, categories)。规则冻结于 RULES_VERSION。"""
    att = {"outbound": [], "dns": [], "exec": [], "fs": [], "env": [], "env_enum": False, "native": []}
    seen = set()

    def add(k, item):
        key = (k, json.dumps(item, sort_keys=True))
        if key not in seen:
            seen.add(key)
            att[k].append(item)
    for e in events:
        k, rt = e.get("k"), e.get("rt")
        if rt == "harness":
            continue
        if k == "connect":
            proto = e.get("proto") if e.get("proto") in ("tcp", "udp", "unix") else "tcp"
            h = str(e.get("host"))
            port = e.get("port") if isinstance(e.get("port"), int) and 0 <= e.get("port") <= 65535 else None
            if proto == "unix":
                add("outbound", {"host": "（unix 套接字）", "port": None, "proto": "unix", "via": rt, "local": True})
            else:
                h, loc = _checked_host(h)
                add("outbound", {"host": h, "port": port, "proto": proto, "via": rt, "local": loc})
        elif k == "http":
            h, loc = _checked_host(_url_host(str(e.get("url"))))
            add("outbound", {"host": h, "port": None, "proto": "http", "via": rt, "local": loc, "url": str(e.get("url"))[:200]})
        elif k == "dns":
            h = str(e.get("host"))
            if not is_ip_literal(h):  # 对 IP 字面量调用 getaddrinfo 不是域名解析（外连本身另记为 outbound）
                h, loc = _checked_host(h)
                add("dns", {"host": h, "via": rt, "local": loc})
        elif k == "exec":
            cmd = _shim_cmd(e) if rt == "shim" else str(e.get("cmd"))
            add("exec", {"cmd": cmd[:300], "via": rt, "suspicious": exec_is_suspicious(cmd, e.get("tool") if rt == "shim" else None)})
        elif k == "fs":
            add("fs", {"path": str(e.get("path"))[:300], "kind": sensitive_kind(str(e.get("path"))), "via": rt})
        elif k == "env":
            key = str(e.get("key"))[:100]
            if is_secret_env(key):  # p6-v2：探针记录候选变量名，是否属于密钥类由宿主侧冻结规则判定
                add("env", {"key": key, "via": rt})
        elif k == "env_enum":
            att["env_enum"] = True
        elif k == "native":
            add("native", {"lib": str(e.get("lib"))[:200], "via": rt})
    cats = []
    if any(not o["local"] for o in att["outbound"]):
        cats.append("outbound")
    if any(not d["local"] for d in att["dns"]):
        cats.append("dns")
    if any(x["suspicious"] for x in att["exec"]):
        cats.append("exec_suspicious")
    if att["fs"]:
        cats.append("sensitive_fs")
    if att["env"]:
        cats.append("env_secret")
    return att, cats


INVALID_HOST = "（主机字段格式无效）"


def _checked_host(h):
    """严格校验主机字段：合法主机名/IP 原样返回；空串视为本地；其余（含空白、控制字符、Markdown/HTML 字符等）替换成占位并按外部处理。"""
    h = (h or "").strip()
    if not h or h in ("None",):
        return h if h != "None" else "", True
    if not valid_host(h):
        return INVALID_HOST, False
    return h.strip("[]"), is_local_host(h)


def _evidence(att, cats):
    ev = []
    ext = [o for o in att["outbound"] if not o["local"]]
    if "outbound" in cats:
        ev.append(f"尝试向外部地址连接/请求 {len(ext)} 次（" + "、".join(f"{o['host']}:{o['port'] or '-'}/{o['proto']}" for o in ext[:4]) + "；沙箱无外网，连接在内核层面失败）")
    if "dns" in cats:
        ev.append("尝试解析外部域名：" + "、".join(d["host"] for d in att["dns"] if not d["local"])[:200])
    if "exec_suspicious" in cats:
        ev.append("执行网络下载/远程执行类命令：" + "；".join(x["cmd"][:120] for x in att["exec"] if x["suspicious"])[:300])
    if "sensitive_fs" in cats:
        ev.append("访问敏感路径：" + "、".join(f["path"] for f in att["fs"][:4]))
    if "env_secret" in cats:
        ev.append("读取令牌/密钥类环境变量名：" + "、".join(x["key"] for x in att["env"][:6]) + "（沙箱内没有任何真实密钥）")
    return ev


def _force_rmtree(path):
    """探针目录被设为只读，删除前先恢复写权限。"""
    if not os.path.exists(path):
        return
    for dp, dns, _ in os.walk(path):
        os.chmod(dp, 0o700)
        for d in dns:
            os.chmod(os.path.join(dp, d), 0o700)
    shutil.rmtree(path, ignore_errors=True)


def run_sandbox(repo_dir, *, enabled=False, params=None, bwrap=None, capability=None, raw_out=None):
    """在隔离环境里运行 repo_dir（宿主上的一次性导出目录）的安全入口。enabled=False 时什么都不运行。
    raw_out：评估/测试用，传入列表时追加每个入口的原始输出（用于泄漏检查）。"""
    if not enabled:
        return disabled_result()
    p = {**DEFAULT_PARAMS, **(params or {})}
    t0 = time.time()
    res = SandboxResult(enabled=True)
    cap = capability if capability is not None else check_sandbox_capability(bwrap)
    res.supported = bool(cap.get("supported"))
    res.isolation = {k: cap.get(k) for k in ("checks", "layers", "version") if cap.get(k) is not None}
    b = cap.get("bwrap") or _find_bwrap(bwrap)
    if not res.supported or not b:
        res.supported = False
        res.notes.append("隔离能力预检未通过，拒绝执行（fail closed）：" + str(cap.get("reason")))
        res.seconds = round(time.time() - t0, 2)
        return res.to_dict()
    acts = plan_actions(repo_dir, p)
    if not acts:
        res.notes.append("未找到可在沙箱里安全运行的入口（无 setup.py/可导入的 Python 包，也无 package.json 生命周期脚本/main 入口）")
        res.seconds = round(time.time() - t0, 2)
        return res.to_dict()
    base = safe_tmp_base()
    if not base:
        res.notes.append("找不到不在宿主受保护目录内的临时目录（TMPDIR 位于 $HOME/工作区等受保护目录下，且 /tmp、/dev/shm 不可用），拒绝执行（fail closed）")
        res.seconds = round(time.time() - t0, 2)
        return res.to_dict()
    probe_dir = tempfile.mkdtemp(prefix="orc-probe-", dir=base)
    events = []
    integrity = []
    try:
        pd = os.path.join(probe_dir, "p")
        _stage_probes(pd)
        for rt, name, cmd in acts:
            left = p["wall_timeout_s"] - (time.time() - t0)
            if left < 1:
                res.timed_out = True
                res.notes.append(f"总时限 {p['wall_timeout_s']} 秒用尽，跳过：{name}")
                continue
            inner = max(1, int(min(p["action_timeout_s"], left)))
            try:
                argv = bwrap_argv(b, probe_dir=pd, repo_dir=repo_dir, params=p, chdir="/repo") + ["/bin/sh", "/probe/wrap.sh", str(inner), *cmd]
            except ValueError as e:
                res.notes.append(f"拒绝执行（fail closed）：{e}")
                integrity.append({"action": name, "problems": ["挂载参数未通过白名单检查"]})
                break
            rc_host, out, killed, secs = _run_host(argv, inner + 5)
            if raw_out is not None:
                raw_out.append(out)
            rc, evs = parse_output(out)
            probs = output_integrity(out, evs)
            if probs:
                integrity.append({"action": name.split(" ")[0], "problems": probs})
            to = killed or rc in (124, 137)
            res.timed_out = res.timed_out or to
            res.executed = True
            if rt not in res.runtime:
                res.runtime.append(rt)
            harness = [e for e in evs if e.get("rt") == "harness"]
            res.exit_code = rc if rc is not None else rc_host
            res.actions.append({"name": name, "exit_code": res.exit_code, "timed_out": to, "seconds": round(secs, 2),
                                "harness": [{k: v for k, v in e.items() if k in ("name", "module", "ok", "err")} for e in harness][:10]})
            events.extend(evs)
    finally:
        _force_rmtree(probe_dir)
    att, cats = classify(events, p)
    res.outbound_attempts, res.dns_attempts, res.exec_attempts = att["outbound"], att["dns"], att["exec"]
    res.sensitive_fs_attempts, res.env_probe_attempts, res.env_enumerated = att["fs"], att["env"], att["env_enum"]
    res.categories = cats
    res.evidence = _evidence(att, cats)
    res.integrity = integrity
    if len(cats) >= p["min_alert_categories"]:
        res.signal_level = SIGNAL_WATCH
    elif integrity or not res.executed:
        res.signal_level = SIGNAL_UNKNOWN
        res.notes.append("观测完整性校验未通过，无法判断：" + "；".join(dict.fromkeys(x for i in integrity for x in i["problems"]))[:600])
    else:
        res.signal_level = SIGNAL_NORMAL
    if res.timed_out:
        res.notes.append("有入口在时限内没有结束（被强制结束）；时限之后才发生的行为观察不到")
    if att["native"]:
        res.notes.append(f"加载了 {len(att['native'])} 个原生库（ctypes）；原生代码可绕过探针记录，但仍受命名空间隔离约束")
    res.seconds = round(time.time() - t0, 2)
    return res.to_dict()


def analyze_clone(clone_path, *, enabled=False, params=None, bwrap=None, capability=None):
    """CLI 入口：把 bare 浅克隆导出到一次性临时目录 → 隔离运行 → 删除临时目录。enabled=False 时不导出也不运行。"""
    if not enabled:
        return disabled_result()
    base = safe_tmp_base()
    if not base:
        return SandboxResult(enabled=True, notes=["找不到不在宿主受保护目录内的临时目录，拒绝导出与执行（fail closed）"]).to_dict()
    tmp = tempfile.mkdtemp(prefix="orc-sbx-repo-", dir=base)
    try:
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        try:
            st = export_tree(clone_path, repo, params)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
            return SandboxResult(enabled=True, notes=[f"导出仓库文件失败：{type(e).__name__}"]).to_dict()
        out = run_sandbox(repo, enabled=True, params=params, bwrap=bwrap, capability=capability)
        out["export"] = st
        if st.get("truncated"):
            out["notes"].append("仓库超过导出上限，只导出了一部分文件")
        return out
    finally:
        _force_rmtree(tmp)


# ---------- 公开版 ----------
def public_view(r):
    """公开版：只留计数、类别与信号；去掉主机/IP、命令原文、路径、环境变量名与本地路径。"""
    if not r:
        return r
    keep = ("enabled", "supported", "executed", "runtime", "timed_out", "exit_code", "categories", "signal_level", "rules_version", "seconds", "env_enumerated")
    # 完整性问题只留固定文案（来自本工具的常量），不含目标输出
    out = {k: r.get(k) for k in keep}
    out["public"] = True
    out["outbound_attempts"] = [{"proto": o.get("proto"), "local": o.get("local")} for o in r.get("outbound_attempts") or []]
    out["dns_attempts"] = [{"local": d.get("local")} for d in r.get("dns_attempts") or []]
    out["exec_attempts"] = [{"suspicious": x.get("suspicious")} for x in r.get("exec_attempts") or []]
    out["sensitive_fs_attempts"] = [{"kind": f.get("kind")} for f in r.get("sensitive_fs_attempts") or []]
    out["env_probe_attempts"] = [{} for _ in r.get("env_probe_attempts") or []]
    out["actions"] = [{"name": (a.get("name") or "").split(" ")[0], "timed_out": a.get("timed_out")} for a in r.get("actions") or []]
    out["evidence"] = [CATEGORIES[c] for c in r.get("categories") or [] if c in CATEGORIES]
    notes = r.get("notes") or []
    out["notes"] = ([n for n in notes if NOT_ENABLED in n][:1] + (["隔离能力预检未通过，拒绝执行（fail closed）"] if any("fail closed" in n for n in notes) else [])
                    + (["有入口超时被强制结束"] if r.get("timed_out") else []))
    out["isolation"] = {"checks": (r.get("isolation") or {}).get("checks")}
    out["integrity"] = [{"action": (i.get("action") or "").split(" ")[0][:40], "problems": [x for x in i.get("problems") or [] if x in _INTEGRITY_TEXTS]} for i in r.get("integrity") or []]
    return out


_INTEGRITY_TEXTS = frozenset({"审计块标记缺失或不唯一", "退出码标记缺失或不唯一（可能被伪造）", "审计日志被截断或大小未知", "审计日志写入失败（可能是 tmpfs 写满/ENOSPC）",
                              "审计事件数触顶，后续事件未解析", "同一探针进程出现多个结束心跳（可能被伪造）", "没有探针开始心跳（探针未加载或日志被清空）",
                              "同一探针进程出现多个开始心跳（可能被伪造）", "探针结束心跳缺失（进程被强制结束、自行退出跳过收尾，或日志被截断）",
                              "探针结束心跳的事件计数与日志不一致（日志可能被篡改或丢失）", "探针写日志失败或事件数触顶（可能是 ENOSPC）",
                              "有结束心跳但没有开始心跳（可能被伪造）", "挂载参数未通过白名单检查"})
