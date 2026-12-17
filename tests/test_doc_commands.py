"""文档命令在 CI 里真实执行：README.md、README.en.md、docs/faq.md 里所有 oss-repo-checkup 命令都必须位于带标记的代码块中。

- <!-- doc-commands: offline --> 之后的 bash 代码块：原样执行（离线示例数据，不联网）；
- <!-- doc-commands: live --> 之后的 bash 代码块：追加 --dry-run 执行（只校验参数与打印计划，不联网）；
- 行尾注释里的 exit=N 或 exit=N|M 是期望退出码（默认 0）；--out 被改写到临时目录，并追加临时 --cache 与 HOME。
"""
import os
import re
import shlex
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ("README.md", "README.en.md", os.path.join("docs", "faq.md"))
BLOCK_RX = re.compile(r"(?:<!--\s*doc-commands:\s*(offline|live)\s*-->\s*\n)?```bash\n(.*?)```", re.S)


def extract(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        text = f.read()
    out = []
    for mode, body in BLOCK_RX.findall(text):
        for ln in body.splitlines():
            s = ln.strip()
            if s.startswith("oss-repo-checkup ") or s == "oss-repo-checkup":
                cmd, _, comment = s.partition("#")
                m = re.search(r"exit=([\d|]+)", comment)
                codes = {int(x) for x in m.group(1).split("|")} if m else {0}
                out.append((path, mode or None, cmd.strip(), codes))
    return out


ALL = [c for d in DOCS for c in extract(d)]


def test_every_documented_command_is_tagged_and_coverage_is_broad():
    untagged = [c for c in ALL if c[1] is None]
    assert not untagged, f"文档里有未标记的 oss-repo-checkup 命令（请放进 doc-commands 代码块）：{untagged}"
    joined = " ".join(c[2] for c in ALL)
    for needle in ("--help", "inspect --from-metrics", "--blocks", "compare", "--public", "--sandbox"):
        assert needle in joined, needle
    assert sum(1 for c in ALL if c[1] == "offline") >= 10 and sum(1 for c in ALL if c[1] == "live") >= 5


def _argv(cmd, tmp, mode):
    args = shlex.split(cmd)[1:]
    if "--help" in args or "-h" in args or "--version" in args:
        return args
    if "--out" in args:
        i = args.index("--out")
        args[i + 1] = os.path.join(tmp, args[i + 1])
    else:
        args += ["--out", os.path.join(tmp, "out")]
    args += ["--cache", os.path.join(tmp, "cache")]
    if mode == "live":
        args.append("--dry-run")
    return args


@pytest.mark.parametrize("doc,mode,cmd,codes", ALL, ids=[f"{c[0]}:{c[2][:60]}" for c in ALL])
def test_documented_command_runs(doc, mode, cmd, codes, tmp_path):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PYTHONPATH": ROOT, "LC_ALL": "C.UTF-8"}
    p = subprocess.run([sys.executable, "-m", "oss_repo_checkup", *_argv(cmd, str(tmp_path), mode)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert p.returncode in codes, f"{doc}: {cmd} → 退出码 {p.returncode}，期望 {codes}\nstdout:\n{p.stdout[-1500:]}\nstderr:\n{p.stderr[-1500:]}"
    if p.returncode == 4:
        assert "错误" in p.stderr  # 参数错误一定给出可操作的提示
    if mode == "live" and p.returncode == 0:
        assert "[计划]" in p.stdout and "未发任何请求" in p.stdout
