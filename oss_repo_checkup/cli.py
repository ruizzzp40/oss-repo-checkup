"""命令行：oss-repo-checkup inspect OWNER/REPO [--blocks A,B,C,D] [--public] [--sandbox] ｜ oss-repo-checkup compare 输入1 输入2 … [--public]
旧用法 oss-repo-checkup OWNER/REPO 等同于 inspect。退出码见 EXIT_CODES_TEXT：0 完整；1 运行错误；2 部分数据；3 限流头矛盾；4 参数/输入错误；5 环境不满足。"""
import argparse
import json
import os
import random
import re
import statistics as st
import subprocess
import sys
from datetime import UTC, datetime

from . import __version__
from . import activity as ACT
from . import analyze as A
from . import forks as FK
from . import originality as OR
from . import popularity as PO
from . import profile as PF
from . import sandbox as SB
from . import security as SEC
from . import vulndb as VD
from .card import build_card
from .client import BudgetExhausted, Client, QuotaInconsistent
from .collect import Collector
from .gitclone import commit_count, git_log_raw, safe_clone
from .publicmode import publicize, save_mapping
from .report import build_signals, charts, render
from .sanitize import render_terminal, render_untrusted
from .util import Pseudo, now_iso, set_report_tz

LOG_MAX = 100_000  # git log 最多读取的提交数；更早的提交被截断时在报告里标明

PLANS = {
    # 未认证（60 次/小时）：每仓库约 27 次 core 调用
    "lite": {"star_pages": 5, "spike_pages": 1, "fork_spread_pages": 6, "fork_newest_pages": 2, "star_users": 6,
             "spike_users": 2, "fork_users": 4, "candidates": 2, "candidate_tree": False, "history_pages": 12},
    # 单 token（5000 次/小时）
    "standard": {"star_pages": 30, "spike_pages": 3, "fork_spread_pages": 20, "fork_newest_pages": 3, "star_users": 200, "spike_users": 100,
                 "fork_users": 60, "candidates": 8, "candidate_tree": True, "history_pages": 40},
}


def get_token(allow_gh):
    t = os.environ.get("GITHUB_TOKEN")
    if t:
        return t.strip(), "GITHUB_TOKEN"
    if allow_gh:
        try:
            r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=20)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip(), "gh auth token"
        except (OSError, subprocess.SubprocessError):
            return None, "unauthenticated"
    return None, "unauthenticated"


def _collect_profile(a, owner, repo, meta, health, activity, col):
    """块 B：第二次克隆（--depth 1，含文件内容；只做静态读取，不执行任何仓库代码）。失败时返回 available=False 与原因，卡片里该项标为「无法判断」。"""
    if a.no_clone:
        return {"available": False, "reason": "用户指定 --no-clone"}
    res = safe_clone(owner, repo, a.cache, depth=1, max_age_s=86400)
    if not res.usable:
        col.notes.append(f"块 B 仓库文件不可用：{res.unknown_reason()}")
        return {"available": False, "reason": res.unknown_reason()}
    try:
        prof = PF.collect_profile(res.path, owner, repo, meta, health, activity=activity, clone_info={"status": res.status, "size_bytes": res.size_bytes, "seconds": round(res.seconds, 1), "depth": 1})
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
        col.notes.append(f"块 B 读取失败：{e}")
        return {"available": False, "reason": f"读取失败：{e}"}
    prof["available"] = True
    return prof


def _collect_originality(a, owner, repo, meta, recs, cands, col, pseudo, max_cands=3, max_cand_kb=50_000):
    """A1：目标仓库历史特征 + 与最多 3 个更早的候选仓库做代码指纹比较（候选只做 --depth 1 安全浅克隆，大小上限 50MB；只读文本）。"""
    if a.no_clone:
        return {"available": False, "reason": "用户指定 --no-clone", "history": None, "history_flags": [], "rows": []}
    res = safe_clone(owner, repo, a.cache, depth=1, max_age_s=86400)
    if not res.usable:
        return {"available": False, "reason": res.unknown_reason(), "history": None, "history_flags": [], "rows": []}
    try:
        tfiles = OR.load_files(res.path)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
        return {"available": False, "reason": f"读取失败：{e}", "history": None, "history_flags": [], "rows": []}
    older = [c for c in cands if c.get("full_name") and c["created_at"] < meta["created_at"] and (c.get("size") or 0) <= max_cand_kb][:max_cands]

    def load(cd):
        o, r = cd["full_name"].split("/", 1)
        rr = safe_clone(o, r, a.cache, depth=1, api_size_kb=cd.get("size"), max_age_s=86400)
        try:
            return OR.load_files(rr.path) if rr.usable else None
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            return None
    out = OR.analyze(meta, recs, tfiles, older, load, pseudo)
    out["cands_considered"] = len(cands)
    out["cands_older"] = len(older)
    return out


def _collect_deps(a, owner, repo, client):
    """C1：读浅克隆里的锁文件/清单 → OSV。克隆 depth=1，只当文本读；OSV 请求只带包名与版本。"""
    if a.no_clone:
        return {"available": False, "reason": "用户指定 --no-clone"}
    res = safe_clone(owner, repo, a.cache, depth=1, max_age_s=86400)
    if not res.usable:
        return {"available": False, "reason": res.unknown_reason()}
    return VD.analyze_repo(client, res.path)


def _collect_security(a, owner, repo, releases):
    """C2/C3/C4：读浅克隆里的文本文件做静态规则检查（不执行任何仓库代码）；release 资产只用 API 已返回的名称与大小。"""
    if a.no_clone:
        return {"available": False, "reason": "用户指定 --no-clone"}
    res = safe_clone(owner, repo, a.cache, depth=1, max_age_s=86400)
    if not res.usable:
        return {"available": False, "reason": res.unknown_reason()}
    return SEC.analyze_repo(res.path, releases=releases)


def _collect_sandbox(a, owner, repo):
    """C5（P6，可选，默认关闭）：只有显式 --sandbox 才把浅克隆导出到一次性临时目录，在 bubblewrap 隔离沙箱里运行安装/导入入口。
    隔离预检不通过时拒绝执行（fail closed）；任何情况下都不在宿主上直接运行目标代码。"""
    if not a.sandbox:
        return SB.disabled_result()
    if a.no_clone:
        return SB.SandboxResult(enabled=True, notes=["用户指定 --no-clone，没有可运行的仓库文件"]).to_dict()
    res = safe_clone(owner, repo, a.cache, depth=1, max_age_s=86400)
    if not res.usable:
        return SB.SandboxResult(enabled=True, notes=[f"仓库文件不可用：{res.unknown_reason()}"]).to_dict()
    return SB.analyze_clone(res.path, enabled=True)


EXIT_OK, EXIT_ERROR, EXIT_PARTIAL, EXIT_QUOTA, EXIT_USAGE, EXIT_ENV = 0, 1, 2, 3, 4, 5
BLOCK_IDS = ("A", "B", "C", "D")
SUBCOMMANDS = ("inspect", "compare")
# --from-metrics 读入的 repo 字段：只接受 OWNER/REPO（GitHub 允许的字符）或公开版假名 project_xxxxxx，防止 ".." / 绝对路径穿越输出目录
METRICS_REPO_RX = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,38})/(?:[A-Za-z0-9_.-]{1,100})|project_[0-9a-f]{4,16}")
REPO_RX = re.compile(r"(?:https?://github\.com/)?([\w.-]{1,100})/([\w.-]{1,100}?)(?:\.git)?/?$")
MAX_REPO_SPEC = 300  # 仓库地址输入长度上限（防长输入回溯）
EXIT_CODES_TEXT = ("退出码：0 完成且数据完整；1 运行错误（如取不到仓库元数据、调用预算耗尽）；2 部分数据（报告照常生成，缺失项写明）；"
                   "3 限流配额头矛盾已停止；4 参数或输入错误（如 --blocks 无效、仓库地址无法解析、输入文件不存在）；"
                   "5 运行环境不满足（如 --sandbox 缺少 bubblewrap、非 Linux 或以 root 运行）。")
SANDBOX_NOTICE = ("实验性、尽力而为的 Linux 命名空间隔离（bubblewrap），不是恶意软件分析沙箱；不防内核/bwrap 0day。"
                  "建议只在专用虚拟机或一次性 CI runner 里使用，不要在保存生产密钥的日常电脑上对高度可疑的仓库运行。")
POSITIONING = "所有结论都是「信号」：附证据、方法与置信度，不是定论。"


class UsageError(Exception):
    """参数/输入/环境错误：打印可操作的提示，退出码 4（参数/输入）或 5（环境）。"""

    def __init__(self, msg, code=EXIT_USAGE):
        super().__init__(msg)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: 参数错误：{message}（用 --help 查看用法；退出码 {EXIT_USAGE}）\n")


def parse_blocks(spec):
    """--blocks：逗号分隔、不区分大小写；None/空 = 全部块。返回按 A,B,C,D 排序的元组。"""
    if spec is None:
        return BLOCK_IDS
    parts = [p.strip().upper() for p in str(spec).split(",") if p.strip()]
    bad = [p for p in parts if p not in BLOCK_IDS]
    if not parts or bad:
        raise UsageError((f"--blocks 含无效的块「{','.join(bad)}」" if bad else "--blocks 不能为空") +
                         "：可选 A（身份确认）、B（项目画像）、C（安全与隐私）、D（活跃与维护），逗号分隔、不区分大小写，例如 --blocks A,D")
    return tuple(b for b in BLOCK_IDS if b in parts)


def parse_repo(spec):
    s = (spec or "").strip()
    m = REPO_RX.match(s) if len(s) <= MAX_REPO_SPEC else None
    if not m or m.group(1) in (".", "..") or m.group(2) in (".", ".."):
        raise UsageError(f"无法解析仓库地址「{spec}」：请使用 OWNER/REPO 或 https://github.com/OWNER/REPO（目前只支持 GitHub 公开仓库）")
    return m.group(1), m.group(2)


def check_sandbox_host():
    """--sandbox 的早期环境检查（在任何网络请求之前）：非 Linux、root、缺少 bwrap 都直接拒绝（fail closed）。完整隔离预检仍在运行前执行。"""
    if not sys.platform.startswith("linux"):
        raise UsageError(f"--sandbox 只支持 Linux（当前平台 {sys.platform}）；本工具不会退回无隔离执行。可去掉 --sandbox 只做静态检查，"
                         "或在 Linux 专用虚拟机/一次性 CI runner 里运行。", EXIT_ENV)
    if SB.running_as_root():
        raise UsageError("拒绝以 root 身份运行 --sandbox：请改用普通用户（沙箱依赖非特权 user namespace），或去掉 --sandbox。", EXIT_ENV)
    if SB._find_bwrap() is None:
        raise UsageError("--sandbox 需要 bubblewrap（bwrap），但在 /usr/bin、/bin、/usr/local/bin 中没有找到。"
                         "安装：Debian/Ubuntu 用 sudo apt install bubblewrap，Fedora 用 sudo dnf install bubblewrap；"
                         "或去掉 --sandbox（默认不执行任何仓库代码）。本工具不会退回无隔离执行（fail closed）。", EXIT_ENV)


def _add_common_run_args(p):
    p.add_argument("--out", default=None, help="输出目录（inspect 默认 samples；compare 默认 samples/compare）")
    p.add_argument("--cache", default=os.path.expanduser("~/.oss-repo-checkup-cache"), help="缓存目录（默认 ~/.oss-repo-checkup-cache；重跑命中缓存不耗配额）")
    p.add_argument("--plan", choices=["auto", "lite", "standard"], default="auto", help="采样档位：auto＝有 token 用 standard，否则 lite（standard 需要 token）")
    p.add_argument("--blocks", metavar="A,B,C,D", help="只运行部分体检块（逗号分隔、不区分大小写，默认全部）。未选择的块在卡片上标「已跳过」，不是「无法判断」")
    p.add_argument("--max-core-calls", type=int, metavar="N", help="本次最多发 N 个 GitHub core 请求（硬上限）")
    p.add_argument("--no-wait", action="store_true", help="遇到限流不等待，直接以部分结果出报告")
    p.add_argument("--max-wait", type=int, default=3700, metavar="秒", help="按 X-RateLimit-Reset 等待的最长时间（默认 3700）")
    p.add_argument("--public", action="store_true", help="公开版：项目名/候选仓库名/描述/路径/域名假名化或去除（默认是含项目名的内部版）")
    p.add_argument("--no-clone", action="store_true", help="不克隆（块 B/C 与块 D 的 git 历史指标标为无法判断，只用 API）")
    p.add_argument("--use-gh-token", action="store_true", help="没有 GITHUB_TOKEN 时使用 gh auth token（仍是单一 token）")
    p.add_argument("--tz", metavar="TZ", help="报告与指标里时间戳的时区：UTC（默认，ISO 时间以 Z 结尾）、local、固定偏移如 +08:00，或 IANA 名如 Asia/Shanghai；也可用环境变量 OSS_REPO_CHECKUP_TZ")
    p.add_argument("--dry-run", action="store_true", help="只校验参数并打印将要执行的计划，不发任何网络请求、不克隆、不写文件")


def build_parser():
    fmt = argparse.RawDescriptionHelpFormatter
    ap = _Parser(prog="oss-repo-checkup", formatter_class=fmt,
                 description=f"GitHub 开源项目体检（oss-repo-checkup）。{POSITIONING}\n"
                             "子命令：inspect 体检单个仓库；compare 并列对比 2 个及以上仓库。旧用法 oss-repo-checkup OWNER/REPO 等同于 oss-repo-checkup inspect OWNER/REPO。",
                 epilog=EXIT_CODES_TEXT)
    ap.add_argument("--version", action="version", version=f"oss-repo-checkup {__version__}")
    sub = ap.add_subparsers(dest="command", metavar="{inspect,compare}", parser_class=_Parser)
    ins = sub.add_parser("inspect", formatter_class=fmt, help="体检单个仓库，输出 report.md / metrics.json / ledger.jsonl",
                         description=f"体检单个 GitHub 公开仓库（块 A 身份确认 / B 项目画像 / C 安全与隐私 / D 活跃与维护）。{POSITIONING}\n"
                                     "示例：oss-repo-checkup inspect OWNER/REPO --blocks A,D；离线重渲染：oss-repo-checkup inspect --from-metrics 路径/metrics.json --blocks C --public",
                         epilog=EXIT_CODES_TEXT)
    ins.add_argument("url", nargs="?", metavar="OWNER/REPO", help="仓库：OWNER/REPO 或 https://github.com/OWNER/REPO")
    _add_common_run_args(ins)
    ins.add_argument("--baseline", metavar="metrics.json", help="对照仓库的 metrics.json（用于账号类信号的对照）")
    ins.add_argument("--from-metrics", metavar="metrics.json", help="离线：从已有的 metrics.json 重新生成体检卡与报告（可配合 --blocks/--public），不发任何网络请求")
    ins.add_argument("--sandbox", action="store_true", default=False,
                     help="（可选，默认关闭，只作用于块 C 的 C5）在 bubblewrap 隔离沙箱里运行目标仓库的安装/导入入口并记录外连、执行命令、敏感读取；"
                          "隔离预检不通过即拒绝执行。风险提示：" + SANDBOX_NOTICE)
    cmp_ = sub.add_parser("compare", formatter_class=fmt, help="并列对比 2 个及以上仓库（Markdown 表格 + JSON）",
                          description=f"并列对比 2 个及以上仓库的关键信号（块 A/B/C/D）。{POSITIONING}\n"
                                      "输入可以是 inspect 输出的 metrics.json、包含 metrics.json 的输出目录，或 OWNER/REPO（会先在线体检，不含 --sandbox）。\n"
                                      "--public 时仓库一律写成 Repo 1 / Repo 2…，并去除名称、路径、URL 与域名。\n示例：oss-repo-checkup compare a/metrics.json b/metrics.json --public",
                          epilog=EXIT_CODES_TEXT)
    cmp_.add_argument("inputs", nargs="+", metavar="INPUT", help="metrics.json 文件、inspect 输出目录或 OWNER/REPO（至少 2 个）")
    _add_common_run_args(cmp_)
    return ap


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv = ["inspect", *argv]  # 兼容旧用法：oss-repo-checkup OWNER/REPO
    ap = build_parser()
    if not argv:
        ap.print_help(sys.stderr)
        return EXIT_USAGE
    a = ap.parse_args(argv)
    try:
        if getattr(a, "tz", None):
            try:
                set_report_tz(a.tz)
            except ValueError as e:
                raise UsageError(f"--tz：{e}", EXIT_USAGE) from None
        if a.command == "compare":
            return cmd_compare(a)
        return cmd_inspect(a)
    except UsageError as e:
        print(render_untrusted(f"oss-repo-checkup: 错误：{e}", limit=None, md=False), file=sys.stderr)
        return e.code


def _log(*x):
    """终端日志：所有参数先经 render_untrusted(md=False)——去掉 ANSI/OSC、\\r、零宽与双向控制符，防止仓库来源的文字伪造/覆盖终端内容。"""
    return print(*(render_untrusted(v, limit=None, md=False) for v in x), file=sys.stderr, flush=True)


def valid_metrics_repo(name):
    """metrics.json 里的 repo 字段是否安全可用作输出目录名（OWNER/REPO 或公开版假名；拒绝 . / .. 段、绝对路径、反斜杠等）。"""
    if not isinstance(name, str) or not METRICS_REPO_RX.fullmatch(name):
        return False
    return not any(seg in (".", "..") or seg.startswith(".") and set(seg) == {"."} for seg in name.split("/"))


def _token_hint(token, plan):
    if token:
        return
    if plan == "standard":
        raise UsageError("--plan standard 需要 token：请 export GITHUB_TOKEN=<只读 token，公开仓库无需任何权限>，或加 --use-gh-token，或改用 --plan lite")
    _log("[提示] 未检测到 GITHUB_TOKEN：以未认证 lite 档运行（60 次/小时，部分数据可能截断，退出码可能为 2）。"
         "建议 export GITHUB_TOKEN=<只读 fine-grained token，公开仓库无需任何权限>，或加 --use-gh-token。")


def cmd_inspect(a):
    blocks = parse_blocks(a.blocks)
    if a.out is None:
        a.out = "samples"
    if a.sandbox and "C" not in blocks:
        raise UsageError(f"--sandbox 只作用于块 C（C5 动态沙箱），但 --blocks 只选了 {','.join(blocks)}：请加上 C（如 --blocks C 或 --blocks {','.join(blocks)},C），或去掉 --sandbox")
    if a.from_metrics:
        if a.url:
            raise UsageError("--from-metrics 与仓库地址二选一：离线重渲染不需要仓库地址")
        if a.sandbox:
            raise UsageError("--from-metrics 是离线重渲染，不运行任何代码；--sandbox 只能用于在线体检（oss-repo-checkup inspect OWNER/REPO --sandbox）")
        if a.baseline:
            raise UsageError("--from-metrics 不支持 --baseline（对照数据保留在原 metrics.json 里）")
        if a.dry_run:
            print(f"[计划] 离线重渲染 {render_untrusted(a.from_metrics, md=False)}｜块 {','.join(blocks)}｜{'公开版' if a.public else '内部版'}｜输出 {a.out}｜不发网络请求")
            return EXIT_OK
        return _inspect_offline(a, blocks)
    if not a.url:
        raise UsageError("缺少仓库地址：oss-repo-checkup inspect OWNER/REPO（或用 --from-metrics 路径/metrics.json 离线重渲染）")
    owner, repo = parse_repo(a.url)
    if a.baseline and not os.path.exists(a.baseline):
        raise UsageError(f"--baseline 文件不存在：{a.baseline}")
    if a.sandbox:
        check_sandbox_host()
    if a.dry_run:
        tok = "GITHUB_TOKEN（已设置）" if os.environ.get("GITHUB_TOKEN") else ("将尝试 gh auth token" if a.use_gh_token else "未认证（lite 档）")
        print(f"[计划] inspect {owner}/{repo}｜块 {','.join(blocks)}｜{'公开版' if a.public else '内部版'}｜沙箱 {'开启（C5）' if a.sandbox else '关闭（默认）'}｜"
              f"克隆 {'否' if a.no_clone else '是（只读浅克隆）'}｜认证 {tok}｜输出 {a.out}｜--dry-run：未发任何请求")
        return EXIT_OK
    if a.sandbox:
        _log("[警告] --sandbox：" + SANDBOX_NOTICE)
    return _inspect_live(a, owner, repo, blocks)[0]


def _strip_blocks(m, blocks):
    """离线重渲染时去掉未选择块的数据，保证「已跳过」的块不会被渲染。"""
    drop = {"A": ("stars", "star_history", "forks", "fork_classes", "star_accounts", "fork_accounts", "batch", "fork_timeline", "fork_batch",
                  "impersonation", "popularity", "originality"),
            "B": ("profile",), "C": ("deps", "security", "sandbox"), "D": ("activity",)}
    for b, keys in drop.items():
        if b not in blocks:
            for k in keys:
                m.pop(k, None)
    m["blocks"] = list(blocks)
    return m


def _inspect_offline(a, blocks):
    p = a.from_metrics
    if os.path.isdir(p):
        p = os.path.join(p, "metrics.json")
    if not os.path.isfile(p):
        raise UsageError(f"找不到 metrics.json：{a.from_metrics}（请先运行 oss-repo-checkup inspect OWNER/REPO 生成，或指向其输出目录）")
    try:
        with open(p, encoding="utf-8") as f:
            m = json.load(f)
    except (OSError, ValueError) as e:
        raise UsageError(f"无法读取 {a.from_metrics}：{type(e).__name__}（需要 oss-repo-checkup inspect 生成的 metrics.json）") from e
    if not isinstance(m, dict) or not {"repo", "meta", "api"} <= set(m):
        raise UsageError(f"{a.from_metrics} 不是 oss-repo-checkup inspect 生成的 metrics.json（缺少 repo/meta/api 字段）")
    if not valid_metrics_repo(m.get("repo")):
        raise UsageError(f"{a.from_metrics} 的 repo 字段不是合法的 OWNER/REPO（拒绝 ..、绝对路径或特殊字符，防止写到输出目录之外）")
    from .card import selected_blocks
    have = selected_blocks(m)
    eff = tuple(b for b in blocks if b in have)
    if not eff:
        raise UsageError(f"源 metrics 只含块 {','.join(have)} 的数据，无法渲染所选的块 {','.join(blocks)}")
    if eff != blocks:
        _log(f"[提示] 源 metrics 没有块 {','.join(b for b in blocks if b not in have)} 的数据（原运行未选择），只渲染块 {','.join(eff)}")
    m = _strip_blocks(m, eff)
    pseudo = Pseudo(a.cache)
    if a.public and m.get("audience") != "public":
        if m.get("deps"):
            m["deps"] = VD.public_view(m["deps"])
        if m.get("security"):
            m["security"] = SEC.public_view(m["security"])
        if m.get("sandbox"):
            m["sandbox"] = SB.public_view(m["sandbox"])
        if (m.get("profile") or {}).get("available"):
            m["profile"] = PF.public_view(m["profile"])
        m, mapping = publicize(m, pseudo)
        save_mapping(a.cache, mapping)
        _drop_series(m)
    signals = build_signals(m, m.get("baseline"))
    m["signals"] = signals
    card = build_card(m, signals)
    m["card"] = card.to_dict()
    outdir = os.path.join(a.out, m["repo"].replace("/", "__"))
    if not valid_metrics_repo(m["repo"]) or os.path.dirname(os.path.realpath(outdir)) != os.path.realpath(a.out):
        raise UsageError("输出目录不在 --out 之内，拒绝写入")
    os.makedirs(outdir, exist_ok=True)
    md = render(m, signals, [], card)
    with open(os.path.join(outdir, "report.md"), "w", encoding="utf-8") as f:
        f.write(md)
    with open(os.path.join(outdir, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=1, default=str)
    _log(f"[完成] {outdir}/report.md｜离线重渲染（0 次网络请求；图表不重画）｜块 {','.join(eff)}")
    return EXIT_PARTIAL if m.get("partial") else EXIT_OK


def _inspect_live(a, owner, repo, blocks):
    """在线体检；只采集/计算所选的块。仓库元数据与健康度（health）是多个块共用的基础数据，总会读取。返回 (退出码, 输出目录)。"""
    sel = set(blocks)
    doA, doB, doC, doD = ("A" in sel), ("B" in sel), ("C" in sel), ("D" in sel)
    token, src = get_token(a.use_gh_token)
    _token_hint(token, a.plan)
    plan_name = a.plan if a.plan != "auto" else ("standard" if token else "lite")
    plan = PLANS[plan_name]
    log = _log
    c = Client(a.cache, token=token, max_core_calls=a.max_core_calls, wait=not a.no_wait, max_wait_s=a.max_wait, log=log)
    log(f"[开始] {owner}/{repo}｜认证：{src}｜档位：{plan_name}｜块：{','.join(blocks)}｜限额：{c.refresh_rate()}")
    pseudo = Pseudo(a.cache)
    col = Collector(c, owner, repo, plan, log=log)
    rng = random.Random(f"{owner}/{repo}")

    meta = col.meta()
    base = None
    if getattr(a, "baseline", None) and os.path.exists(a.baseline):
        with open(a.baseline, encoding="utf-8") as f:
            base = json.load(f)

    fev, fpick = [], []
    if doA:
        sg = col.stargazers(meta["stargazers_count"])
        sh = col.star_history(plan["history_pages"])
        fk = col.forks(meta["forks_count"], plan["fork_spread_pages"], plan["fork_newest_pages"])
        # 不做 stargazer 账号画像（第三方列表 403，本工具不请求）；只对 fork 账号做聚合抽样，原 star 账号预算让给 forker
        fev = [{"id": x["owner_id"], "at": x["created_at"]} for s in ("oldest", "newest") for items in fk[s].values() for x in items if x.get("owner_id")]
        n_fu = plan["fork_users"] + plan["star_users"] + plan["spike_users"]
        fpick = rng.sample(fev, min(n_fu, len(fev)))
    health = col.health()
    now = datetime.now(UTC)
    resp_sample = col.response_sample(now, meta=meta) if doD else None
    recs, gcount, clone_info = None, None, {"status": "skipped", "reason": "用户指定 --no-clone"}
    if doD and not a.no_clone:
        res = safe_clone(owner, repo, a.cache, filter="tree:0", max_age_s=86400)
        clone_info = {"status": res.status, "size_bytes": res.size_bytes, "seconds": round(res.seconds, 1), "reason": res.reason, "filter": "tree:0"}
        if res.usable:
            try:
                recs = ACT.parse_log(git_log_raw(res.path, max_count=LOG_MAX), pseudo.salt)
                gcount = commit_count(res.path)
            except (RuntimeError, ValueError, subprocess.SubprocessError, OSError) as e:
                clone_info["reason"] = f"读取提交历史失败：{e}"
                col.notes.append(f"git 提交历史读取失败：{e}")
        else:
            col.notes.append(f"git 提交历史不可用：{res.unknown_reason()}")
    target_readme = col._safe("目标仓库 README", lambda: col.readme(col.base)) if (doA or doD) else None
    cands = []
    metrics = {
        "repo": f"{owner}/{repo}", "generated_at": now_iso(),
        "plan_name": plan_name, "plan": plan, "meta": meta, "blocks": list(blocks),
        "target_exec": A.target_exec_check(health.get("releases")),
        "health": A.analyze_health(meta, health),
        "baseline_repo": base["repo"] if base else None,
        "notes": col.notes,
    }
    if doA:
        cand_res = col.impersonation_candidates(meta)
        cands, n_matched = A.pick_candidates(meta, cand_res["searches"], plan["candidates"])
        details = col.candidate_details(cands)
        fusers = col.users([e["id"] for e in fpick], "forker")
        # 校准：合并缓存中所有已抓取账号（跨仓库共享，只含 id 与 created_at）
        calp = os.path.join(a.cache, "id_calibration.json")
        calib = {}
        if os.path.exists(calp):
            with open(calp) as f:
                calib = json.load(f)
        for u in fusers.values():
            if u.get("created_at"):
                calib[str(u["id"])] = u["created_at"]
        with open(calp, "w") as f:
            json.dump(calib, f)
        cal = A.id_calibration([{"id": int(k), "created_at": v} for k, v in calib.items()])
        top = (cand_res.get("baseline_top") or {}).get("items") or []
        ratios = [x["forks_count"] / x["stargazers_count"] for x in top if x.get("stargazers_count")]
        metrics.update({
            "stars": A.analyze_stars(sg, meta["stargazers_count"], meta["created_at"]),
            "star_access": sg["access"],
            "star_history": A.analyze_star_history(sh, meta["stargazers_count"], meta["created_at"]),
            "forks": A.analyze_forks(fk, meta["forks_count"], meta["stargazers_count"], meta["created_at"]),
            "fork_classes": FK.classify_forks({"name": meta["name"], "stars": meta["stargazers_count"], "created_at": meta["created_at"], "pushed_at": meta.get("pushed_at")}, fk),
            "star_accounts": {"n_profiles": 0, "n_requested": 0, "reason": "policy_blocked"},  # 不做 stargazer 账号画像
            "fork_accounts": A.analyze_accounts(fev, fusers, cal, pseudo),
            "fork_timeline": A.analyze_stars(A.forks_as_timeline(fk, meta["forks_count"]), meta["forks_count"], meta["created_at"]),
            "fork_batch": A.batch_clusters(A.forks_as_timeline(fk, meta["forks_count"]), cal),
            "impersonation": A.analyze_impersonation(meta, target_readme, cands, details, pseudo, n_matched),
            "baseline_fork_star_median": round(st.median(ratios), 4) if ratios else None,
            "calibration_points": len(cal[0]),
        })
        metrics["popularity"] = PO.from_history(metrics["star_history"], meta)
    if doD:
        metrics["activity"] = ACT.compute_activity(meta, health, recs, resp_sample, now.timestamp(), gcount, LOG_MAX, readme=target_readme) | {"clone": clone_info}
    if base:
        metrics["baseline"] = {k: base.get(k) for k in ("repo", "fork_accounts", "forks", "fork_batch", "fork_timeline")}
    if doC:
        metrics["deps"] = _collect_deps(a, owner, repo, c)
        metrics["security"] = _collect_security(a, owner, repo, health.get("releases"))
        metrics["sandbox"] = _collect_sandbox(a, owner, repo)
    usage = c.finish()
    metrics["api"] = {"quota_anomalies": c.quota_anomalies, "authed": c.authed, "token_source": src, "stats": c.stats,
                      "endpoints": c.endpoints, "usage": usage}
    if doB:
        metrics["profile"] = _collect_profile(a, owner, repo, meta, health, metrics.get("activity"), col)
    if doA:
        metrics["originality"] = _collect_originality(a, owner, repo, meta, recs, cands, col, pseudo)
    reasons = list(col.notes)
    if doA and not (metrics["star_history"] or {}).get("available") and not any("star 历史" in n for n in reasons):
        reasons.append("star 历史不可用")
    metrics["partial"] = bool(reasons)
    metrics["partial_reasons"] = reasons
    metrics["audience"] = "internal"
    if a.public:
        if doC:
            metrics["deps"] = VD.public_view(metrics["deps"])
            metrics["security"] = SEC.public_view(metrics["security"])
            metrics["sandbox"] = SB.public_view(metrics["sandbox"])
        if doB and metrics["profile"].get("available"):
            metrics["profile"] = PF.public_view(metrics["profile"])
        metrics, mapping = publicize(metrics, pseudo)
        save_mapping(a.cache, mapping)
    signals = build_signals(metrics, metrics.get("baseline"))
    metrics["signals"] = signals
    card = build_card(metrics, signals)
    metrics["card"] = card.to_dict()
    outdir = os.path.join(a.out, metrics["repo"].replace("/", "__"))
    os.makedirs(outdir, exist_ok=True)
    cf = charts(metrics, os.path.join(outdir, "charts"))
    md = render(metrics, signals, cf, card)
    with open(os.path.join(outdir, "report.md"), "w", encoding="utf-8") as f:
        f.write(md)
    if a.public:  # 逐日 star 序列可能被对照公开历史匹配回仓库：公开版 metrics.json 不落逐日序列（图表已画完）
        _drop_series(metrics)
    # metrics.json 不含单个账号的年龄序列以外的身份信息（无 login / id）
    with open(os.path.join(outdir, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=False, indent=1, default=str)
    with open(os.path.join(outdir, "ledger.jsonl"), "w", encoding="utf-8") as f:
        for e in c.ledger:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    log(f"[完成] {outdir}/report.md｜API：{c.stats}｜{'部分数据（退出码 2）' if metrics['partial'] else '数据完整'}")
    return (EXIT_PARTIAL if metrics["partial"] else EXIT_OK), outdir


def cmd_compare(a):
    from . import compare as CMP
    blocks = parse_blocks(a.blocks)
    if a.out is None:
        a.out = os.path.join("samples", "compare")
    if len(a.inputs) < 2:
        raise UsageError("compare 至少需要 2 个输入（metrics.json、inspect 输出目录或 OWNER/REPO）")
    plan = []
    for x in a.inputs:
        if os.path.exists(x):
            plan.append(("file", x))
        else:
            try:
                plan.append(("repo", parse_repo(x)))
            except UsageError:
                raise UsageError(f"输入「{x}」既不是存在的文件/目录，也不是 OWNER/REPO 格式的仓库地址") from None
    if a.dry_run:
        for i, (kind, v) in enumerate(plan, 1):
            print(f"[计划] 输入 {i}：" + ("读取本地 metrics（离线）" if kind == "file" else f"在线体检 {v[0]}/{v[1]}（块 {','.join(blocks)}，不含 --sandbox）"))
        print(f"[计划] compare {len(plan)} 个仓库｜{'公开版（Repo 1/Repo 2…）' if a.public else '内部版'}｜输出 {a.out}｜--dry-run：未发任何请求")
        return EXIT_OK
    ms, code = [], EXIT_OK
    for kind, v in plan:
        if kind == "file":
            try:
                ms.append(CMP.load_metrics(v))
            except ValueError as e:
                raise UsageError(str(e)) from None
            continue
        run = argparse.Namespace(**vars(a))
        run.out, run.sandbox, run.baseline = os.path.join(a.out, "runs"), False, None
        rc, outdir = _inspect_live(run, v[0], v[1], blocks)
        code = max(code, rc)
        ms.append(CMP.load_metrics(outdir))
    res = CMP.build_comparison(ms, public=a.public, blocks=blocks, sources=[v if k == "file" else f"{v[0]}/{v[1]}" for k, v in plan])
    md = CMP.render_markdown(res)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "compare.md"), "w", encoding="utf-8") as f:
        f.write(md)
    with open(os.path.join(a.out, "compare.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    print(render_terminal(md))
    _log(f"[完成] {a.out}/compare.md 与 compare.json｜{len(ms)} 个仓库｜{'公开版' if a.public else '内部版'}")
    return code


def _drop_series(o):
    """递归删除逐日/累计序列字段（公开版 metrics.json 不落序列）。"""
    if isinstance(o, dict):
        for k in ("daily_estimated", "cum_points"):
            o.pop(k, None)
        for v in o.values():
            _drop_series(v)
    elif isinstance(o, list):
        for v in o:
            _drop_series(v)


def _entry():
    try:
        sys.exit(main())
    except BudgetExhausted as e:
        print(f"[停止] 调用预算/限流导致无法取得必要数据（如仓库元数据）：{e}", file=sys.stderr)
        sys.exit(1)
    except QuotaInconsistent as e:
        print(f"[停止] 限流配额头不一致：{e}。禁止借多出口 IP/多 token 绕过限流，请排查网络出口后重试。", file=sys.stderr)
        sys.exit(3)
    except KeyboardInterrupt:
        print("[停止] 用户中断", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    _entry()
