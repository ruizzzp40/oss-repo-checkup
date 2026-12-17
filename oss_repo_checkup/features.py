"""块 B2：功能清单、优点与缺点——全部来自可复核的静态证据（README、清单、目录结构、API 元数据、块 D 指标），不用语言模型。

每条结论（claim）都带证据指针，证据只有五种类型，均可被 verify_claims 自动复核：
- {"t":"line","path","l1","l2","quote"}   文件第 l1–l2 行含 quote（归一化空白后）；
- {"t":"file","path"}                     路径存在于默认分支目录树；
- {"t":"count","patterns","n","examples"} 目录树中匹配任一正则的路径数为 n（examples 为其中几个）；
- {"t":"absent","patterns"}               目录树中没有任何路径匹配（「未发现」，不等于「不存在」——只看文件/目录名）；
- {"t":"metric","key","value"}            指标字典（meta/activity/health/profile 等）里 key 对应的值。
README 里「声称」的功能只写成「README 声称」，没有去代码里核实实现（写在方法说明里）。无法确定的写「无法判断」，不凑数。
"""
import re

FENCE = "```"
FEATURE_HEAD = re.compile(r"(features?|highlights?|key features|capabilit|what (?:you get|it does|does it do|can)|why |what's (?:included|inside)|core (?:concepts|features)|特[性点色]|功能|亮点|优势|核心|主要能力)", re.I)
INSTALL_HEAD = re.compile(r"(install|getting started|quick ?start|usage|setup|安装|快速开始|使用)", re.I)
README_RX = re.compile(r"^readme(?:\.(?:md|markdown|rst|txt|adoc))?$", re.I)
TEST_RX = re.compile(r"((^|/)(tests?|__tests__|specs?|testing|e2e|integration[-_]tests?)/)|((^|/)(test_[^/]+\.py|[^/]+_test\.py|[^/]+_test\.go|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?|[^/]+(?-i:Test|Tests|IT)\.(?:java|kt|cs|scala)|[^/]+_spec\.rb|[^/]+_test\.(?:rb|exs?|c|cc|cpp)|test_[^/]+\.(?:c|cc|cpp)))$", re.I)
DOCS_RX = re.compile(r"((^|/)(docs?|documentation|doc-site|website/docs)/[^/]+\.(?:md|mdx|rst|adoc|txt|ipynb))|((^|/)(mkdocs\.ya?ml|docusaurus\.config\.[a-z]+|\.readthedocs\.ya?ml|conf\.py))$", re.I)
CI_PATH_RX = re.compile(r"^(\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.circleci/config\.yml|azure-pipelines\.yml|Jenkinsfile|\.travis\.yml|\.drone\.yml|appveyor\.yml|bitbucket-pipelines\.yml|\.buildkite/[^/]+\.ya?ml)$")
CHANGELOG_RX = re.compile(r"^(changelog|changes|history|news|releases?|release[-_ ]notes)(\.[a-z]+)?$", re.I)
CONTRIB_RX = re.compile(r"^(\.github/)?(contributing|code_of_conduct|code-of-conduct)(\.[a-z]+)?$", re.I)
SECURITY_RX = re.compile(r"^(\.github/|docs/)?security(\.[a-z]+)?$", re.I)
LOCK_RX = re.compile(r"^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock|pdm\.lock|bun\.lockb?)$", re.I)
SOURCE_EXT = {".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin",
              ".c": "C", ".h": "C/C++ 头文件", ".cc": "C++", ".cpp": "C++", ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".scala": "Scala", ".sh": "Shell", ".lua": "Lua",
              ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir", ".zig": "Zig", ".hs": "Haskell", ".clj": "Clojure", ".r": "R", ".m": "Objective-C", ".vue": "Vue", ".svelte": "Svelte", ".sol": "Solidity"}


def _pat(rx):
    """证据里存的是模式字符串；复核时会重新编译，所以必须把 re.I 等标志带进模式（否则大小写敏感性不一致，计数会对不上）。"""
    return ("(?i)" if rx.flags & re.I else "") + rx.pattern


def ext_of(path):
    n = path.rsplit("/", 1)[-1]
    return "." + n.rsplit(".", 1)[-1].lower() if "." in n else ""


def tree_stats(paths):
    langs = {}
    for p in paths:
        lg = SOURCE_EXT.get(ext_of(p))
        if lg and not p.startswith(("vendor/", "node_modules/", "third_party/", "third-party/")):
            langs[lg] = langs.get(lg, 0) + 1
    n_src = sum(langs.values())
    return {"n_files": len(paths), "n_source_files": n_src, "lang_files": dict(sorted(langs.items(), key=lambda x: -x[1])[:8])}


# ---------- README ----------
def _clean(s):
    s = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = s.replace("**", "").replace("__", "").replace("`", "")
    return re.sub(r"\s+", " ", s).strip(" -*+:·•")


def norm_ws(s):
    return re.sub(r"\s+", " ", s or "").strip()


def parse_readme(text, max_features=12):
    """返回 {"chars","n_headings","has_install","code_fences","title","tagline":{l,quote,text},"features":[{l,quote,text,section}], "feature_heading":{l,quote}|None}。
    行号从 1 起，对应原文件。"""
    lines = (text or "").splitlines()
    out = {"chars": len(text or ""), "n_headings": 0, "has_install": False, "code_fences": 0, "title": None, "tagline": None, "features": [], "feature_heading": None}
    heads = []   # (行号, 级别, 文本)
    fence = False
    for i, ln in enumerate(lines):
        if ln.strip().startswith((FENCE, "~~~")):
            fence = not fence
            if fence:
                out["code_fences"] += 1
            continue
        if fence:
            continue
        m = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", ln)
        if m:
            heads.append((i + 1, len(m.group(1)), m.group(2)))
        elif i + 1 < len(lines) and ln.strip() and re.match(r"^(={3,}|-{3,})\s*$", lines[i + 1]) and not ln.startswith(("-", "*", "|", ">")):
            heads.append((i + 1, 1 if lines[i + 1].startswith("=") else 2, ln.strip()))
    out["n_headings"] = len(heads)
    out["has_install"] = any(INSTALL_HEAD.search(h[2]) for h in heads)
    if heads:
        out["title"] = _clean(heads[0][2])
    start = heads[0][0] if heads else 0
    fence = False
    for i in range(start, min(len(lines), start + 40)):
        ln = lines[i].strip()
        if ln.startswith(FENCE):
            fence = not fence
        if fence or not ln:
            continue
        if re.match(r"^(\[!\[|!\[|<|\||#|---|===|\{%|:::|\[\[|\*\*\*|>\s*\[!|\[[^\]]+\]:)", ln) or re.match(r"^[-*+]\s", ln) or re.match(r"^=+$|^-+$", ln):
            continue
        txt = _clean(ln.lstrip("> "))
        if len(txt) >= 25 and not re.match(r"^(table of contents|contents|toc)\b", txt, re.I):
            out["tagline"] = {"l": i + 1, "quote": norm_ws(ln.lstrip("> "))[:160], "text": txt[:200]}
            break
    for idx, (hl, lvl, ht) in enumerate(heads):
        if FEATURE_HEAD.search(ht) and not re.search(r"(install|usage|why not|contributing)", ht, re.I):
            end = len(lines)
            for h2 in heads[idx + 1:]:
                if h2[1] <= lvl:
                    end = h2[0] - 1
                    break
            out["feature_heading"] = {"l": hl, "quote": norm_ws(ht)[:120], "text": _clean(ht)}
            fence = False
            for j in range(hl, end):
                ln = lines[j]
                if ln.strip().startswith(FENCE):
                    fence = not fence
                    continue
                if fence:
                    continue
                m = re.match(r"^\s{0,3}(?:[-*+]|\d+[.)])\s+(.+)$", ln)
                if m:
                    txt = _clean(m.group(1))
                    if len(txt) >= 6:
                        out["features"].append({"l": j + 1, "quote": norm_ws(m.group(1))[:120], "text": txt[:160], "section": _clean(ht)[:60]})
                        if len(out["features"]) >= max_features:
                            break
            if out["features"]:
                break
    return out


# ---------- CLI / 入口 ----------
def cli_entries(manifests, py_texts):
    """manifests: {path: text}；py_texts: {path: text}（有限数量的源文件）。返回 [{kind,name,path,line,quote}]。"""
    out = []

    def add(kind, name, path, text, needle):
        ln, quote = 0, name
        for i, line in enumerate(text.splitlines(), 1):
            if needle in line:
                ln, quote = i, norm_ws(line)[:140]
                break
        if ln and len(out) < 40:
            out.append({"kind": kind, "name": name, "path": path, "line": ln, "quote": quote})

    for path, text in manifests.items():
        n = path.rsplit("/", 1)[-1].lower()
        if n == "pyproject.toml":
            m = re.search(r"^\[project\.scripts\]\s*\n((?:[^\[\n].*\n?)*)", text, re.M)
            if m:
                for k in re.findall(r"^([A-Za-z0-9_.-]+)\s*=", m.group(1), re.M)[:6]:
                    add("console_script", k, path, text, k)
        elif n == "package.json":
            m = re.search(r'"bin"\s*:\s*(\{[^}]*\}|"[^"]+")', text)
            if m:
                names = re.findall(r'"([A-Za-z0-9_.@/-]+)"\s*:', m.group(1)) or [re.sub(r"[^A-Za-z0-9_.-]", "", m.group(1))]
                for k in names[:6]:
                    add("npm_bin", k, path, text, '"' + k + '"')
        elif n == "cargo.toml":
            for k in re.findall(r"\[\[bin\]\][^\[]*?name\s*=\s*\"([^\"]+)\"", text, re.S)[:6]:
                add("cargo_bin", k, path, text, '"' + k + '"')
        elif n == "setup.py":
            for k in re.findall(r"[\"']([A-Za-z0-9_.-]+)\s*=\s*[\w.]+:[\w.]+[\"']", text)[:6]:
                add("console_script", k, path, text, k)
    for path, text in py_texts.items():
        for m in re.finditer(r"add_parser\(\s*[\"']([A-Za-z0-9_-]+)[\"']", text):
            add("subcommand", m.group(1), path, text, m.group(0))
        for m in re.finditer(r"@(?:\w+)\.command\(\s*(?:name\s*=\s*)?[\"']([A-Za-z0-9_-]+)[\"']", text):
            add("subcommand", m.group(1), path, text, m.group(0))
        for m in re.finditer(r"Use:\s+\"([A-Za-z0-9_-]+)(?:\s[^\"]*)?\"", text):
            add("subcommand", m.group(1), path, text, m.group(0))
    seen, uniq = set(), []
    for e in out:
        k = (e["kind"], e["name"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    return uniq[:20]


def cmd_dirs(paths):
    """Go 风格 cmd/<name>/ 目录下的程序入口。"""
    names = sorted({p.split("/")[1] for p in paths if p.startswith("cmd/") and p.count("/") >= 2})
    return names[:10]


# ---------- 依赖数量 ----------
def dep_counts(manifests):
    """根清单的直接依赖数。count = 运行时依赖；dev = 开发依赖（仅 package.json 区分）；monorepo = 根清单是私有包/工作区（依赖多在子包里，数字不代表整体）。"""
    import json
    out = []
    for path, text in manifests.items():
        n = path.rsplit("/", 1)[-1].lower()
        c = dev = None
        mono = False
        if n == "package.json":
            try:
                d = json.loads(text)
                c = len(d.get("dependencies") or {})
                dev = len(d.get("devDependencies") or {})
                mono = bool(d.get("workspaces")) or d.get("private") is True
            except (ValueError, AttributeError):
                c = None
        elif n == "requirements.txt":
            c = sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(("#", "-")))
        elif n == "go.mod":
            c = _count_go_requires(text)
        elif n == "cargo.toml":
            c, mono = _count_cargo_deps(text)
        elif n == "pyproject.toml":
            c = _count_pyproject_deps(text)
        if c is not None:
            out.append({"path": path, "count": c, "dev": dev, "monorepo": mono})
    return out[:6]



# ---------- 清单计数（线性、逐行解析，带大小上限；不用跨行/可回溯正则，防 ReDoS） ----------
MAX_MANIFEST_CHARS = 1_000_000
MAX_MANIFEST_LINE = 2000
_GO_PATH_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-/")
_GO_VER_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-+")
_TOML_KEY_RX = re.compile(r"[A-Za-z0-9_-]+\s*=")
_PY_DEPS_RX = re.compile(r"dependencies\s*=\s*\[")
_QUOTED_RX = re.compile(r"[\"']([^\"']+)[\"']")


def _lines(text):
    return [ln[:MAX_MANIFEST_LINE] for ln in (text or "")[:MAX_MANIFEST_CHARS].splitlines()]


def _count_go_requires(text):
    c = 0
    for ln in _lines(text):
        t = ln.split()
        if t and t[0] == "require":
            t = t[1:]
        if len(t) < 2:
            continue
        mod, ver = t[0], t[1]
        dot = mod.find(".", 1)
        if (set(mod) <= _GO_PATH_CHARS and 0 < dot < len(mod) - 1 and len(ver) >= 2 and ver[0] == "v" and set(ver[1:].split("/")[0]) <= _GO_VER_CHARS):
            c += 1
    return c


def _count_cargo_deps(text):
    lines = _lines(text)
    mono = any(ln.startswith("[workspace]") for ln in lines)
    c, i = 0, 0
    while i < len(lines) and lines[i].rstrip() != "[dependencies]":
        i += 1
    if i == len(lines):
        return 0, mono
    i += 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    while i < len(lines) and lines[i] and not lines[i].startswith("["):
        if _TOML_KEY_RX.match(lines[i]):
            c += 1
        i += 1
    return c, mono


def _count_pyproject_deps(text):
    t = (text or "")[:MAX_MANIFEST_CHARS]
    pos = 0
    while pos <= len(t):
        nl = t.find("\n", pos)
        line_end = len(t) if nl < 0 else nl
        m = _PY_DEPS_RX.match(t, pos, min(line_end, pos + MAX_MANIFEST_LINE))
        if m:
            end = t.find("]", m.end())
            body = t[m.end():] if end < 0 else t[m.end():end]
            return len(_QUOTED_RX.findall(body)) if end >= 0 else None
        if nl < 0:
            break
        pos = nl + 1
    return None


# ---------- 结论构造 ----------
DEFAULT_PARAMS = {
    "tests_min_files": 3, "docs_min_files": 5, "readme_thin_chars": 600, "max_features": 12,
    "bus_strong": 3, "authors90_strong": 3, "bus_weak_min_commits": 20, "resp_fast_days": 3, "resp_slow_days": 30, "resp_unanswered_slow": 0.5, "resp_unanswered_fast": 0.2,
    "scorecard_strong": 7.0, "scorecard_weak": 4.0, "releases_strong": 5, "release_recent_days": 365, "stale_levels": ["stalled", "abandoned"],
}


def _cnt(paths, rx):
    return [p for p in paths if rx.search(p)]


def _c(cid, kind, text, ev, basis="heuristic"):
    return {"id": cid, "kind": kind, "text": text, "basis": basis, "evidence": ev}


def _m(key, value):
    return {"t": "metric", "key": key, "value": value}


def build_claims(info, params=None):
    """info: {"paths", "readme": {"path","parsed"}|None, "cli", "cmd_dirs", "deps", "tree", "meta", "license": {"state","primary_ids","files"},
    "binaries", "release", "activity"|None, "scorecard"|None}。返回 {"features","strengths","weaknesses","undetermined"}。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    paths = info["paths"]
    F, S, W, U = [], [], [], []
    rd = info.get("readme")
    if rd:
        pr = rd["parsed"]
        if pr["tagline"]:
            t = pr["tagline"]
            F.append(_c("F-tagline", "feature", "项目自述（README 首段）：" + t["text"], [{"t": "line", "path": rd["path"], "l1": t["l"], "l2": t["l"], "quote": t["quote"]}], "README 声称，未核对实现"))
        for k, f in enumerate(pr["features"][: p["max_features"]]):
            F.append(_c(f"F-{k + 1}", "feature", f["text"], [{"t": "line", "path": rd["path"], "l1": f["l"], "l2": f["l"], "quote": f["quote"]}], "README 声称，未核对实现"))
        if not pr["features"]:
            U.append({"id": "F-list", "reason": "README 没有可识别的「特性/功能」章节，无法从文档提取功能清单"})
    else:
        U.append({"id": "F-list", "reason": "仓库根目录没有 README，无法提取功能清单"})
    for e in info.get("cli", [])[:8]:
        F.append(_c("C-" + e["name"], "feature", f"命令行入口/子命令：{e['name']}（{e['kind']}）", [{"t": "line", "path": e["path"], "l1": e["line"], "l2": e["line"], "quote": e["quote"]}], "清单/源码静态读取"))
    for d in info.get("cmd_dirs", [])[:4]:
        hits = [x for x in paths if x.startswith(f"cmd/{d}/")]
        F.append(_c("D-" + d, "feature", f"可执行程序入口目录 cmd/{d}/", [{"t": "count", "patterns": [f"^cmd/{re.escape(d)}/"], "n": len(hits), "examples": hits[:2]}], "目录结构"))
    tr = info.get("tree") or {}
    if tr.get("lang_files"):
        lg = ", ".join(f"{k}×{v}" for k, v in list(tr["lang_files"].items())[:4])
        F.append(_c("F-lang", "feature", f"源码主要语言（按文件数）：{lg}", [_m("profile.tree.lang_files", tr["lang_files"])], "扩展名统计"))
    for d in info.get("deps", [])[:2]:
        txt = f"根清单 {d['path']} 声明运行时依赖 {d['count']} 个" + (f"、开发依赖 {d['dev']} 个" if d.get("dev") else "")
        if d.get("monorepo"):
            txt += "（根清单是私有包/工作区，依赖主要在子包里，此数字不代表整体）"
        F.append(_c("F-deps-" + d["path"], "feature", txt, [{"t": "file", "path": d["path"]}, _m("profile.deps_by_path." + d["path"], d["count"])], "清单统计"))
    topics = (info.get("meta") or {}).get("topics") or []
    if topics:
        F.append(_c("F-topics", "feature", "仓库主题标签：" + "、".join(topics[:8]), [_m("meta.topics", topics)], "GitHub API"))
    # ---- 目录结构类优缺点 ----
    tests = _cnt(paths, TEST_RX)
    if len(tests) >= p["tests_min_files"]:
        S.append(_c("S-tests", "strength", f"仓库内有测试代码（{len(tests)} 个测试文件/目录下的文件）", [{"t": "count", "patterns": [_pat(TEST_RX)], "n": len(tests), "examples": tests[:2]}], "按文件/目录名判断，未运行测试"))
    elif not tests:
        if "Cargo.toml" in paths or any(x.endswith("/Cargo.toml") for x in paths):
            U.append({"id": "W-tests", "reason": "Rust 项目常把测试写在源文件内（#[cfg(test)]），仅按文件名无法判断是否有测试"})
        else:
            W.append(_c("W-tests", "weakness", "目录树中未发现测试文件或测试目录（只看文件/目录名，不能排除测试放在别处或仓库外）", [{"t": "absent", "patterns": [_pat(TEST_RX)]}], "按文件/目录名判断"))
    ci = [x for x in paths if CI_PATH_RX.match(x)]
    if ci:
        S.append(_c("S-ci", "strength", f"配置了持续集成（{len(ci)} 个 CI 配置文件）", [{"t": "count", "patterns": [_pat(CI_PATH_RX)], "n": len(ci), "examples": ci[:2]}], "文件存在"))
    else:
        W.append(_c("W-ci", "weakness", "目录树中未发现常见 CI 配置文件（GitHub Actions、GitLab CI、CircleCI 等；可能使用外部 CI）", [{"t": "absent", "patterns": [_pat(CI_PATH_RX)]}], "按文件名判断"))
    docs = _cnt(paths, DOCS_RX)
    if len(docs) >= p["docs_min_files"]:
        S.append(_c("S-docs", "strength", f"有独立文档目录/配置（{len(docs)} 个文档文件）", [{"t": "count", "patterns": [_pat(DOCS_RX)], "n": len(docs), "examples": docs[:2]}], "文件存在"))
    elif not docs and rd and rd["parsed"]["chars"] < p["readme_thin_chars"]:
        W.append(_c("W-docs", "weakness", f"没有独立文档目录，且 README 很短（{rd['parsed']['chars']} 字符 < {p['readme_thin_chars']}）", [{"t": "absent", "patterns": [_pat(DOCS_RX)]}, _m("profile.readme.chars", rd["parsed"]["chars"])], "按文件名与长度判断"))
    if not rd:
        W.append(_c("W-readme", "weakness", "仓库根目录没有 README", [{"t": "absent", "patterns": [r"^(?i:readme)(\.[a-z]+)?$"]}], "按文件名判断"))
    top = [x for x in paths if "/" not in x]
    cl = [x for x in top if CHANGELOG_RX.match(x)]
    if cl:
        S.append(_c("S-changelog", "strength", f"维护变更记录文件（{cl[0]}）", [{"t": "file", "path": cl[0]}], "文件存在"))
    ct = [x for x in paths if CONTRIB_RX.match(x)]
    if ct:
        S.append(_c("S-contrib", "strength", f"有贡献/行为准则文档（{len(ct)} 个）", [{"t": "file", "path": ct[0]}], "文件存在"))
    sc_files = [x for x in paths if SECURITY_RX.match(x)]
    if sc_files:
        S.append(_c("S-security-policy", "strength", "有安全漏洞披露政策（SECURITY 文件）", [{"t": "file", "path": sc_files[0]}], "文件存在"))
    lk = [x for x in top if LOCK_RX.match(x)]
    if lk:
        S.append(_c("S-lockfile", "strength", f"提交了依赖锁定文件（{lk[0]}），便于复现构建", [{"t": "file", "path": lk[0]}], "文件存在"))
    # ---- 许可 / 二进制（来自 B1） ----
    lic = info.get("license") or {}
    st = lic.get("state")
    if st == "open" and lic.get("files"):
        S.append(_c("S-license", "strength", "根目录有许可证文件，识别为开放许可：" + "、".join(lic["primary_ids"]), [{"t": "file", "path": lic["files"][0]}, _m("profile.license.state", "open")], "文本特征匹配"))
    elif st == "none":
        W.append(_c("W-license", "weakness", "未发现许可证文件：按默认规则作者保留所有权利，他人没有使用授权", [{"t": "absent", "patterns": [r"(^|/)(?i:licen[sc]e|copying|unlicense)[^/]*$"]}, _m("profile.license.state", "none")], "文件与 API 字段"))
    elif st in ("source_available", "proprietary"):
        W.append(_c("W-license-nonopen", "weakness", "许可证不是 OSI 开源许可（" + ("source-available：" if st == "source_available" else "专有：") + "、".join(lic.get("primary_ids", [])) + "）",
                    [_m("profile.license.state", st)] + ([{"t": "file", "path": lic["files"][0]}] if lic.get("files") else []), "文本特征匹配"))
    elif st == "custom" and lic.get("files"):
        W.append(_c("W-license-custom", "weakness", "许可证文本未能识别为任何已知许可（自定义或改写），使用前需人工阅读", [{"t": "file", "path": lic["files"][0]}, _m("profile.license.state", "custom")], "文本特征匹配"))
    bn = info.get("binaries") or {}
    if bn.get("n_exec_nonbenign"):
        W.append(_c("W-binaries", "weakness", f"目录树中有 {bn['n_exec_nonbenign']} 个预编译/二进制可执行文件（不含测试、文档等目录），来源与构建方式需另行核对",
                    [_m("profile.binaries.n_exec_nonbenign", bn["n_exec_nonbenign"])] + [{"t": "file", "path": e["path"]} for e in bn["examples"][:2]], "魔数识别"))
    # ---- 块 D / Scorecard ----
    act = info.get("activity")
    if act:
        inp, res, resp = act["inputs"], act["result"], act.get("response") or {}
        if inp.get("bus_factor") is not None and inp["bus_factor"] >= p["bus_strong"] and (inp.get("authors_90d") or 0) >= p["authors90_strong"]:
            S.append(_c("S-maintainers", "strength", f"维护者较分散：近 12 个月 bus factor {inp['bus_factor']}，近 90 天活跃作者 {inp['authors_90d']} 位", [_m("activity.inputs.bus_factor", inp["bus_factor"]), _m("activity.inputs.authors_90d", inp["authors_90d"])], "块 D 指标"))
        if inp.get("bus_factor") == 1 and (inp.get("commits_12m") or 0) >= p["bus_weak_min_commits"]:
            W.append(_c("W-bus-factor", "weakness", f"近 12 个月提交集中于一人（bus factor 1，{inp['commits_12m']} 次提交）", [_m("activity.inputs.bus_factor", 1), _m("activity.inputs.commits_12m", inp["commits_12m"])], "块 D 指标"))
        if res["level"] == "active":
            S.append(_c("S-active", "strength", f"近期仍有人类提交（最后一次 {inp['age_days']} 天前）", [_m("activity.inputs.age_days", inp["age_days"]), _m("activity.result.level", "active")], "块 D 指标"))
        if inp.get("archived"):
            W.append(_c("W-archived", "weakness", "仓库已归档（只读）", [_m("activity.inputs.archived", True)], "API 字段"))
        elif res["level"] in p["stale_levels"]:
            W.append(_c("W-stale", "weakness", f"长期没有人类提交（最后一次 {inp['age_days']} 天前，判定：{res['level']}）", [_m("activity.inputs.age_days", inp["age_days"]), _m("activity.result.level", res["level"])], "块 D 指标"))
        if resp.get("sufficient"):
            if resp["unanswered_ratio"] > p["resp_unanswered_slow"] or (resp.get("median_days") is not None and resp["median_days"] >= p["resp_slow_days"]):
                W.append(_c("W-response", "weakness", f"issue 响应偏慢：抽样 {resp['n']} 个，无人类回复占 {resp['unanswered_ratio']:.0%}，已回复的首次回复中位 {resp.get('median_days')} 天", [_m("activity.response.unanswered_ratio", resp["unanswered_ratio"]), _m("activity.response.n", resp["n"])], "块 D 指标（抽样）"))
            elif resp["unanswered_ratio"] <= p["resp_unanswered_fast"] and resp.get("median_days") is not None and resp["median_days"] <= p["resp_fast_days"]:
                S.append(_c("S-response", "strength", f"issue 响应较快：抽样 {resp['n']} 个，首次回复中位 {resp['median_days']} 天，无回复占 {resp['unanswered_ratio']:.0%}", [_m("activity.response.median_days", resp["median_days"]), _m("activity.response.n", resp["n"])], "块 D 指标（抽样）"))
        rl = act.get("release") or {}
        if (rl.get("n") or 0) >= p["releases_strong"] and rl.get("latest_age_days") is not None and rl["latest_age_days"] <= p["release_recent_days"]:
            S.append(_c("S-releases", "strength", f"有规律发布：{rl['n']} 个 release，最近一个 {rl['latest_age_days']} 天前", [_m("activity.release.n", rl["n"]), _m("activity.release.latest_age_days", rl["latest_age_days"])], "块 D 指标"))
    sc = info.get("scorecard")
    if sc is not None:
        if sc >= p["scorecard_strong"]:
            S.append(_c("S-scorecard", "strength", f"OpenSSF Scorecard 总分 {sc}（≥{p['scorecard_strong']}）", [_m("health.scorecard_score", sc)], "Scorecard API"))
        elif sc < p["scorecard_weak"]:
            W.append(_c("W-scorecard", "weakness", f"OpenSSF Scorecard 总分偏低：{sc}（<{p['scorecard_weak']}）", [_m("health.scorecard_score", sc)], "Scorecard API"))
    return {"features": F, "strengths": S, "weaknesses": W, "undetermined": U}


# ---------- 证据复核 ----------
def _resolve(ctx, key):
    parts = ["profile", "deps_by_path", key[len("profile.deps_by_path."):]] if key.startswith("profile.deps_by_path.") else key.split(".")
    cur = ctx
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def verify_evidence(ev, pset, read_text, ctx):
    """返回 (是否有效, 原因)。pset：目录树路径集合；read_text(path) -> str | None。"""
    t = ev.get("t")
    if t == "file":
        return ev.get("path") in pset, "路径不存在"
    if t == "line":
        if ev.get("path") not in pset:
            return False, "路径不存在"
        txt = read_text(ev["path"])
        if txt is None:
            return False, "无法读取文件"
        lines = txt.splitlines()
        l1, l2 = ev["l1"], ev["l2"]
        if not (1 <= l1 <= l2 <= len(lines)):
            return False, "行号越界"
        return norm_ws(ev["quote"]) in norm_ws(" ".join(lines[l1 - 1:l2])), "引文不在该行"
    if t in ("count", "absent"):
        rxs = [re.compile(x) for x in ev["patterns"]]
        hits = [x for x in pset if any(r.search(x) for r in rxs)]
        if t == "absent":
            return (not hits), "存在匹配路径"
        return (len(hits) == ev["n"] and all(e in pset for e in ev["examples"])), "计数不符"
    if t == "metric":
        ok, v = _resolve(ctx, ev["key"])
        return (ok and v == ev["value"]), "指标不存在或值不符"
    return False, "未知证据类型"


def verify_claims(claims, paths, read_text, ctx):
    """逐条复核；一条 claim 至少有一个证据且全部有效才算「有证据支撑」。返回 {"n","supported","unsupported":[{id,reason}]}。"""
    pset = set(paths)
    bad, n = [], 0
    for group in ("features", "strengths", "weaknesses"):
        for c in claims.get(group, []):
            n += 1
            ev = c.get("evidence") or []
            if not ev:
                bad.append({"id": c["id"], "reason": "没有证据"})
                continue
            for e in ev:
                ok, why = verify_evidence(e, pset, read_text, ctx)
                if not ok:
                    bad.append({"id": c["id"], "reason": why})
                    break
    return {"n": n, "supported": n - len(bad), "unsupported": bad}
