"""块 C 第二部分（P5b）：C2 可疑代码/安装脚本/release 资产、C3 遥测与外联、C4 隐私线索。**纯静态、只读文本，永不执行仓库代码。**

- 输入是 {path: text} 字典（由 load_repo_files 经 gitclone 只读读取，或测试/评估直接给出文本）；本模块不做任何网络请求、不运行任何文件。
- 输出只含规则 id、文件路径、行号、计数、域名（内部版）与聚合，不保存源码片段。
- 所有结论都是「可疑信号 / 需关注 / 未发现已知模式」，不是定论；「静态未发现」不等于「不存在」。
- 规则与阈值见 DEFAULT_PARAMS；改动须重跑评估并重新冻结（oss_repo_checkup/eval/security.py）。
"""
import json
import math
import os
import re
from collections import Counter

DEFAULT_PARAMS = {
    "max_files": 6000,
    "max_file_bytes": 1_000_000,
    "max_total_bytes": 80_000_000,
    "long_line": 2000,
    "b64_min_len": 200,
    "entropy_min_len": 40,
    "entropy_min": 4.6,
    "obfuscator_min_hits": 20,
    "c2_high_min_rules": 1,
    "rules_version": "p7-v2",   # P7 v2：C2 降噪（注释/官方安装地址/打包产物）、C3 结构化匹配、C4 隐私段落收紧；改规则须改此值并重跑评估
}

RULES_VERSION = "p7-v2"

_TEST_RX = re.compile(r"(^|/)(tests?|__tests__|testdata|test_data|fixtures?|e2e|specs?|testing|mocks?|__mocks__|benchmarks?|benches)(/|$)|(^|/)(test_[^/]*|[^/]*_test\.[a-z]+|[^/]*\.test\.[a-z]+|[^/]*\.spec\.[a-z]+|conftest\.py)$", re.I)
_DOC_RX = re.compile(r"(^|/)(docs?|documentation|website|site|examples?|samples?|demos?|tutorials?)(/|$)|\.(md|markdown|rst|adoc|txt)$", re.I)
_VENDOR_RX = re.compile(r"(^|/)(node_modules|vendor|vendored|third_party|thirdparty|third-party|extern|external)(/|$)", re.I)
_MIN_RX = re.compile(r"\.min\.(js|css)$|\.bundle\.js$|\.map$|-min\.js$|\.pack\.js$", re.I)
_LOCK_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock", "gemfile.lock", "composer.lock", "go.sum", "packages.lock.json", "flake.lock"}

CODE_EXT = frozenset(".py .js .jsx .mjs .cjs .ts .tsx .go .rs .java .kt .kts .c .h .cc .cpp .hpp .cs .rb .php .swift .scala .sh .bash .zsh .lua .dart .ex .exs .zig .pl .pm .ps1 .bat .cmd .vue .svelte .groovy .gradle .r .jl".split())
TEXT_EXT = CODE_EXT | frozenset(".md .markdown .rst .txt .adoc .json .jsonc .yaml .yml .toml .ini .cfg .conf .xml .html .htm .svg .properties .tf .hcl .cmake .mk .env .example .ipynb".split())
SPECIAL_NAMES = {"dockerfile", "makefile", "gemfile", "rakefile", "jenkinsfile", "containerfile", "procfile", "vagrantfile"}
INSTALL_SCRIPT_NAMES = {"install.sh", "install.ps1", "install.bat", "install.cmd", "setup.sh", "bootstrap.sh", "bootstrap", "get.sh"}
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly")


def _ext(path):
    n = path.rsplit("/", 1)[-1].lower()
    return ("." + n.rsplit(".", 1)[-1]) if "." in n else ""


def is_text_path(path):
    n = path.rsplit("/", 1)[-1].lower()
    if n in _LOCK_NAMES:
        return False
    if "." not in n:
        return n in SPECIAL_NAMES or n.startswith("dockerfile") or n in INSTALL_SCRIPT_NAMES
    return _ext(path) in TEXT_EXT or n.startswith("dockerfile")


def path_kind(path):
    """vendor / test / minified / doc / code / other"""
    if _VENDOR_RX.search(path):
        return "vendor"
    if _TEST_RX.search(path):
        return "test"
    if _MIN_RX.search(path):
        return "minified"
    if _DOC_RX.search(path):
        return "doc"
    n = path.rsplit("/", 1)[-1].lower()
    if _ext(path) in CODE_EXT or n in SPECIAL_NAMES or n.startswith("dockerfile") or path.startswith(".github/"):
        return "code"
    return "other"


_BUNDLE_MARK_RX = re.compile(r"__webpack_require__|webpackChunk|__turbopack|TURBOPACK|parcelRequire|/\*! For license information|__vite__mapDeps|System\.register\(\[")
_JS_EXT = (".js", ".mjs", ".cjs")


def is_generated_js(path, text, p=None):
    """P7 v2：前端打包/压缩产物（内容判定，不靠目录名）：含打包器运行时标记，或有超长行且平均行长 > 200。"""
    p = {**DEFAULT_PARAMS, **(p or {})}
    if _ext(path) not in _JS_EXT or not text:
        return False
    if _BUNDLE_MARK_RX.search(text[:20000]):
        return True
    lines = text.split("\n")
    return max(len(x) for x in lines) >= p["long_line"] and len(text) / max(1, len(lines)) > 200


_COMMENT_PREFIX_RX = re.compile(r"^\s*(?:#|//|--|;|::|rem\b|\*|/\*|<!--|%)", re.I)


def in_comment_line(text, pos):
    """P7 v2：命中位置所在行是否为注释行（shell/Dockerfile/YAML/Python 的 #，C 系 // 与 /* *，SQL --，bat rem/::）。"""
    a = text.rfind("\n", 0, pos) + 1
    return bool(_COMMENT_PREFIX_RX.match(text[a:pos + 1]))


_URL_PATH_RX = re.compile(r"\bhttps?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?(/[^\s'\"|)]*)?", re.I)


def load_official_installers(path=None):
    with open(path or os.path.join(_DATA_DIR, "official_installers.json"), encoding="utf-8") as f:
        return json.load(f)


def official_installer_line(line, installers=None):
    """P7 v2：该行出现的所有 URL 都是已知官方安装脚本地址（主机或「主机/路径前缀」）时返回 True；没有 URL（变量）返回 False。"""
    inst = installers or load_official_installers()
    urls = [(m.group(1).lower(), m.group(2) or "/") for m in _URL_PATH_RX.finditer(line)]
    if not urls:
        return False

    def ok(h, pth):
        for e in inst["entries"]:
            eh, _, ep = e.lower().partition("/")
            if h == eh or (not ep and h.endswith("." + eh)):
                if not ep or pth.lower().startswith("/" + ep):
                    return True
        return False
    return all(ok(h, pth) for h, pth in urls)


_DATA_PIPE_RX = re.compile(r"\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\s+(?:-[ce]\b|-m\s*json\.tool\b)", re.I)


def download_exec_matches(text):
    """P7 v2：下载并执行的命中；排除「下载内容只作为数据交给解释器解析」（python -c / -m json.tool / node -e 等，且该行没有 exec/eval）。"""
    out = []
    for m in DOWNLOAD_EXEC_RX.finditer(text):
        a, b = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
        line = text[a: b if b >= 0 else len(text)]
        if _DATA_PIPE_RX.search(m.group(0) + line[m.end() - a:m.end() - a + 20]) and not re.search(r"\b(?:exec|eval)\s*\(", line):
            continue
        out.append(m)
    return out


PACKAGE_HOOK_FILES = ("setup.py", "build.rs")


def is_install_context(path):
    n = path.rsplit("/", 1)[-1].lower()
    if n in ("setup.py", "package.json", "build.rs") or n in INSTALL_SCRIPT_NAMES or n.endswith(".gemspec"):
        return True
    if n.startswith("dockerfile") or n == "containerfile":
        return True
    if path.startswith(".github/workflows/") or path.startswith(".github/actions/"):
        return True
    return bool(re.search(r"(^|/)(install|setup|bootstrap|postinstall|preinstall)[^/]*\.(sh|py|js|ps1|rb)$", path, re.I))


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


# ---------------- C2 规则 ----------------
_DL = r"(?:curl|wget|iwr|invoke-webrequest|invoke-restmethod)"
DOWNLOAD_EXEC_RX = re.compile(
    r"\b" + _DL + r"\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b" + _DL + r"\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b"
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,40}\(?\s*" + _DL + r"\b"
    r"|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*" + _DL + r"\b"
    r"|\beval\s+[\"']?\$\(\s*" + _DL + r"\b",
    re.I)
DECODE_RX = re.compile(r"base64\s*(?:\.b64decode|\.decodebytes|-d\b|-D\b|--decode|\.decode\()|\batob\s*\(|Buffer\.from\([^)\n]{0,200},\s*['\"]base64['\"]|b64decode\(|FromBase64String|\bbase64_decode\s*\(|openssl\s+(?:enc|base64)[^\n]{0,40}-d", re.I)
EXEC_RX = re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|new\s+Function\s*\(|\bexecSync\s*\(|\bFunction\s*\(\s*['\"]return|runIn(?:New|This)Context|Invoke-Expression|\biex\b")
B64_LIT_RX = re.compile(r"['\"\x60]([A-Za-z0-9+/]{200,}={0,2})['\"\x60]")
HEX_ESC_RX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
CHARCODE_RX = re.compile(r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){15,}")
OBFUSCATOR_RX = re.compile(r"_0x[0-9a-f]{4,6}\b")
PACKER_RX = re.compile(r"eval\(function\(p,a,c,k,e,[dr]\)")
CRED_RX = re.compile(
    r"\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)|\bid_rsa\b|\.aws/credentials|\.npmrc\b|\.pypirc\b|\.netrc\b|\.docker/config\.json|\.kube/config|\.git-credentials"
    r"|\.config/gh/hosts\.yml|Login Data\b|Cookies\.sqlite|logins\.json|key4\.db|\bwallet\.dat\b|Local Storage/leveldb|\.config/gcloud",
    re.I)
ENV_SECRET_RX = re.compile(r"(?:os\.environ|process\.env|getenv|ENV\[)\s*[\[.(]?\s*['\"]?([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)[A-Z0-9_]*)")
NET_SEND_RX = re.compile(
    r"requests\.(?:post|put)\s*\(|urlopen\s*\(|http\.client\.HTTPS?Connection|urllib\." r"request|fetch\s*\(|axios\.(?:post|put)\s*\(|https?\.request\s*\(|sock" r"et\.soc" r"ket\s*\(|\bcurl\b[^\n]{0,80}(?:-d\b|--data|-F\b|-T\b|--upload-file)|Invoke-RestMethod|Invoke-WebRequest|\bnc\s+-|webhook",
    re.I)
WALLET_RX = re.compile(r"\b(?:0x[a-fA-F0-9]{40}|bc1[ac-hj-np-z02-9]{25,62})\b")
CRYPTO_ADDR_CONTEXT_RX = re.compile(r"wallet|crypto|bitcoin|ethereum|monero|\bxmr\b|\bbtc\b|\beth\b|stratum|clipboard", re.I)
CLIPBOARD_RX = re.compile(r"clipboard|pyperclip|clip\.copy|navigator\.clipboard|pbcopy|xclip", re.I)
HIGH_ENTROPY_TOKEN_RX = re.compile(r"['\"]([A-Za-z0-9+/=_-]{40,})['\"]")
SHELL_SECRET_RX = re.compile(r"\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*")
SETUP_CMD_RX = re.compile(r"cmdclass\s*=|class\s+\w+\s*\(\s*(?:install|develop|build_py|build_ext|sdist|bdist_wheel|egg_info)\s*\)|subprocess\.(?:run|call|check_call|check_output|Popen)\s*\(|os\.system\s*\(")
PRT_RX = re.compile(r"pull_request_target")
CHECKOUT_HEAD_RX = re.compile(r"ref\s*:\s*\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)")
USES_RX = re.compile(r"^[ \t]*(?:-\s*)?uses\s*:\s*['\"]?([^\s'\"#]+)", re.M)
SHA_PIN_RX = re.compile(r"^[0-9a-f]{40}$")


def _finding(rule, conf, path, line, kind, note):
    return {"rule": rule, "confidence": conf, "path": path, "line": line, "path_kind": kind, "note": note}


def scan_c2_file(path, text, p=None, install_refs=()):
    """对单个文本文件跑 C2 规则。返回 findings 列表（不含源码片段）。
    install_refs：被 npm 生命周期脚本直接运行的仓库内文件（P7 v2：这些文件按安装上下文、按源码处理，即使看起来像打包产物）。"""
    p = {**DEFAULT_PARAMS, **(p or {})}
    kind = path_kind(path)
    inst = is_install_context(path)
    if path in install_refs:
        inst, kind = True, ("code" if kind in ("minified", "other") else kind)
    elif kind in ("code", "other") and is_generated_js(path, text, p):
        kind = "minified"
    base = path.rsplit("/", 1)[-1].lower()
    low_kind = kind in ("test", "vendor", "doc", "minified")
    out = []

    def add(rule, conf, pos, note):
        out.append(_finding(rule, conf, path, _line_of(text, pos), kind, note))

    # 1) 下载并执行
    for m in download_exec_matches(text)[:3]:
        if kind == "doc":
            add("download_exec", "低", m.start(), "文档中出现「下载并交给 shell 执行」写法（安装说明里常见，仅记录）")
        elif kind in ("test", "vendor"):
            add("download_exec", "低", m.start(), "测试/第三方目录中出现「下载并执行」写法")
        elif in_comment_line(text, m.start()):
            add("download_exec", "低", m.start(), "注释行中出现「下载并执行」写法（不会执行，仅记录）")
        elif kind == "minified":
            add("download_exec", "低", m.start(), "打包/压缩产物中出现「下载并执行」字样（难以审阅，仅记录）")
        elif inst and base not in PACKAGE_HOOK_FILES and official_installer_line(text[text.rfind("\n", 0, m.start()) + 1:text.find("\n", m.start()) if text.find("\n", m.start()) >= 0 else len(text)]):
            add("download_exec", "中", m.start(), "构建/CI/安装脚本里用已知官方安装地址下载并执行（常见写法，仍有一般供应链风险）")
        elif inst:
            add("download_exec", "高", m.start(), "安装/构建/CI 上下文里出现下载后直接交给 shell/解释器执行")
        else:
            add("download_exec", "中", m.start(), "代码中出现下载后直接交给 shell/解释器执行")
    # 2) 解码 + 动态执行
    dec, ex = DECODE_RX.search(text), EXEC_RX.search(text)
    if dec and ex and kind != "doc":
        near = abs(_line_of(text, dec.start()) - _line_of(text, ex.start())) <= 15
        if low_kind:
            conf = "低"
        elif inst or (near and kind == "code"):
            conf = "高"
        else:
            conf = "中"
        add("decode_then_exec", conf, min(dec.start(), ex.start()), "同一文件同时出现解码（base64 等）与动态执行（eval/exec 等）" + ("，位置相近" if near else ""))
    # 3) 长 base64 字面量
    if kind != "doc":
        for m in list(B64_LIT_RX.finditer(text))[:3]:
            s = m.group(1)
            if len(set(s)) < 12:
                continue
            if kind == "code" and (dec or ex):
                add("long_base64", "高" if inst else "中", m.start(), f"长 base64 字面量（{len(s)} 字符），同文件有解码或动态执行")
            else:
                add("long_base64", "低", m.start(), f"长 base64 字面量（{len(s)} 字符）")
    # 4) 转义串 / fromCharCode / 混淆器签名
    m = HEX_ESC_RX.search(text)
    if m and kind != "doc":
        add("hex_escape_blob", "中" if kind == "code" and inst else "低", m.start(), "大量 \\xNN 转义字符组成的字符串")
    m = CHARCODE_RX.search(text)
    if m and kind != "doc":
        add("charcode_array", "中" if kind == "code" else "低", m.start(), "String.fromCharCode 拼接大量字符码（常见混淆手法）")
    n_obf = len(OBFUSCATOR_RX.findall(text))
    pk = PACKER_RX.search(text)
    if (n_obf >= p["obfuscator_min_hits"] or pk) and kind != "doc":
        conf = "低" if kind in ("test", "vendor", "minified") else ("高" if inst else "中")
        add("obfuscator_signature", conf, (pk or OBFUSCATOR_RX.search(text)).start(), f"JS 混淆器签名（_0x 标识符 {n_obf} 处{'，含 packer 头' if pk else ''}）")
    # 5) 超长单行
    for i, ln in enumerate(text.split("\n"), 1):
        if len(ln) >= p["long_line"]:
            data_like = kind in ("minified", "doc", "test", "vendor") or _ext(path) in (".svg", ".json", ".jsonc", ".ipynb")
            conf = "低" if data_like or not inst else "中"
            out.append(_finding("long_line", conf, path, i, kind, f"超长单行（{len(ln)} 字符）"))
            break
    # 6) 高熵字符串（只记低置信）
    if kind == "code":
        for m in HIGH_ENTROPY_TOKEN_RX.finditer(text):
            s = m.group(1)
            if _entropy(s) >= p["entropy_min"] and re.search(r"[A-Z]", s) and re.search(r"[a-z]", s) and re.search(r"\d", s):
                add("high_entropy_string", "低", m.start(), f"高熵字符串（{len(s)} 字符）")
                break
    # 7) 读取凭据路径 / 秘密环境变量 + 网络发送
    cred, net = CRED_RX.search(text), NET_SEND_RX.search(text)
    if cred and kind != "doc":
        if net and kind == "code":
            add("credential_read_and_send", "高" if inst else "中", cred.start(), "同一文件读取常见凭据存放位置，且有网络发送调用")
        else:
            add("credential_path_read", "中" if (inst and kind == "code") else "低", cred.start(), "出现常见凭据存放路径")
    envs = ENV_SECRET_RX.search(text)
    if envs and net and inst and kind == "code" and not cred:
        add("env_secret_in_install", "中", envs.start(), "安装/构建上下文读取疑似秘密的环境变量，且有网络调用")
    # 8) 钱包地址（需上下文）
    if kind == "code":
        wm = WALLET_RX.search(text)
        if wm and CRYPTO_ADDR_CONTEXT_RX.search(text):
            clip = CLIPBOARD_RX.search(text)
            add("wallet_address", "中" if clip else "低", wm.start(), "代码中出现疑似加密货币地址且有钱包相关上下文" + ("，并涉及剪贴板" if clip else ""))
    # 9) setup.py 自定义安装命令
    if base == "setup.py":
        m = SETUP_CMD_RX.search(text)
        if m:
            risky = bool(download_exec_matches(text) or (dec and ex) or (cred and net))
            add("setup_py_custom_command", "高" if risky else "低", m.start(), "setup.py 自定义安装命令或在安装时启动子进程" + ("，且含下载执行/解码执行/读凭据并外发" if risky else "（很多项目如此，仅记录）"))
    # 10) Dockerfile RUN curl/wget（非管道执行）
    if base.startswith("dockerfile") or base == "containerfile":
        for m in list(re.finditer(r"^[ \t]*RUN\b[^\n]*\b(?:curl|wget)\b", text, re.M))[:3]:
            if not DOWNLOAD_EXEC_RX.search(m.group(0)):
                add("dockerfile_run_download", "低", m.start(), "Dockerfile 的 RUN 里下载文件（构建镜像常见）")
    return out


def scan_package_json(path, text):
    """package.json 的生命周期脚本清单与规则。"""
    out, hooks = [], []
    try:
        j = json.loads(text)
    except ValueError:
        return out, hooks
    scripts = j.get("scripts") if isinstance(j, dict) else None
    if not isinstance(scripts, dict):
        return out, hooks
    kind = path_kind(path)
    for k in LIFECYCLE:
        v = scripts.get(k)
        if not isinstance(v, str):
            continue
        hooks.append({"path": path, "hook": k, "kind": "npm_lifecycle"})
        low = kind in ("test", "vendor")
        if DOWNLOAD_EXEC_RX.search(v):
            out.append(_finding("download_exec", "低" if low else "高", path, 1, kind, f"npm {k} 脚本下载后直接执行"))
        if DECODE_RX.search(v) and EXEC_RX.search(v):
            out.append(_finding("decode_then_exec", "低" if low else "高", path, 1, kind, f"npm {k} 脚本解码后动态执行"))
        if (CRED_RX.search(v) or ENV_SECRET_RX.search(v) or SHELL_SECRET_RX.search(v)) and NET_SEND_RX.search(v):
            out.append(_finding("credential_read_and_send", "低" if low else "高", path, 1, kind, f"npm {k} 脚本读取凭据/秘密并有网络调用"))
        if re.search(r"\bnode\s+[^\s]+\.(?:js|cjs|mjs)\b", v):
            out.append(_finding("lifecycle_runs_local_script", "低", path, 1, kind, f"npm {k} 运行仓库内脚本（该脚本另行按 C2 规则检查）"))
    return out, hooks


_NODE_EXTS = (".js", ".cjs", ".mjs")
MAX_SCRIPT_CHARS = 4000  # 单条生命周期脚本命令的长度上限（超出部分不看），配合线性分词杜绝 ReDoS
_SEG_SPLIT_RX = re.compile(r"[;&|]")
_OPT_RX = re.compile(r"--?[\w-]+")


def _isword(ch):
    return ch.isalnum() or ch == "_"


def _script_target(tok):
    """取 token 里以 .js/.cjs/.mjs 结尾、且后面不是单词字符的最长前缀（与旧正则 ([^\\s;&|]+\\.(?:js|cjs|mjs))\b 等价），线性扫描。"""
    best = None
    j = tok.find(".")
    while j >= 0:
        for ext in _NODE_EXTS if j > 0 else ():
            e = j + len(ext)
            if tok.startswith(ext, j) and (e == len(tok) or not _isword(tok[e])):
                best = tok[:e]
        j = tok.find(".", j + 1)
    return best


def node_script_refs(cmd):
    """npm 脚本命令里 「node [选项...] <文件>.js」 直接运行的文件（线性分词：先按 ; & | 分段，再按空白分 token；不用可回溯的正则）。"""
    out = []
    for seg in _SEG_SPLIT_RX.split((cmd or "")[:MAX_SCRIPT_CHARS]):
        toks = seg.split()
        for i, t in enumerate(toks):
            if not t.endswith("node") or (len(t) > 4 and _isword(t[-5])):
                continue
            k = i + 1
            while k < len(toks) and _OPT_RX.fullmatch(toks[k]):
                k += 1
            if k < len(toks):
                ref = _script_target(toks[k])
                if ref:
                    out.append(ref)
    return out


def lifecycle_script_refs(files):
    """P7 v2：npm 生命周期脚本（preinstall/install/postinstall…）里 node 直接运行的仓库内文件路径集合。"""
    refs = set()
    for path, text in files.items():
        if text is None or path.rsplit("/", 1)[-1].lower() != "package.json":
            continue
        try:
            scripts = json.loads(text).get("scripts")
        except (ValueError, AttributeError):
            continue
        if not isinstance(scripts, dict):
            continue
        d = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        for k in LIFECYCLE:
            v = scripts.get(k)
            if isinstance(v, str):
                for rel in node_script_refs(v):
                    while rel.startswith("./"):
                        rel = rel[2:]
                    refs.add(d + rel)
    return refs


def scan_workflow(path, text):
    out = []
    if PRT_RX.search(text):
        head = CHECKOUT_HEAD_RX.search(text)
        out.append(_finding("actions_pull_request_target", "中" if head else "低", path, _line_of(text, PRT_RX.search(text).start()), "code",
                            "工作流使用 pull_request_target" + ("，并检出 PR 头提交（fork 代码可能在有权限的上下文里运行）" if head else "（未发现检出 PR 头提交）")))
    unpinned = 0
    for m in USES_RX.finditer(text):
        ref = m.group(1)
        if ref.startswith(("./", "docker://")):
            continue
        if "@" not in ref or not SHA_PIN_RX.match(ref.rsplit("@", 1)[1]):
            unpinned += 1
    if unpinned:
        out.append(_finding("actions_unpinned", "低", path, 1, "code", f"{unpinned} 个第三方 action 未固定到提交 SHA（按 tag/分支引用）"))
    return out


# ---------------- release 资产（只用 API 元数据：名称与大小；不下载资产） ----------------
_EXEC_ASSET_EXT = (".exe", ".msi", ".dll", ".dmg", ".pkg", ".deb", ".rpm", ".apk", ".appimage", ".bin", ".run", ".jar", ".so", ".dylib", ".sh", ".ps1", ".bat", ".zip", ".tar.gz", ".tgz", ".tar.xz", ".7z")
_SIG_EXT = (".sig", ".asc", ".sha256", ".sha512", ".sha256sum", ".sha512sum", ".md5", ".sigstore", ".intoto.jsonl", ".bundle", ".sbom", ".spdx", ".spdx.json", ".cdx.json")
_BUILD_WF_RX = re.compile(r"release|publish|build|deploy|goreleaser|upload", re.I)


def release_asset_check(releases, workflow_names=()):
    rel = [r for r in (releases or []) if not r.get("draft")]
    assets = [a for r in rel for a in (r.get("assets") or [])]
    if not rel:
        return {"available": False, "reason": "未读取到 release 或没有 release"}
    base_note = "只依据 API 返回的资产名称与大小；未下载资产，因此没有计算哈希或核对魔数（也不向任何第三方上传）"
    if not assets:
        return {"available": True, "n_releases": len(rel), "n_assets": 0, "findings": [], "note": "release 没有上传资产（可能由包注册表分发）；" + base_note}
    low = [(a.get("name") or "").lower() for a in assets]
    sig = [n for n in low if n.endswith(_SIG_EXT) or "checksum" in n or "sha256sums" in n or "sha512sums" in n]
    exe = [n for n in low if n.endswith(_EXEC_ASSET_EXT)]
    script_like = [n for n in low if n.endswith((".sh", ".ps1", ".bat", ".exe"))]
    build_wf = [w for w in workflow_names if _BUILD_WF_RX.search(w)]
    findings = []
    if script_like and not sig:
        findings.append({"rule": "asset_executable_without_checksum", "confidence": "低", "note": f"{len(script_like)} 个可执行/脚本类资产，且这些 release 未见校验和或签名文件"})
    if exe and not build_wf:
        findings.append({"rule": "asset_without_build_workflow", "confidence": "低", "note": "有可执行/压缩包类资产，但仓库工作流文件名里未见构建/发布流程（可能使用其他 CI）"})
    return {"available": True, "n_releases": len(rel), "n_assets": len(assets), "n_exec_like": len(exe), "n_signature_or_checksum": len(sig),
            "build_workflows": len(build_wf), "findings": findings, "note": base_note}


# ---------------- C3 遥测 ----------------
_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load_sdk_list(path=None):
    with open(path or os.path.join(_DATA_DIR, "telemetry_sdks.json"), encoding="utf-8") as f:
        return json.load(f)


URL_RX = re.compile(r"\bhttps?://(?:[A-Za-z0-9_.~%!$&'()*+,;=:-]{1,200}@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?", re.I)
IP_RX = re.compile(r"\bhttps?://((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?")
DOC_TELEMETRY_RX = re.compile(r"\btelemetry\b|usage statistics|usage data|\btelemetr\w*|遥测|使用情况统计|anonymous usage", re.I)
DOC_DENY_RX = re.compile(r"(?:\bno\b|\bwithout\b|does not|doesn't|do not|don't|\bnever\b|\bzero\b|\bnot\b)\s+(?:\w+\s+){0,3}(?:telemetry|tracking|analytics|phone[- ]home)|telemetry[- ]free|does not collect|doesn't collect|不收集|无遥测|没有遥测", re.I)
DOC_DISABLE_RX = re.compile(r"(?:disable|opt[- ]out|turn off|关闭|禁用)[^.\n]{0,60}(?:telemetry|analytics|tracking)|(?:telemetry|analytics)[^.\n]{0,40}(?:disable|opt[- ]out|turn off)", re.I)
OPT_OUT_RX = re.compile(r"DO_NOT_TRACK|DISABLE_TELEMETRY|TELEMETRY_DISABLED|NO_TELEMETRY|NO_ANALYTICS|DISABLE_ANALYTICS|--disable-telemetry|--no-telemetry|--no-analytics|--disable-analytics|opt[-_ ]?out|telemetry[_.]?enabled\s*[:=]\s*(?:false|False|0)|analytics[_.]?enabled\s*[:=]\s*(?:false|False|0)|HOMEBREW_NO_ANALYTICS|CHECKPOINT_DISABLE|_TELEMETRY_OPTOUT", re.I)
OPT_IN_RX = re.compile(r"opt[-_ ]?in\b|enable[-_ ]telemetry|would you like to (?:send|help)|是否同意", re.I)
ID_FIELD_RX = re.compile(r"['\"](distinct_id|anonymous_id|anon_id|device_id|machine_id|machineId|installation_id|install_id|client_id|session_id|user_id|uuid|os_version|platform|arch|hostname)['\"]")
DEP_FILES = ("package.json", "requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "go.mod", "cargo.toml", "gemfile", "pom.xml", "build.gradle", "build.gradle.kts")


def _host_match(host, dom):
    d = dom.split("/")[0].lower()
    host = host.lower()
    return host == d or host.endswith("." + d)


def classify_domain(host, sdks):
    for cat in ("telemetry", "telemetry_vendor", "update_check", "download", "auth"):
        if any(_host_match(host, d) for d in sdks["domains"].get(cat, [])):
            return cat
    return "other"


_REQ_SPEC_RX = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,80})\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@(].*)?$")
_DEV_REQ_FILE_RX = re.compile(r"dev|test|doc|lint|ci|bench|example", re.I)


def _toml(text):
    try:
        import tomllib
        return tomllib.loads(text)
    except (ValueError, ImportError):
        return None


def _req_name(spec):
    m = _REQ_SPEC_RX.match(spec or "")
    return m.group(1).lower().replace("_", "-") if m else None


def dep_entries(path, text):
    """P7 v2：结构化解析依赖清单，返回 [(生态, 包名小写, 范围)]；范围 runtime / dev_or_optional。只为匹配遥测 SDK 名单，不解析版本。"""
    base = path.rsplit("/", 1)[-1].lower()
    out = []
    if base == "package.json":
        try:
            j = json.loads(text)
        except ValueError:
            return out
        if not isinstance(j, dict):
            return out
        for k, scope in (("dependencies", "runtime"), ("devDependencies", "dev_or_optional"), ("optionalDependencies", "dev_or_optional"), ("peerDependencies", "dev_or_optional")):
            if isinstance(j.get(k), dict):
                out += [("npm", x.lower(), scope) for x in j[k]]
        return out
    if base.startswith("requirements") and base.endswith((".txt", ".in")):
        scope = "dev_or_optional" if _DEV_REQ_FILE_RX.search(base[len("requirements"):]) else "runtime"
        for ln in text.splitlines():
            ln = ln.split("#", 1)[0].strip()
            if ln and not ln.startswith("-"):
                n = _req_name(ln)
                if n:
                    out.append(("pypi", n, scope))
        return out
    if base == "pyproject.toml":
        t = _toml(text) or {}
        pr, po = t.get("project") or {}, ((t.get("tool") or {}).get("poetry") or {})
        out += [("pypi", n, "runtime") for n in map(_req_name, pr.get("dependencies") or []) if n]
        for grp in (pr.get("optional-dependencies") or {}).values():
            out += [("pypi", n, "dev_or_optional") for n in map(_req_name, grp or []) if n]
        for grp in (t.get("dependency-groups") or {}).values():
            out += [("pypi", n, "dev_or_optional") for n in map(_req_name, [x for x in grp or [] if isinstance(x, str)]) if n]
        out += [("pypi", k.lower().replace("_", "-"), "runtime") for k in (po.get("dependencies") or {}) if k.lower() != "python"]
        out += [("pypi", k.lower().replace("_", "-"), "dev_or_optional") for k in (po.get("dev-dependencies") or {})]
        for g in (po.get("group") or {}).values():
            out += [("pypi", k.lower().replace("_", "-"), "dev_or_optional") for k in ((g or {}).get("dependencies") or {})]
        return out
    if base == "pipfile":
        t = _toml(text) or {}
        out += [("pypi", k.lower().replace("_", "-"), "runtime") for k in (t.get("packages") or {})]
        out += [("pypi", k.lower().replace("_", "-"), "dev_or_optional") for k in (t.get("dev-packages") or {})]
        return out
    if base in ("setup.py", "setup.cfg"):
        scope = None
        for tok in re.finditer(r"install_requires|extras_require|tests_require|setup_requires|^\[[^\]]+\]|['\"]([^'\"\n]{1,120})['\"]|^[ \t]{2,}([A-Za-z0-9][^\s#]*)", text, re.M):
            w = tok.group(0)
            if w == "install_requires":
                scope = "runtime"
            elif w in ("extras_require", "tests_require", "setup_requires"):
                scope = "dev_or_optional"
            elif w.startswith("["):
                scope = "dev_or_optional" if "extras_require" in w else None
            elif scope:
                n = _req_name(tok.group(1) or tok.group(2))
                if n:
                    out.append(("pypi", n, scope))
        return out
    if base == "go.mod":
        for m in re.finditer(r"^[ \t]*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+v[0-9]", text, re.M | re.I):
            out.append(("go", m.group(1).lower(), "runtime"))
        return out
    if base == "cargo.toml":
        t = _toml(text) or {}
        for k, scope in (("dependencies", "runtime"), ("dev-dependencies", "dev_or_optional"), ("build-dependencies", "dev_or_optional")):
            for n, v in (t.get(k) or {}).items():
                out.append(("cargo", n.lower(), "dev_or_optional" if isinstance(v, dict) and v.get("optional") else scope))
        return out
    if base == "gemfile":
        depth = 0
        for ln in text.splitlines():
            st = ln.strip()
            if re.match(r"group\b.*\bdo\b", st):
                depth += 1
            elif st == "end" and depth:
                depth -= 1
            m = re.match(r"gem\s+['\"]([^'\"]+)['\"]", st)
            if m:
                out.append(("gem", m.group(1).lower(), "dev_or_optional" if depth else "runtime"))
        return out
    return out


def _match_dep(entries, sdk):
    """返回命中的最强范围（runtime 优先），未命中返回 None。按生态分别匹配。"""
    best = None
    for eco, n, scope in entries:
        for pat in sdk.get(eco, []):
            p = pat.lower().replace("_", "-") if eco == "pypi" else pat.lower()
            nn = n.replace("_", "-") if eco == "pypi" else n
            hit = (nn.startswith(p) if p.endswith(("/", "-")) else (nn == p or (eco == "go" and nn.startswith(p + "/"))))
            if hit:
                if scope == "runtime":
                    return "runtime"
                best = scope
    return best


_LANG_BY_EXT = {".py": "py", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".vue": "js", ".svelte": "js", ".html": "js", ".htm": "js",
                ".go": "go", ".java": "jvm", ".kt": "jvm", ".kts": "jvm", ".scala": "jvm", ".groovy": "jvm", ".rb": "rb", ".rs": "rs", ".cs": "cs"}
_RX_CACHE = {}


def _import_rx(lang, mod):
    key = (lang, mod)
    if key in _RX_CACHE:
        return _RX_CACHE[key]
    e = re.escape(mod)
    pre = mod.endswith("/")
    if lang == "py":
        rx = r"^[ \t]*(?:import|from)[ \t]+" + e + r"(?=[\s.,;]|$)"
    elif lang == "js":
        rx = r"(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^[ \t]*import\s+)['\"\x60]" + e + ("" if pre else r"(?=['\"\x60/])")
    elif lang == "go":
        rx = '"' + e + (r'[^"\n]*"' if pre else r'(?:/[^"\n]*)?"')
    elif lang == "jvm":
        rx = r"^[ \t]*import\s+(?:static\s+)?" + e + r"\b"
    elif lang == "rb":
        rx = r"^[ \t]*require\s*\(?\s*['\"]" + e + r"(?=['\"/])"
    elif lang == "rs":
        rx = r"\b(?:use|extern\s+crate)\s+(?:::)?" + e + r"\b"
    else:
        rx = r"^[ \t]*using\s+" + e + r"\b"
    _RX_CACHE[key] = re.compile(rx, re.M | (re.I if lang == "go" else 0))
    return _RX_CACHE[key]


def _first_live(rx, text):
    """第一个不在注释行里的命中；没有则 None。"""
    for m in rx.finditer(text):
        if not in_comment_line(text, m.start()):
            return m
    return None


def code_sdk_hits(path, text, sdk):
    """P7 v2：代码里的结构化 SDK 证据：import/require/use 语句、带标识符边界的 API 调用、网页脚本地址。返回 via 集合。"""
    via = set()
    lang = _LANG_BY_EXT.get(_ext(path))
    if lang:
        for mod in (sdk.get("modules") or {}).get(lang, []):
            if _first_live(_import_rx(lang, mod), text):
                via.add("import")
                break
    if lang in ("js", "py", "go", "jvm", "rb", "rs", "cs") or path_kind(path) == "minified":
        for c in sdk.get("calls", []):
            rx = _RX_CACHE.setdefault(("call", c), re.compile(r"(?<![\w$])" + re.escape(c)))
            if _first_live(rx, text):
                via.add("api_call")
                break
    if lang == "js" or path_kind(path) == "minified":
        if any(sc in text for sc in sdk.get("scripts", [])):
            via.add("script")
    return via


def scan_c3(files, sdks=None):
    sdks = sdks or load_sdk_list()
    hits, domains, ips = {}, {}, []
    opt_out, opt_in, payload_fields = [], [], Counter()
    doc_decl, doc_deny, doc_disable = [], [], []

    def hit(sdk, via, path, productive):
        h = hits.setdefault(sdk["id"], {"id": sdk["id"], "kind": sdk["kind"], "via": set(), "paths": set(), "productive": False})
        h["via"].add(via)
        h["paths"].add(path)
        h["productive"] = h["productive"] or productive

    for path, text in files.items():
        kind = path_kind(path)
        base = path.rsplit("/", 1)[-1].lower()
        if kind == "vendor":
            continue
        productive = kind not in ("test", "doc")
        if base in DEP_FILES or (base.startswith("requirements") and base.endswith((".txt", ".in"))):
            entries = dep_entries(path, text)
            for sdk in sdks["sdks"]:
                sc = _match_dep(entries, sdk)
                if sc == "runtime":
                    hit(sdk, "dependency", path, productive)
                elif sc:
                    hit(sdk, "dependency_dev_or_optional", path, False)
        if kind in ("code", "other", "minified") or _ext(path) in (".html", ".htm"):
            for sdk in sdks["sdks"]:
                for v in code_sdk_hits(path, text, sdk):
                    hit(sdk, v, path, productive)
        for m in URL_RX.finditer(text):
            hst = m.group(1).lower().strip(".")
            cat = classify_domain(hst, sdks)
            d = domains.setdefault(hst, {"host": hst, "category": cat, "paths": set(), "in_doc": False, "in_code": False})
            d["paths"].add(path)
            if kind == "doc":
                d["in_doc"] = True
            elif kind != "test" and not in_comment_line(text, m.start()):
                d["in_code"] = True
        for m in IP_RX.finditer(text):
            if len(ips) < 200:
                ips.append({"ip": m.group(1), "path": path})
        if kind in ("code", "other", "doc"):
            m = OPT_OUT_RX.search(text)
            if m and len(opt_out) < 50:
                opt_out.append({"path": path, "line": _line_of(text, m.start()), "token": m.group(0)[:40]})
            m = OPT_IN_RX.search(text)
            if m and len(opt_in) < 50:
                opt_in.append({"path": path, "line": _line_of(text, m.start()), "token": m.group(0)[:40]})
        if kind == "code" and re.search(r"telemetry|analytics", text, re.I):
            for m in ID_FIELD_RX.finditer(text):
                payload_fields[m.group(1)] += 1
        if kind == "doc" or base.startswith("readme"):
            has_t = DOC_TELEMETRY_RX.search(text)
            deny = DOC_DENY_RX.search(text)
            if has_t and deny:
                doc_deny.append(path)
            elif has_t:
                doc_decl.append(path)
            elif deny:
                doc_deny.append(path)
            if has_t and DOC_DISABLE_RX.search(text):
                doc_disable.append(path)
    ev_ids = {x["id"] for x in sdks["sdks"] if x.get("evidence", True)}
    sdk_list = [{"id": h["id"], "kind": h["kind"], "via": sorted(h["via"]), "paths": sorted(h["paths"])[:10], "n_paths": len(h["paths"]), "in_test_or_doc_only": not h["productive"],
                 "counts_as_evidence": h["productive"] and h["id"] in ev_ids}
                for h in hits.values()]
    tel_domains = [d for d in domains.values() if d["category"] == "telemetry"]
    code_evidence = any(s["counts_as_evidence"] for s in sdk_list) or any(d["in_code"] for d in tel_domains)
    if doc_deny and not doc_decl:
        doc_claim = "denies"
    elif doc_decl:
        doc_claim = "declares"
    else:
        doc_claim = "none"
    mismatch = None
    if doc_claim == "denies" and code_evidence:
        mismatch = "文档声明不收集/无遥测，但代码或依赖里有遥测相关 SDK/域名"
    elif doc_claim == "none" and code_evidence:
        mismatch = "代码或依赖里有遥测相关 SDK/域名，文档中未见遥测说明"
    if opt_in and not opt_out:
        switch = "opt-in 迹象"
    elif opt_out and not opt_in:
        switch = "可关闭（opt-out）迹象"
    elif opt_in and opt_out:
        switch = "两者都有迹象"
    else:
        switch = "未见开关迹象"
    return {
        "sdks": sorted(sdk_list, key=lambda s: s["id"]), "n_sdks": len(sdk_list),
        "domains": sorted(({"host": d["host"], "category": d["category"], "n_paths": len(d["paths"]), "paths": sorted(d["paths"])[:5], "in_doc": d["in_doc"], "in_code": d["in_code"]} for d in domains.values()),
                          key=lambda d: (d["category"] != "telemetry", d["host"]))[:300],
        "domains_by_category": dict(Counter(d["category"] for d in domains.values())),
        "n_domains": len(domains), "n_ip_urls": len(ips), "ip_urls": ips[:10],
        "telemetry_domains": sorted({d["host"] for d in tel_domains}),
        "code_evidence": bool(code_evidence),
        "opt_out": opt_out[:10], "n_opt_out": len(opt_out), "opt_in": opt_in[:10], "n_opt_in": len(opt_in), "default_switch": switch,
        "payload_fields": dict(payload_fields.most_common(20)),
        "doc_claim": doc_claim, "doc_declares": sorted(set(doc_decl))[:5], "doc_denies": sorted(set(doc_deny))[:5], "doc_mentions_disable": sorted(set(doc_disable))[:5],
        "mismatch": mismatch, "sdk_list_version": sdks.get("_version"),
    }


# ---------------- C4 隐私 ----------------
PRIVACY_FILE_RX = re.compile(r"(^|/)(privacy|privacy[-_]policy|privacy[-_]statement|datenschutz)([-_.][a-z]+)?\.(md|rst|txt|html)$|(^|/)privacy/[^/]+$", re.I)
PRIVACY_SECTION_RX = re.compile(r"^#{1,4}\s*.*(privacy|隐私|data collection|数据收集)", re.I | re.M)  # P5b v1（保留供对照）
# P7 v2：标题本身就是隐私主题（短标题），且所在文件不是设计文档/RFC/变更日志，且标题下文有数据处理措辞
_HEADING_RX = re.compile(r"^(?:#{1,4}[ \t]*(?P<md>[^\n]{1,100})|(?P<rst>[^\n#][^\n]{0,99})\n[=\-~^]{3,})[ \t]*$", re.M)
PRIVACY_TITLE_RX = re.compile(r"^[\W_]*(?:(?:your |our |project |user |data |online )?privacy(?: (?:policy|statement|notice|information|considerations))?"
                              r"|data (?:collection|privacy|protection)(?: (?:policy|statement|notice))?|(?:telemetry|analytics|usage data) (?:and|&) privacy|privacy (?:and|&) (?:telemetry|data|data collection|analytics|security)"
                              r"|what data (?:do we|we) collect|隐私(?:政策|声明|说明|保护)?|数据收集(?:说明)?)[\W_]*$", re.I)
DESIGN_DOC_RX = re.compile(r"(^|/)(rfcs?|design(?:-docs?)?|adrs?|proposals?|decisions|internal|meetings?|minutes|notes|blog|posts|news|changelogs?|history|releases?|release-notes|"
                           r"i18n|l10n|locales?|translations?)(/|$)|(^|/)(changelog|changes|history|news|releases?|release[-_]notes)[^/]*$|(^|/)\d{3,4}-[^/]+\.(md|rst)$", re.I)
DATA_PRACTICE_RX = re.compile(r"\b(?:collect\w*|shar(?:e|es|ing)|stor(?:e|es|ed|ing)|send\w*|sent|transmit\w*|process\w*|track\w*|personal (?:data|information)|cookies?|telemetry|analytics|retain\w*|GDPR)\b|收集|存储|共享|上传|个人信息", re.I)


def privacy_sections(path, text):
    """P7 v2：返回该文件中「项目自身隐私声明」段落的标题个数（0 表示没有）。"""
    if path_kind(path) != "doc" and not path.rsplit("/", 1)[-1].lower().startswith("readme"):
        return 0
    if DESIGN_DOC_RX.search(path):
        return 0
    n = 0
    for m in _HEADING_RX.finditer(text):
        title = (m.group("md") or m.group("rst") or "").strip().strip("*_`").strip()
        if PRIVACY_TITLE_RX.match(title) and DATA_PRACTICE_RX.search(text[m.end():m.end() + 1500]):
            n += 1
    return n
STORAGE_RULES = [
    ("local_file", re.compile(r"os\.path\.expanduser\(\s*['\"]~|\bhomedir\(\)|XDG_(?:DATA|CONFIG|CACHE)_HOME|\bappdirs\b|\bplatformdirs\b|~/\\.[\w-]+|\bAPPDATA\b|\bLOCALAPPDATA\b")),
    ("database", re.compile(r"\bsqlite3?\b|\bpostgres(?:ql)?\b|\bmysql\b|\bmongodb\b|\bredis\b|\bleveldb\b|\bboltdb\b|\bduckdb\b|\bindexedDB\b", re.I)),
    ("cloud_sdk", re.compile(r"\bboto3\b|@aws-sdk/|google-cloud-|azure-storage|@google-cloud/|\bfirebase\b|\bsupabase\b", re.I)),
    ("third_party_api", re.compile(r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.stripe\.com", re.I)),
]
ACCOUNT_RX = re.compile(r"\b(?:e-?mail(?:_address)?|username|phone(?:_number)?|password)\b", re.I)
DEVICE_ID_RX = re.compile(r"\b(?:device_id|deviceId|machine_id|machineId|installation_id|install_id|hardware_id|mac_address|getmac)\b")
SELFHOST_RX = re.compile(r"self[- ]host|selfhost|docker[- ]compose|on[- ]prem", re.I)


def scan_c4(files, tree_paths):
    priv_files = sorted(p for p in tree_paths if PRIVACY_FILE_RX.search(p) and path_kind(p) in ("doc", "other") and not DESIGN_DOC_RX.search(p))
    sections = sorted(path for path, text in files.items() if text and privacy_sections(path, text))
    storage, acct, dev, selfhost = {}, [], [], False
    for path, text in files.items():
        kind = path_kind(path)
        if kind in ("test", "vendor"):
            continue
        if kind == "code":
            for name, rx in STORAGE_RULES:
                if rx.search(text):
                    storage.setdefault(name, set()).add(path)
            if ACCOUNT_RX.search(text):
                acct.append(path)
            if DEVICE_ID_RX.search(text):
                dev.append(path)
        if SELFHOST_RX.search(text):
            selfhost = True
    return {
        "privacy_files": priv_files[:10], "n_privacy_files": len(priv_files),
        "privacy_sections": sections[:10], "n_privacy_sections": len(sections),
        "has_privacy_statement": bool(priv_files or sections),
        "storage": {k: {"n_paths": len(v), "paths": sorted(v)[:5]} for k, v in sorted(storage.items())},
        "account_field_paths": sorted(acct)[:5], "n_account_field_files": len(acct),
        "device_id_paths": sorted(dev)[:5], "n_device_id_files": len(dev),
        "self_host_mentioned": selfhost,
        "note": "只能看客户端/仓库代码；服务端如何处理数据不可见。隐私文件的最近更新时间需要提交历史，浅克隆（depth=1）无法给出。",
    }


# ---------------- 汇总 ----------------
def scan_files(files, tree_paths=None, releases=None, params=None, sdks=None):
    """files: {path: text}；tree_paths: 仓库全部路径。返回可 JSON 序列化的结果。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    tree_paths = list(tree_paths if tree_paths is not None else files)
    c2, hooks, wf_names = [], [], []
    install_refs = lifecycle_script_refs(files)
    for path, text in sorted(files.items()):
        if text is None:
            continue
        base = path.rsplit("/", 1)[-1].lower()
        kind = path_kind(path)
        if base == "package.json":
            f, h = scan_package_json(path, text)
            c2 += f
            hooks += h
        if path.startswith(".github/workflows/") and base.endswith((".yml", ".yaml")):
            c2 += scan_workflow(path, text)
            wf_names.append(base)
        if kind == "vendor":
            continue
        if is_install_context(path):
            hooks.append({"path": path, "hook": "install_context", "kind": "file"})
        c2 += scan_c2_file(path, text, p, install_refs)
    seen, ded = set(), []
    for f in c2:
        k = (f["rule"], f["path"], f["line"])
        if k not in seen:
            seen.add(k)
            ded.append(f)
    high = [f for f in ded if f["confidence"] == "高"]
    med = [f for f in ded if f["confidence"] == "中"]
    ra = release_asset_check(releases, wf_names) if releases is not None else {"available": False, "reason": "未提供 release 数据"}
    return {
        "available": True, "rules_version": RULES_VERSION, "params": p,
        "n_files_scanned": sum(1 for t in files.values() if t is not None),
        "c2": {"findings": ded, "n_findings": len(ded), "by_confidence": dict(Counter(f["confidence"] for f in ded)), "high": high, "n_high": len(high), "n_medium": len(med),
               "high_rules": sorted({f["rule"] for f in high}), "medium_rules": sorted({f["rule"] for f in med}),
               "install_hooks": hooks[:50], "n_install_hooks": len(hooks), "release_assets": ra},
        "c3": scan_c3(files, sdks),
        "c4": scan_c4(files, tree_paths),
    }


def load_repo_files(repo_path, params=None):
    """从只读 bare 克隆读取文本文件（不检出、不执行）。返回 (files, tree_paths, usage)。"""
    from .gitclone import list_tree, read_blobs
    p = {**DEFAULT_PARAMS, **(params or {})}
    tree = list_tree(repo_path)
    paths = [e["path"] for e in tree]
    cand = [e for e in tree if is_text_path(e["path"]) and e.get("mode") != "120000" and (e["size"] or 0) <= p["max_file_bytes"]]
    cand.sort(key=lambda e: (e["path"].count("/"), e["path"]))
    sel, total, skipped_limit = [], 0, 0
    for e in cand:
        if len(sel) >= p["max_files"] or total + (e["size"] or 0) > p["max_total_bytes"]:
            skipped_limit += 1
            continue
        sel.append(e)
        total += e["size"] or 0
    blobs = read_blobs(repo_path, [e["sha"] for e in sel], head_bytes=p["max_file_bytes"])
    files, binary_skipped = {}, 0
    for e in sel:
        b = blobs.get(e["sha"])
        if b is None:
            continue
        if b"\0" in b[:8000]:
            binary_skipped += 1
            continue
        files[e["path"]] = b.decode("utf-8", "replace")
    usage = {"candidates": len(cand), "read": len(files), "bytes": total, "skipped_over_limit": skipped_limit, "binary_skipped": binary_skipped, "not_text_candidates": len(tree) - len(cand)}
    return files, paths, usage


def analyze_repo(repo_path, releases=None, params=None):
    try:
        files, paths, usage = load_repo_files(repo_path, params)
    except (RuntimeError, ValueError, OSError) as e:
        return {"available": False, "reason": f"读取仓库文件失败：{e}"}
    out = scan_files(files, paths, releases, params)
    out["usage"] = usage
    return out


def c2_flag(res, params=None):
    p = {**DEFAULT_PARAMS, **(params or {})}
    return res["c2"]["n_high"] >= p["c2_high_min_rules"]


def c3_flag(res):
    """遥测证据：代码/依赖里有已知遥测 SDK，或代码里有遥测类域名。"""
    return bool(res["c3"]["code_evidence"])


def public_view(r):
    """公开版：只留计数、规则 id、置信度与类别；去掉路径、域名、字段名、开关 token。"""
    if not r or not r.get("available"):
        return r
    c2, c3, c4 = r["c2"], r["c3"], r["c4"]
    ra = c2.get("release_assets") or {}
    return {
        "available": True, "public": True, "rules_version": r.get("rules_version"), "n_files_scanned": r.get("n_files_scanned"),
        "c2": {"n_findings": c2["n_findings"], "by_confidence": c2["by_confidence"], "n_high": c2["n_high"], "n_medium": c2["n_medium"],
               "high_rules": c2["high_rules"], "medium_rules": c2["medium_rules"], "n_install_hooks": c2["n_install_hooks"],
               "findings": [{"rule": f["rule"], "confidence": f["confidence"]} for f in c2["findings"]],
               "high": [{"rule": f["rule"], "confidence": f["confidence"]} for f in c2["high"]],
               "release_assets": {k: v for k, v in ra.items() if k != "findings"} | {"findings": [{"rule": f["rule"], "confidence": f["confidence"]} for f in ra.get("findings", [])]},
               "install_hooks": []},
        "c3": {"n_sdks": c3["n_sdks"], "sdks": [{"id": s["id"], "kind": s["kind"], "via": s["via"]} for s in c3["sdks"]],
               "domains_by_category": c3["domains_by_category"], "n_domains": c3["n_domains"], "n_ip_urls": c3["n_ip_urls"],
               "n_telemetry_domains": len(c3["telemetry_domains"]), "code_evidence": c3["code_evidence"],
               "n_opt_out": c3["n_opt_out"], "n_opt_in": c3["n_opt_in"], "default_switch": c3["default_switch"],
               "payload_field_kinds": len(c3["payload_fields"]), "doc_claim": c3["doc_claim"], "mismatch": c3["mismatch"],
               "domains": [], "telemetry_domains": [], "opt_out": [], "opt_in": [], "payload_fields": {}, "ip_urls": [],
               "doc_declares": [], "doc_denies": [], "doc_mentions_disable": [], "sdk_list_version": c3.get("sdk_list_version")},
        "c4": {"n_privacy_files": c4["n_privacy_files"], "n_privacy_sections": c4["n_privacy_sections"], "has_privacy_statement": c4["has_privacy_statement"],
               "storage": {k: {"n_paths": v["n_paths"], "paths": []} for k, v in c4["storage"].items()},
               "n_account_field_files": c4["n_account_field_files"], "n_device_id_files": c4["n_device_id_files"], "self_host_mentioned": c4["self_host_mentioned"],
               "privacy_files": [], "privacy_sections": [], "account_field_paths": [], "device_id_paths": [], "note": c4["note"]},
        "usage": r.get("usage"),
    }
