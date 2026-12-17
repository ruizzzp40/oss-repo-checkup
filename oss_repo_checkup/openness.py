"""块 B1（续）：闭源/预编译二进制、release 资产、open-core 标记、登录/云服务依赖提示。纯函数：输入是文件清单、文件头字节、文本。
全部是静态启发式，只给「证据提示」，不下「不是开源」的结论。
"""
import re
import struct

# ---------- 二进制识别（魔数 + 扩展名） ----------
EXEC_KINDS = {"elf", "pe", "macho", "java_class", "jar", "wasm", "dex", "pyc", "ar_lib", "bin_ext"}
ARCHIVE_KINDS = {"zip", "gzip", "bzip2", "xz", "7z", "rar"}
_EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".msi", ".apk", ".ipa", ".bin", ".o", ".a", ".lib", ".sys", ".ko", ".elf", ".out", ".jar", ".war", ".ear", ".wasm", ".pyc", ".pyd", ".class", ".dex", ".node"}
_JAR_EXT = {".jar", ".war", ".ear", ".apk", ".aab"}


def magic_kind(head, path=""):
    """根据文件开头字节判断类型；返回 (kind, detail) 或 (None, None)。"""
    p = path.lower()
    ext = "." + p.rsplit(".", 1)[-1] if "." in p.rsplit("/", 1)[-1] else ""
    if head[:4] == b"\x7fELF":
        et = struct.unpack("<H" if head[5:6] != b"\x02" else ">H", head[16:18])[0] if len(head) >= 18 else None
        return "elf", {1: "relocatable", 2: "executable", 3: "shared/pie", 4: "core"}.get(et, "elf")
    if head[:2] == b"MZ" and len(head) >= 0x40:
        off = struct.unpack("<I", head[0x3C:0x40])[0]
        if off + 4 <= len(head) and head[off:off + 4] == b"PE\x00\x00":
            return "pe", "dll" if ext == ".dll" else "exe"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho", "macho"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        n = struct.unpack(">I", head[4:8])[0]
        return ("macho", "fat") if n <= 20 else ("java_class", "class")
    if head[:4] == b"\x00asm":
        return "wasm", "wasm"
    if head[:4] == b"dex\n":
        return "dex", "dex"
    if head[:8] == b"!<arch>\n":
        return "ar_lib", "ar"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return ("jar", ext) if ext in _JAR_EXT else ("zip", "zip")
    if head[:2] == b"\x1f\x8b":
        return "gzip", "gz"
    if head[:3] == b"BZh":
        return "bzip2", "bz2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz", "xz"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z", "7z"
    if head[:4] == b"Rar!":
        return "rar", "rar"
    if ext == ".pyc" and len(head) >= 4 and head[2:4] == b"\r\n":
        return "pyc", "pyc"
    return None, None


# 良性路径：测试夹具、文档、示例资源、构建包装器（这些里的二进制通常是数据或众所周知的包装器）
BENIGN_RX = re.compile(
    r"(^|/)(tests?|__tests__|testdata|test-data|fixtures?|spec|specs|docs?|documentation|examples?|samples?|demos?|assets?|images?|img|static|screenshots?|resources/test|e2e)(/|$)"
    r"|(^|/)gradle/wrapper/gradle-wrapper\.jar$|(^|/)\.mvn/wrapper/|(^|/)gradlew?(\.bat)?$|(^|/)mvnw(\.cmd)?$", re.I)


def is_benign_path(path):
    return bool(BENIGN_RX.search(path))


def classify_binaries(entries, heads, params):
    """entries: list_tree 的 [{path,size,sha}]；heads: {sha: 开头字节}。只读头部判断类型；对没有读到头部的大文件退回扩展名。
    返回聚合结果（路径只在 examples 里出现，最多 12 个）。"""
    n_exec = n_arch = benign = nonbenign = 0
    by_kind, ex, nb_bytes, tot_bytes = {}, [], 0, 0
    unread = 0
    for e in entries:
        tot_bytes += e.get("size") or 0
        head = heads.get(e["sha"])
        if head is None:
            unread += 1
            ext = "." + e["path"].lower().rsplit(".", 1)[-1] if "." in e["path"].rsplit("/", 1)[-1] else ""
            kind = "bin_ext" if ext in _EXEC_EXT else None
        else:
            kind, _ = magic_kind(head, e["path"])
            if kind is None and ("." + e["path"].lower().rsplit(".", 1)[-1]) in _EXEC_EXT and (e.get("size") or 0) > 0 and b"\x00" in head[:1024]:
                kind = "bin_ext"
        if kind is None:
            continue
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if kind in ARCHIVE_KINDS:
            n_arch += 1
            continue
        n_exec += 1
        if is_benign_path(e["path"]):
            benign += 1
            continue
        nonbenign += 1
        nb_bytes += e.get("size") or 0
        if len(ex) < 12:
            ex.append({"path": e["path"], "kind": kind, "size": e.get("size")})
    return {"n_files": len(entries), "n_exec": n_exec, "n_exec_benign": benign, "n_exec_nonbenign": nonbenign, "bytes_exec_nonbenign": nb_bytes, "n_archives": n_arch,
            "by_kind": by_kind, "examples": ex, "unread_heads": unread, "tree_bytes": tot_bytes}


# ---------- release 资产 ----------
_ASSET_EXEC = re.compile(r"\.(exe|msi|dmg|pkg|deb|rpm|apk|ipa|appimage|bin|run|jar|dll|so|dylib|zip|tar\.gz|tgz|tar\.xz|7z)$", re.I)
_ASSET_SIG = re.compile(r"\.(sig|asc|sha256|sha512|sha256sum|minisig|intoto\.jsonl|sbom|spdx\.json|cdx\.json|pem|cosign\.bundle)$|checksums?|sha256sums|sbom|provenance", re.I)
CI_RX = re.compile(r"^(\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.circleci/config\.yml|azure-pipelines\.yml|Jenkinsfile|\.travis\.yml|\.drone\.yml|\.goreleaser\.ya?ml|appveyor\.yml|bitbucket-pipelines\.yml)$")


def release_assets_summary(releases, tree_paths):
    rel = [r for r in (releases or []) if not r.get("draft")]
    names = [a.get("name") or "" for r in rel for a in r.get("assets", [])]
    exe = [n for n in names if _ASSET_EXEC.search(n) and not _ASSET_SIG.search(n)]
    sigs = [n for n in names if _ASSET_SIG.search(n)]
    has_ci = any(CI_RX.match(p) for p in tree_paths) if tree_paths is not None else None
    return {"n_releases": len(rel), "n_assets": len(names), "n_binary_assets": len(exe), "n_integrity_assets": len(sigs),
            "has_ci_config": has_ci, "examples": exe[:5], "ext_seen": sorted({re.search(r"\.[a-z0-9.]+$", n.lower()).group(0) for n in exe if re.search(r"\.[a-z0-9.]+$", n.lower())})[:8]}


# ---------- open-core 标记 ----------
OPENCORE_DIR_RX = re.compile(r"(^|/)(ee|enterprise|commercial|proprietary|premium|pro|paid|cloud-only|closed)(/|$)", re.I)
_PORTIONS = re.compile(r"(portions? of this software|all content that resides under|except for the|the following directories|under the [\"'/]?(?:ee|enterprise)[\"'/]? (?:directory|folder)|enterprise edition|ee license|commercial license)", re.I)


def open_core_markers(tree_paths, license_files, root_license_texts, params):
    """open-core 标记：目录名 + 目录内的许可文件/根许可的「部分条款」说明。返回 {"dirs":[{dir,n_files}], "license_in_dir":[路径], "root_mentions":bool}。"""
    dirs = {}
    for p in tree_paths:
        m = OPENCORE_DIR_RX.search(p)
        if m and p.count("/") <= params["opencore_max_depth"] + 4:
            d = p[: m.end()].rstrip("/")
            if d.count("/") <= params["opencore_max_depth"] - 1 + 0:
                dirs[d] = dirs.get(d, 0) + 1
    dirs = {d: n for d, n in dirs.items() if n >= params["opencore_min_files"]}
    lic_in = [f["path"] for f in license_files if any(f["path"].startswith(d + "/") for d in dirs) and (f["custom"] or f["proprietary"] or any(i != "" for i, _ in f["ids"]))]
    mention = any(_PORTIONS.search(t) for t in root_license_texts)
    return {"dirs": [{"dir": d, "n_files": n} for d, n in sorted(dirs.items(), key=lambda x: -x[1])[:6]], "license_in_dir": lic_in[:6], "root_mentions": bool(mention)}


# ---------- 登录/云服务依赖提示 ----------
_KEY_RX = re.compile(r"\b([A-Z][A-Z0-9]{1,}(?:_[A-Z0-9]+)*?)_(API_KEY|APIKEY|ACCESS_KEY|SECRET_KEY|AUTH_TOKEN|API_TOKEN|TOKEN|SECRET|LICENSE_KEY)\b")
_ACCOUNT_PHRASES = re.compile(
    r"(sign up (?:for|at|on)|create (?:a |an |your )?(?:free )?account|requires? (?:an? )?(?:account|login|api key|license key|subscription)|need (?:an? )?(?:api key|account)|"
    r"get (?:your|an) api key|log ?in (?:to|with) (?:your )?\w+ account|license key|activation (?:key|code)|"
    r"需要(?:注册|登录|账号|账户|API ?Key|密钥|授权码|激活码)|注册(?:账号|账户)|获取 ?API ?Key|申请 ?API ?Key)", re.I)
_HOSTED_ONLY = re.compile(r"(cloud[- ]only|saas only|only available as a (?:hosted|cloud) service|hosted (?:service|version) only|仅提供云服务|仅限云端)", re.I)
_SELFHOST = re.compile(r"(self[- ]?host|on[- ]prem|run (?:it )?locally|offline|docker compose up|docker-compose up|无需联网|本地部署|私有化部署|自托管)", re.I)
CONFIG_EXAMPLE_RX = re.compile(r"(^|/)(\.env\.(example|sample|template|dist)|env\.(example|sample)|\.env\.[a-z]+\.example|config\.(example|sample)\.[a-z]+|docker-compose[^/]*\.ya?ml|compose\.ya?ml)$", re.I)


def _tokens(*names):
    out = set()
    for n in names:
        for t in re.split(r"[^a-z0-9]+", (n or "").lower()):
            if len(t) >= 3:
                out.add(t)
    return out


def cloud_hints(owner, repo, docs, params):
    """docs: [{"path","text"}]（README 与示例配置文件，已限制大小）。返回 {"hits":[{kind,path,line,quote}], "selfhost":[...]}。
    kind: vendor_key（环境变量前缀与项目/所有者同名：典型的「项目自家托管服务」的密钥）、account_phrase、hosted_only。"""
    toks = _tokens(owner, repo)
    hits, selfh = [], []
    for d in docs:
        is_cfg = bool(CONFIG_EXAMPLE_RX.search(d["path"]))
        for ln, line in enumerate(d["text"].splitlines(), 1):
            if len(line) > 400:
                continue
            for m in _KEY_RX.finditer(line):
                pre = m.group(1).lower()
                if toks & {t for t in re.split(r"_", pre) if len(t) >= 3} and len(hits) < 12:
                    hits.append({"kind": "vendor_key", "path": d["path"], "line": ln, "quote": line.strip()[:160]})
                    break
            if not is_cfg:
                m = _ACCOUNT_PHRASES.search(line)
                if m and len(hits) < 12:
                    hits.append({"kind": "account_phrase", "path": d["path"], "line": ln, "quote": line.strip()[:160]})
                m = _HOSTED_ONLY.search(line)
                if m and len(hits) < 12:
                    hits.append({"kind": "hosted_only", "path": d["path"], "line": ln, "quote": line.strip()[:160]})
            if _SELFHOST.search(line) and len(selfh) < 4:
                selfh.append({"path": d["path"], "line": ln, "quote": line.strip()[:160]})
    return {"hits": hits, "selfhost": selfh}


# ---------- README/描述里的「闭源产品 / 仅反馈仓库」自述 ----------
_CLOSED_HINT = re.compile(
    r"(not (?:an? )?open[- ]source|is not open source|closed[- ]source|source (?:code )?(?:is )?(?:not (?:publicly )?available|unavailable|closed)|proprietary (?:software|product|app|application)|"
    r"(?:issue|bug|feedback)[- ](?:tracker|reports?) (?:only|for)|(?:this|the) (?:repo|repository) (?:is )?(?:used |only )?(?:for|to host|hosts|contains only) .{0,40}(?:issues?|feedback|bug reports?|releases?|binaries|documentation|docs)|"
    r"feedback[- ]only|only (?:for|used for) (?:issue|bug|feedback)|binary (?:releases?|distribution) only|"
    r"闭源|不开源|未开源|源码不公开|仅用于(?:反馈|问题反馈|发布|文档)|问题反馈仓库)", re.I)


def closed_product_hint(description, readme_text, n_source_files):
    """description/README 开头里「这是闭源产品或只用于反馈/发布」的自述（关键词规则，E3）。只扫描 README 前 120 行与项目描述。"""
    hits = []
    for src, text in (("description", description or ""), ("readme", "\n".join((readme_text or "").splitlines()[:120]))):
        for ln, line in enumerate(text.splitlines(), 1):
            if len(line) > 600:
                continue
            m = _CLOSED_HINT.search(line)
            if m and len(hits) < 4:
                hits.append({"src": src, "line": ln, "quote": re.sub(r"\s+", " ", line.strip())[:160]})
    return {"hits": hits, "few_source": n_source_files is not None and n_source_files < 5}
