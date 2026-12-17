"""C1 依赖清单解析（只读文本，不执行任何仓库代码）：lockfile → [{eco, name, version, dev, source}]，以及「无法扫描的部分」清单。

生态名沿用 OSV：PyPI / npm / Go / crates.io / RubyGems / Packagist / Maven。
只有「版本被锁定」的依赖才能查漏洞：没有 lockfile、版本是范围、动态依赖、vendored 拷贝、C/系统库、容器镜像都列入 unscannable，不当作「没有漏洞」。
"""
import json
import re
import tomllib

MAX_PKGS = 5000
MAX_FILES = 30
LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock", "pom.xml"}
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)\s*(?:;.*|\s--hash.*|\s*#.*|\\)?\s*$")
_REQ_ANY = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*(?:[<>=!~]=?|===|@|;|$)")
_PROP = "\x24{"


def _p(eco, name, version, dev, src):
    return {"eco": eco, "name": name, "version": version, "dev": dev, "source": src}


def parse_requirements(text, src):
    pk, loose = [], 0
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", "-", "git+", "http")):
            continue
        m = _REQ.match(s)
        if m:
            pk.append(_p("PyPI", m.group(1).lower().replace("_", "-"), m.group(2), None, src))
        elif _REQ_ANY.match(s):
            loose += 1
    return pk, ([{"path": src, "reason": f"{loose} 条依赖未固定版本（范围/无版本），无法确定实际安装的版本"}] if loose else [])


def parse_package_lock(text, src):
    j = json.loads(text)
    pk = []
    if isinstance(j.get("packages"), dict):
        for k, v in j["packages"].items():
            if not k or v.get("link") or not v.get("version"):
                continue
            nm = k.rsplit("node_modules/", 1)[-1]
            pk.append(_p("npm", nm, v["version"], bool(v.get("dev")), src))
    else:
        def walk(d):
            for nm, v in (d or {}).items():
                if v.get("version") and not str(v["version"]).startswith(("file:", "git", "http", "github:")):
                    pk.append(_p("npm", nm, v["version"], bool(v.get("dev")), src))
                walk(v.get("dependencies"))
        walk(j.get("dependencies"))
    return pk, []


def parse_yarn_lock(text, src):
    pk, name = [], None
    for ln in text.splitlines():
        if ln and not ln.startswith((" ", "#")) and ln.rstrip().endswith(":"):
            spec = ln.rstrip()[:-1].split(",")[0].strip().strip('"')
            at = spec.rfind("@")
            name = spec[:at] if at > 0 else None
        else:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', ln)
            if m and name:
                pk.append(_p("npm", name, m.group(1), None, src))
                name = None
    return pk, []


def parse_pnpm_lock(text, src):
    pk, inpk = [], False
    for ln in text.splitlines():
        if re.match(r"^\S", ln):
            inpk = ln.startswith(("packages:", "snapshots:"))
            continue
        if not inpk:
            continue
        m = re.match(r"^\s{2}'?/?((?:@[^/@\s']+/)?[^@/\s']+)(?:@|/)(\d[^(:'\s]*)", ln)
        if m:
            pk.append(_p("npm", m.group(1), m.group(2), None, src))
    return pk, []


def parse_poetry_lock(text, src):
    j = tomllib.loads(text)
    return [_p("PyPI", p["name"].lower().replace("_", "-"), p["version"], p.get("category") == "dev" if "category" in p else None, src) for p in j.get("package", []) if p.get("name") and p.get("version")], []


def parse_pipfile_lock(text, src):
    j = json.loads(text)
    pk = []
    for sec, dev in (("default", False), ("develop", True)):
        for nm, v in (j.get(sec) or {}).items():
            ver = str(v.get("version", ""))
            if ver.startswith("=="):
                pk.append(_p("PyPI", nm.lower().replace("_", "-"), ver[2:], dev, src))
    return pk, []


def parse_go_mod(text, src):
    pk, block = [], False
    for ln in text.splitlines():
        s = ln.split("//")[0].strip()
        if s.startswith("require ("):
            block = True
            continue
        if block and s == ")":
            block = False
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+v(\d\S*)$", s) if (block or s.startswith("require ")) else None
        if m:
            pk.append(_p("Go", m.group(1), m.group(2), None, src))
    return pk, []


def parse_cargo_lock(text, src):
    j = tomllib.loads(text)
    return [_p("crates.io", p["name"], p["version"], None, src) for p in j.get("package", []) if "registry" in str(p.get("source", "")) and p.get("name") and p.get("version")], []


def parse_gemfile_lock(text, src):
    pk, specs = [], False
    for ln in text.splitlines():
        if re.match(r"^\S", ln):
            specs = False
        if ln.strip() == "specs:":
            specs = True
            continue
        m = re.match(r"^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$", ln)
        if specs and m:
            pk.append(_p("RubyGems", m.group(1), m.group(2).split("-")[0], None, src))
    return pk, []


def parse_composer_lock(text, src):
    j = json.loads(text)
    pk = []
    for sec, dev in (("packages", False), ("packages-dev", True)):
        for p in j.get(sec) or []:
            if p.get("name") and p.get("version"):
                pk.append(_p("Packagist", p["name"], str(p["version"]).lstrip("v"), dev, src))
    return pk, []


MAX_POM_CHARS = 2_000_000  # pom.xml 读取上限（超出部分不解析）


def _pom_tag(block, tag):
    """block 里第一个 <tag>…</tag> 的文本（去首尾空白；含 '<' 视为无效）。str.find 线性扫描，不用跨标签正则。"""
    a = block.find(f"<{tag}>")
    if a < 0:
        return None
    a += len(tag) + 2
    b = block.find(f"</{tag}>", a)
    if b < 0:
        return None
    v = block[a:b].strip()
    return v if v and "<" not in v else None


def parse_pom(text, src):
    pk, skipped = [], 0
    text = (text or "")[:MAX_POM_CHARS]
    pos = 0
    while True:
        i = text.find("<dependency>", pos)
        if i < 0:
            break
        j = text.find("</dependency>", i + 12)
        if j < 0:
            break
        dep = text[i + 12:j]
        pos = j + 13
        g, a, v = (_pom_tag(dep, t) for t in ("groupId", "artifactId", "version"))
        if g and a and v and _PROP not in v and not any(c in v for c in "[](),"):
            pk.append(_p("Maven", f"{g}:{a}", v, None, src))
        else:
            skipped += 1
    return pk, ([{"path": src, "reason": f"pom.xml 中 {skipped} 个依赖的版本是属性/范围/由父 POM 管理，未解析（不求值、不执行 Maven）"}] if skipped else [])


PARSERS = {"package-lock.json": parse_package_lock, "yarn.lock": parse_yarn_lock, "pnpm-lock.yaml": parse_pnpm_lock, "poetry.lock": parse_poetry_lock, "Pipfile.lock": parse_pipfile_lock,
           "go.mod": parse_go_mod, "Cargo.lock": parse_cargo_lock, "Gemfile.lock": parse_gemfile_lock, "composer.lock": parse_composer_lock, "pom.xml": parse_pom}
_REQ_NAME = re.compile(r"^requirements[\w.-]*\.txt$", re.I)
_BUILD_ONLY = {"package.json": "package.json（版本范围，无 lockfile 时无法确定实际版本）", "pyproject.toml": "pyproject.toml（版本范围）", "setup.py": "setup.py（动态依赖，不执行）",
               "Pipfile": "Pipfile（版本范围）", "Cargo.toml": "Cargo.toml（版本范围）", "Gemfile": "Gemfile（版本范围）", "composer.json": "composer.json（版本范围）",
               "build.gradle": "build.gradle（Gradle 脚本，不执行）", "build.gradle.kts": "build.gradle.kts（Gradle 脚本，不执行）", "Dockerfile": "Dockerfile（基础镜像与系统包不在扫描范围）",
               "CMakeLists.txt": "CMakeLists.txt（C/C++ 系统库不在扫描范围）", "configure.ac": "configure.ac（C/C++ 系统库不在扫描范围）", "Makefile": "Makefile（C/C++ 系统库不在扫描范围）"}
_LOCK_FOR = {"package.json": {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}, "Pipfile": {"Pipfile.lock"}, "Cargo.toml": {"Cargo.lock"}, "Gemfile": {"Gemfile.lock"}, "composer.json": {"composer.lock"}}
_VENDOR = ("node_modules", "vendor", "third_party", "thirdparty", "extern", "external")


def classify(paths):
    """从文件路径列表挑出要读的清单文件（最多 MAX_FILES 个，较浅路径优先）。返回 (to_read, unscannable)。"""
    to_read, uns, locks_in = [], [], {}
    for p in sorted(paths, key=lambda x: (x.count("/"), x)):
        parts = p.split("/")
        base, d = parts[-1], "/".join(parts[:-1])
        if any(x in _VENDOR for x in parts[:-1]):
            continue
        if base in PARSERS or _REQ_NAME.match(base):
            if len(to_read) < MAX_FILES:
                to_read.append(p)
                locks_in.setdefault(d, set()).add(base)
            else:
                uns.append({"path": p, "reason": f"清单文件超过 {MAX_FILES} 个上限，未读取"})
    for p in sorted(paths):
        parts = p.split("/")
        base, d = parts[-1], "/".join(parts[:-1])
        if base not in _BUILD_ONLY or any(x in _VENDOR for x in parts[:-1]):
            continue
        have = locks_in.get(d, set())
        if base in _LOCK_FOR and have & _LOCK_FOR[base]:
            continue
        if base in ("pyproject.toml", "setup.py") and (any(_REQ_NAME.match(h) for h in have) or have & {"poetry.lock", "Pipfile.lock"}):
            continue
        uns.append({"path": p, "reason": _BUILD_ONLY[base]})
    tops = {x.split("/")[0] for x in paths if "/" in x}
    for v in _VENDOR:
        if v in tops:
            uns.append({"path": v + "/", "reason": "仓库内置依赖拷贝（vendored/第三方目录），版本信息不在清单里，未扫描"})
    if ".gitmodules" in paths:
        uns.append({"path": ".gitmodules", "reason": "git 子模块（指向的外部仓库未解析）"})
    return to_read, uns


def parse_file(path, text):
    base = path.rsplit("/", 1)[-1]
    fn = PARSERS.get(base) or (parse_requirements if _REQ_NAME.match(base) else None)
    if not fn:
        return [], [{"path": path, "reason": "不支持的清单类型"}]
    try:
        return fn(text, path)
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        return [], [{"path": path, "reason": f"解析失败：{type(e).__name__}"}]


def scan_files(files):
    """files: {path: text}（只含 classify 选出的清单文件）→ {"packages": 去重后的列表, "unscannable": [...], "files": 数量}。"""
    pk, uns = {}, []
    for path, text in files.items():
        p, u = parse_file(path, text)
        uns += u
        for x in p:
            k = (x["eco"], x["name"], x["version"])
            if k not in pk:
                pk[k] = x
            elif x["dev"] is False:
                pk[k]["dev"] = False
        if len(pk) > MAX_PKGS:
            uns.append({"path": path, "reason": f"依赖总数超过 {MAX_PKGS}，其余未查询"})
            break
    return {"packages": list(pk.values())[:MAX_PKGS], "unscannable": uns, "files": len(files)}
