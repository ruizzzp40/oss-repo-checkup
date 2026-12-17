"""块 B1：许可证识别与「是否真开源」判断（纯函数，不联网、不读盘；输入是文本/清单内容）。

方法（启发式，规则公开）：
1. 文本识别：对 LICENSE/COPYING 类文件，归一化（小写、去标点与多余空白）后按特征短语匹配（SIGNATURES）。区分「全文」(full) 与「仅声明」(notice)；
   识别不了的写成 custom（需人工），不会硬猜；出现 "all rights reserved" 且无任何授权用语 → proprietary。
2. 清单识别：package.json / Cargo.toml / pyproject.toml / setup.cfg / setup.py / pom.xml / composer.json / *.gemspec 里的静态声明（只读文本，不执行任何构建脚本）。
3. 源文件头：SPDX-License-Identifier 行。
4. 分类：用随包分发的 SPDX 许可证列表（oss_repo_checkup/data/spdx_licenses.json，来源 spdx.org/licenses/licenses.json，开发时下载一次、运行时不联网）的 isOsiApproved
   判断是否 OSI 批准；另维护「source-available / 非开源」清单（BUSL、SSPL、Elastic、FSL、PolyForm、Commons Clause 等，其中多数在 SPDX 列表里 isOsiApproved=false）。
局限：特征短语法不是全文比对（GitHub 用 licensee 的 Dice 系数）；改写过的许可文本会落到 custom；GPL 的 "only / or-later" 无法从全文区分，比较时按「家族」归并。
"""
import json
import os
import re
from functools import lru_cache

_DATA = os.path.join(os.path.dirname(__file__), "data", "spdx_licenses.json")


@lru_cache(maxsize=1)
def spdx():
    with open(_DATA, encoding="utf-8") as f:
        return json.load(f)


def spdx_version():
    return spdx()["version"]


# 非 SPDX 列表内、或需要特别标注的 source-available / 非开源许可（key = 我们使用的标识）
SOURCE_AVAILABLE = {
    "BUSL-1.1", "SSPL-1.0", "Elastic-2.0", "FSL-1.1-ALv2", "FSL-1.1-MIT", "PolyForm-Noncommercial-1.0.0", "PolyForm-Small-Business-1.0.0",
    "PolyForm-Shield-1.0.0", "PolyForm-Perimeter-1.0.0", "PolyForm-Internal-Use-1.0.0", "PolyForm-Free-Trial-1.0.0", "SUL-1.0", "Hippocratic-2.1", "Hippocratic-3.0",
    "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "CC-BY-ND-4.0",
    "LicenseRef-Commons-Clause", "LicenseRef-n8n-SUL", "LicenseRef-Confluent-Community", "LicenseRef-RSALv2", "LicenseRef-Timescale", "LicenseRef-CockroachDB",
    "LicenseRef-Mattermost-EE", "LicenseRef-Source-Available-Other",
}
PROPRIETARY = "LicenseRef-Proprietary"
CUSTOM = "LicenseRef-Custom"


def _norm(t):
    t = t.lower().replace("’", "'").replace("“", '"').replace("”", '"')
    t = re.sub(r"[^a-z0-9'\"]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def _has(n, *phrases):
    return all(p in n for p in phrases)


def _gnu_family(n):
    """GNU 系许可：全文以标题（开头约 600 字符）判断；只有声明（无标题）时取全文中最先出现的名称。返回 (id, full|notice) 或 None。"""
    names = (("agpl", "gnu affero general public license"), ("lgpl", "gnu lesser general public license"), ("lgpl", "gnu library general public license"), ("gpl", "gnu general public license"))
    head = n[:600]
    kind = None
    for k, nm in names:
        if nm in head:
            kind = k
            how = "full" if ("terms and conditions" in n) else "notice"
            break
    if kind is None:
        pos = [(n.find(nm), k) for k, nm in names if nm in n]
        if not pos:
            return None
        kind, how = min(pos)[1], "notice"
    if kind == "agpl":
        return ("AGPL-3.0", how)
    if kind == "lgpl":
        if "version 3 29 june 2007" in n[:900] or ("version 3" in n[:900] and "version 2" not in n[:900]):
            return ("LGPL-3.0", how)
        return ("LGPL-2.1", how) if ("version 2 1" in n[:900] or "2 1 february 1999" in n) else ("LGPL-2.0", how)
    if "version 3 29 june 2007" in n[:900] or ("version 3" in n[:900] and "version 2" not in n[:900]):
        return ("GPL-3.0", how)
    if "version 2 june 1991" in n[:900] or "version 2" in n[:900]:
        return ("GPL-2.0", how)
    if "version 3" in n:
        return ("GPL-3.0", "notice")
    return ("GPL-2.0", "notice") if "version 2" in n else None


# 每条：(标识, 判定函数(归一化文本) -> "full" | "notice" | None)。顺序即优先级：更具体的在前。
def _sig(n):
    out = []

    def add(i, how):
        if how and i not in [x[0] for x in out]:
            out.append((i, how))

    # ---- source-available / 非开源（先判，避免被其下的 MIT/Apache 基础文本吞掉） ----
    if _has(n, "business source license") and (_has(n, "licensor") or _has(n, "change date")):
        add("BUSL-1.1", "full" if _has(n, "change date", "change license") else "notice")
    if _has(n, "server side public license"):
        add("SSPL-1.0", "full" if _has(n, "version 1 october 16 2018") else "notice")
    if _has(n, "elastic license 2.0"):
        add("Elastic-2.0", "full" if _has(n, "hosted or managed service") else "notice")
    if _has(n, "functional source license"):
        add("FSL-1.1-MIT" if "mit license" in n or "future license mit" in n else "FSL-1.1-ALv2", "full" if _has(n, "competing use") else "notice")
    if _has(n, "commons clause"):
        add("LicenseRef-Commons-Clause", "full" if _has(n, "right to sell the software") else "notice")
    for pid, phrase in (("PolyForm-Noncommercial-1.0.0", "polyform noncommercial license"), ("PolyForm-Small-Business-1.0.0", "polyform small business license"),
                        ("PolyForm-Shield-1.0.0", "polyform shield license"), ("PolyForm-Perimeter-1.0.0", "polyform perimeter license"),
                        ("PolyForm-Internal-Use-1.0.0", "polyform internal use license"), ("PolyForm-Free-Trial-1.0.0", "polyform free trial license")):
        if phrase in n:
            add(pid, "full" if "required notice" in n or "acceptance" in n else "notice")
    if _has(n, "sustainable use license"):
        add("LicenseRef-n8n-SUL", "full")
    if _has(n, "confluent community license"):
        add("LicenseRef-Confluent-Community", "full")
    if _has(n, "redis source available license") or _has(n, "rsalv2"):
        add("LicenseRef-RSALv2", "full")
    if _has(n, "timescale license"):
        add("LicenseRef-Timescale", "full")
    if _has(n, "cockroachdb software license") or _has(n, "cockroach community license"):
        add("LicenseRef-CockroachDB", "full")
    if _has(n, "mattermost") and _has(n, "enterprise") and _has(n, "license"):
        add("LicenseRef-Mattermost-EE", "notice")
    if _has(n, "creative commons") and _has(n, "noncommercial"):
        add("CC-BY-NC-SA-4.0" if "sharealike" in n else "CC-BY-NC-4.0", "full" if _has(n, "attribution") else "notice")
    if _has(n, "source first license") or _has(n, "sul 1 0"):
        add("SUL-1.0", "full")
    # ---- OSI 与常见开放许可 ----
    if _has(n, "apache license") and _has(n, "version 2 0"):
        add("Apache-2.0", "full" if _has(n, "terms and conditions for use reproduction and distribution") else "notice")
    gnu = _gnu_family(n)
    if gnu:
        add(*gnu)
    if _has(n, "mozilla public license") and _has(n, "2 0"):
        add("MPL-2.0", "full" if _has(n, "exhibit a source code form subject to the terms") or _has(n, "means the covered software") else "notice")
    if _has(n, "eclipse public license") and ("contribution means" in n or "agreement" in n):
        add("EPL-2.0" if "secondary license" in n else "EPL-1.0", "full" if "contribution means" in n else "notice")
    if _has(n, "open software license") and (_has(n, "v 3 0") or _has(n, "version 3 0")):
        add("OSL-3.0", "full" if "grant of copyright license" in n else "notice")
    if _has(n, "this is free and unencumbered software released into the public domain"):
        add("Unlicense", "full")
    if _has(n, "cc0 1 0 universal") or _has(n, "creative commons zero"):
        add("CC0-1.0", "full" if "statement of purpose" in n else "notice")
    if _has(n, "boost software license version 1 0"):
        add("BSL-1.0", "full")
    if _has(n, "to deal with the software without restriction") and _has(n, "neither the name"):
        add("NCSA", "full")
    elif _has(n, "permission is hereby granted free of charge to any person obtaining a copy"):
        if "shall be included in all copies or substantial portions" in n:
            add("MIT", "full")
        else:
            add("MIT-0" if "the software is provided as is" in n else "MIT", "full" if "the software is provided as is" in n else "notice")
    if _has(n, "permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted"):
        add("ISC" if "above copyright notice and this permission notice appear in all copies" in n else "0BSD", "full")
    if _has(n, "redistribution and use in source and binary forms with or without modification are permitted provided that"):
        if "all advertising materials mentioning features" in n:
            add("BSD-4-Clause", "full")
        elif "neither the name of" in n or "may be used to endorse or promote products derived" in n or "the names of its contributors may not be used" in n:
            add("BSD-3-Clause", "full")
        else:
            add("BSD-2-Clause", "full")
    if _has(n, "this software is provided 'as is' without any express or implied warranty", "altered source versions must be plainly marked"):
        add("Zlib", "full")
    if _has(n, "python software foundation license") and "version 2" in n:
        add("PSF-2.0" if "psf" in n and "python 2 0" not in n else "Python-2.0", "full")
    if _has(n, "artistic license 2 0"):
        add("Artistic-2.0", "full")
    if _has(n, "sil open font license") and _has(n, "version 1 1"):
        add("OFL-1.1", "full")
    if _has(n, "microsoft public license"):
        add("MS-PL", "full")
    if _has(n, "universal permissive license"):
        add("UPL-1.0", "full")
    if _has(n, "european union public licence"):
        add("EUPL-1.2", "full")
    if _has(n, "mulan permissive software license"):
        add("MulanPSL-2.0", "full")
    if _has(n, "do what the fuck you want to public license"):
        add("WTFPL", "full")
    if _has(n, "postgresql license") or _has(n, "permission to use copy modify and distribute this software and its documentation for any purpose without fee"):
        add("PostgreSQL", "full")
    if _has(n, "university of illinois ncsa open source license"):
        add("NCSA", "full")
    if _has(n, "blue oak model license"):
        add("BlueOak-1.0.0", "full")
    if _has(n, "creative commons") and _has(n, "attribution") and "noncommercial" not in n and "noderivatives" not in n:
        add("CC-BY-SA-4.0" if "sharealike" in n else "CC-BY-4.0", "full" if "legal code" in n else "notice")
    return out


_GRANT_WORDS = ("permission is hereby granted", "licensed under", "redistribution and use", "you may", "is free software", "is licensed", "are permitted", "permission to use", "license is granted",
                "grants you", "hereby grants", "granted a", "free of charge", "royalty free")
_PROPRIETARY_WORDS = ("all rights reserved", "proprietary", "no license is granted", "not licensed", "commercial terms", "terms of service", "subject to the terms")


def identify_text(text):
    """返回 {"ids": [(spdx, "full"|"notice")...], "proprietary": bool, "custom": bool, "empty": bool}。"""
    n = _norm(text or "")
    if len(n) < 20:
        return {"ids": [], "proprietary": False, "custom": False, "empty": True}
    ids = _sig(n)
    prop = False
    if not ids or all(h == "notice" for _, h in ids):
        has_prop = any(w in n for w in _PROPRIETARY_WORDS)
        has_grant = any(w in n for w in _GRANT_WORDS)
        if has_prop and not has_grant:
            prop = True
    custom = not ids and not prop
    return {"ids": ids, "proprietary": prop, "custom": custom, "empty": False}


# ---------- SPDX 表达式与标识符 ----------
def split_expression(expr):
    """"(MIT OR Apache-2.0) AND BSD-3-Clause" → ["MIT", "Apache-2.0", "BSD-3-Clause"]（不区分 AND/OR，只取成员）。"""
    toks = re.split(r"\s+(?:OR|AND|or|and)\s+|[()]|/|\s*,\s*", expr or "")
    return [t.strip() for t in toks if t and t.strip() and t.strip().upper() not in ("WITH",)]


_ALIASES = {
    "mit license": "MIT", "the mit license": "MIT", "expat": "MIT", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache software license": "Apache-2.0", "apache 2": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "simplified bsd": "BSD-2-Clause", "gplv3": "GPL-3.0", "gpl-3": "GPL-3.0",
    "gplv2": "GPL-2.0", "gnu general public license v3 (gplv3)": "GPL-3.0", "gnu general public license v2 (gplv2)": "GPL-2.0", "lgplv3": "LGPL-3.0",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0", "gnu affero general public license v3": "AGPL-3.0", "agplv3": "AGPL-3.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mpl 2.0": "MPL-2.0", "isc license (iscl)": "ISC", "the unlicense (unlicense)": "Unlicense", "public domain": "Unlicense",
    "python software foundation license": "PSF-2.0", "eclipse public license 2.0 (epl-2.0)": "EPL-2.0", "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "bsd 3-clause": "BSD-3-Clause", "bsd-3": "BSD-3-Clause", "bsd 2-clause": "BSD-2-Clause", "bsd-2": "BSD-2-Clause", "zlib/libpng license": "Zlib",
}
_ID_LOWER = None


def normalize_id(s):
    """把清单里的自由文本/标识符规范成 SPDX 标识符；认不出返回 None。"""
    global _ID_LOWER
    if not s:
        return None
    s = s.strip().strip("\"'")
    if _ID_LOWER is None:
        _ID_LOWER = {k.lower(): k for k in spdx()["licenses"]}
    k = s.lower()
    if k in _ID_LOWER:
        return _ID_LOWER[k]
    if k in _ALIASES:
        return _ALIASES[k]
    k2 = re.sub(r"^license\s*::\s*(osi approved\s*::\s*)?", "", k)
    k2 = re.sub(r"\s+license$", "", k2)
    if k2 in _ID_LOWER:
        return _ID_LOWER[k2]
    return _ALIASES.get(k2)


_FAMILY_RX = re.compile(r"(-only|-or-later|\+)$")


def family(i):
    """GPL-3.0 / GPL-3.0-only / GPL-3.0-or-later / GPL-3.0+ 视为同一家族；其余原样。"""
    if not i:
        return i
    return _FAMILY_RX.sub("", i)


def is_osi(i):
    rec = spdx()["licenses"].get(i) or spdx()["licenses"].get(i + "-only") or spdx()["licenses"].get(i + "-or-later")
    return bool(rec and rec[0])


def kind_of(i):
    """osi | source_available | proprietary | other（SPDX 已登记但非 OSI，如 CC0-1.0/Unlicense 之外的公有领域类、CC-BY 等）| unknown。"""
    if i == PROPRIETARY:
        return "proprietary"
    if i in SOURCE_AVAILABLE:
        return "source_available"
    if i == CUSTOM:
        return "unknown"
    if is_osi(i):
        return "osi"
    if i in spdx()["licenses"] or i + "-only" in spdx()["licenses"]:
        return "other"      # SPDX 已登记，但 OSI 未批准（例如 CC0-1.0、Unlicense 之外的 CC-BY-4.0、WTFPL）：不是 OSI 开源许可，但多数是宽松授权
    return "unknown"


# 公共领域/宽松但 OSI 未「批准」的常见开放许可：视为开放（与 OSI 清单的差异在报告里写明）
OPEN_NON_OSI = {"CC0-1.0", "WTFPL", "CC-BY-4.0", "CC-BY-SA-4.0", "OFL-1.1", "BlueOak-1.0.0", "MIT-0", "0BSD"}  # 公认自由、但 SPDX 未标 OSI 认可（或认可晚于清单）的许可


def openness(i):
    """单个标识符 → 'open' | 'source_available' | 'proprietary' | 'unknown'。"""
    k = kind_of(i)
    if k == "osi" or i in OPEN_NON_OSI or family(i) in OPEN_NON_OSI:
        return "open"
    if k in ("source_available", "proprietary"):
        return k
    if k == "other":
        return "open" if i in ("Unlicense", "CC0-1.0") else "unknown"
    return "unknown"


# ---------- 清单（静态读取） ----------
LICENSE_FILE_RX = re.compile(r"^(?:licen[sc]es?|copying|unlicense|copyright|notice|copying\.lesser|licen[sc]e[-_.].+|.+[-_.]licen[sc]e)(?:\.(?:md|txt|rst|markdown|text))?$", re.I)
_NOT_LICENSE = re.compile(r"^(?:notice|copyright)(?:\.(?:md|txt))?$", re.I)


def is_license_file(path):
    name = path.rsplit("/", 1)[-1]
    if not LICENSE_FILE_RX.match(name):
        return False
    return not _NOT_LICENSE.match(name)    # NOTICE/COPYRIGHT 只是署名声明，不当作许可文本


def _first(rx, text, flags=re.I | re.M):
    m = re.search(rx, text, flags)
    return m.group(1) if m else None


def parse_manifest(path, text):
    """静态解析清单，返回 {"kind", "raw": [声明字符串...], "ids": [规范化 SPDX...]} 或 None（不是已知清单/无许可声明）。"""
    name = path.rsplit("/", 1)[-1].lower()
    raw = []
    kind = None
    if name == "package.json":
        kind = "npm"
        try:
            j = json.loads(text)
            lic = j.get("license")
            if isinstance(lic, dict):
                lic = lic.get("type")
            if isinstance(lic, str):
                raw.append(lic)
            for x in j.get("licenses") or []:
                if isinstance(x, dict) and x.get("type"):
                    raw.append(x["type"])
        except (ValueError, AttributeError):
            return None
    elif name == "cargo.toml":
        kind = "cargo"
        m = _first(r"^license\s*=\s*[\"']([^\"']+)[\"']", text)
        if m:
            raw.append(m)
        if re.search(r"^license-file\s*=", text, re.M):
            raw.append("__file__")
    elif name == "pyproject.toml":
        kind = "pyproject"
        m = _first(r"^license\s*=\s*[\"']([^\"']+)[\"']", text) or _first(r"^license\s*=\s*\{\s*text\s*=\s*[\"']([^\"']+)[\"']", text)
        if m:
            raw.append(m)
        if re.search(r"^license\s*=\s*\{\s*file\s*=", text, re.M):
            raw.append("__file__")
        raw += re.findall(r"[\"']License\s*::\s*(?:OSI Approved\s*::\s*)?([^\"']+)[\"']", text)
    elif name == "setup.cfg":
        kind = "setup.cfg"
        m = _first(r"^license\s*=\s*(.+)$", text)
        if m:
            raw.append(m.strip())
        raw += re.findall(r"License\s*::\s*(?:OSI Approved\s*::\s*)?(.+)$", text, re.M)
    elif name == "setup.py":
        kind = "setup.py"
        m = _first(r"\blicense\s*=\s*[\"']([^\"']+)[\"']", text)
        if m:
            raw.append(m)
        raw += re.findall(r"[\"']License\s*::\s*(?:OSI Approved\s*::\s*)?([^\"']+)[\"']", text)
    elif name == "pom.xml":
        kind = "maven"
        block = _first(r"<licenses>(.*?)</licenses>", text, re.S)
        if block:
            raw += [x.strip() for x in re.findall(r"<name>([^<]+)</name>", block)]
    elif name == "composer.json":
        kind = "composer"
        try:
            lic = json.loads(text).get("license")
            raw += [lic] if isinstance(lic, str) else [x for x in (lic or []) if isinstance(x, str)]
        except (ValueError, AttributeError):
            return None
    elif name.endswith(".gemspec"):
        kind = "gem"
        raw += re.findall(r"\.licenses?\s*=\s*\[?\s*[\"']([^\"']+)[\"']", text)
    else:
        return None
    ids = []
    for r in raw:
        if r == "__file__":
            continue
        cand = [normalize_id(r)] if normalize_id(r) else [normalize_id(t) for t in split_expression(r)]
        ids += [c for c in cand if c]
    return {"kind": kind, "raw": raw[:6], "ids": sorted(set(ids)), "references_file": "__file__" in raw}


MANIFEST_NAMES = ("package.json", "cargo.toml", "pyproject.toml", "setup.cfg", "setup.py", "pom.xml", "composer.json")


def is_manifest(path):
    n = path.rsplit("/", 1)[-1].lower()
    return n in MANIFEST_NAMES or n.endswith(".gemspec")


_SPDX_LINE = re.compile(r"SPDX-License-Identifier:\s*([^\r\n*]+?)\s*(?:\*/|-->|$)", re.M)


def header_ids(text):
    out = set()
    for m in _SPDX_LINE.finditer(text[:4096]):
        for t in split_expression(m.group(1)):
            nid = normalize_id(t) or t
            out.add(nid)
    return sorted(out)


# ---------- 汇总判断 ----------
def evaluate(api_license, files, manifests, headers_agg):
    """api_license: {"spdx_id","name"} | None；files: [{"path","depth","ids":[(id,how)],"proprietary","custom"}]（只含根目录/一级 LICENSE 文件）；
    manifests: [{"path","ids"}]；headers_agg: {"sampled","with_spdx","ids":{id:count}}。
    返回 {"state", "primary_ids", "kinds", "signals":[{"kind","text","paths"}], "api_agrees": bool|None}。state ∈ open/source_available/proprietary/custom/none/conflict。"""
    sig = []
    root = [f for f in files if f["depth"] == 0]
    root_ids = []
    for f in root:
        for i, _how in f["ids"]:
            if i not in root_ids:
                root_ids.append(i)
    prop = any(f["proprietary"] for f in root)
    custom = any(f["custom"] for f in root)
    api_id = (api_license or {}).get("spdx_id")
    api_known = api_id and api_id not in ("NOASSERTION", "NONE", "")
    manifest_ids = sorted({i for m in manifests for i in m["ids"]})
    # 综合主许可集合：根目录文件为准；没有就用 API，再没有就用清单
    primary = list(root_ids) or ([api_id] if api_known else []) or list(manifest_ids)
    # 若根文件只有 Commons Clause 类“修饰”，基础许可来自其余文件/清单
    ops = {i: openness(i) for i in primary}
    state = "none"
    if not root and not api_known and not manifest_ids and not any(f["depth"] <= 1 for f in files):
        state = "none"
    elif any(v == "source_available" for v in ops.values()):
        state = "source_available"
    elif prop and not root_ids:
        state = "proprietary"
    elif root_ids and all(v == "open" for v in ops.values()):
        state = "open"
    elif not root_ids and primary and all(v == "open" for v in ops.values()):
        state = "open"
    elif custom and not root_ids:
        state = "custom"
    elif any(v == "proprietary" for v in ops.values()):
        state = "proprietary"
    elif primary and all(v in ("open", "unknown") for v in ops.values()):
        state = "custom" if any(v == "unknown" for v in ops.values()) else "open"
    else:
        state = "custom" if (root or api_known) else "none"
    # ---- 信号 ----
    if state == "none":
        sig.append({"kind": "no_license", "text": "未在仓库根目录发现许可证文件，API 与清单也未声明许可证：按默认规则，作者保留所有权利（他人并无使用/修改/分发的授权）", "paths": []})
    if len({family(i) for i in root_ids}) > 1:
        sig.append({"kind": "multiple", "text": "根目录有多个许可证文件且识别为不同许可：" + "、".join(root_ids) + "（可能是双许可，也可能是分目录授权，需人工确认适用范围）",
                    "paths": [f["path"] for f in root]})
    if api_known and root_ids and family(api_id) not in {family(i) for i in root_ids} and api_id != "other":
        sig.append({"kind": "conflict_api", "text": f"API license 字段（{api_id}）与根目录文件识别结果（{'、'.join(root_ids)}）不一致", "paths": [f["path"] for f in root]})
    if manifest_ids and root_ids and not ({family(i) for i in manifest_ids} & {family(i) for i in root_ids}):
        sig.append({"kind": "conflict_manifest", "text": f"包清单声明的许可（{'、'.join(manifest_ids)}）与根目录文件识别结果（{'、'.join(root_ids)}）不一致", "paths": [m["path"] for m in manifests if m["ids"]]})
    hids = headers_agg.get("ids") or {}
    if hids and root_ids:
        fam_root = {family(i) for i in root_ids} | {family(i) for i in manifest_ids}
        odd = {k: v for k, v in hids.items() if family(k) not in fam_root}
        if odd and sum(odd.values()) >= 3:
            sig.append({"kind": "conflict_header", "text": "源文件头的 SPDX 声明中有 " + "、".join(f"{k}×{v}" for k, v in sorted(odd.items())[:4]) + " 不在根许可之内（可能是第三方代码，需人工核对）", "paths": []})
    if "LicenseRef-Commons-Clause" in primary:
        sig.append({"kind": "commons_clause", "text": "许可证带 Commons Clause 附加条款（禁止出售软件），不是 OSI 定义的开源", "paths": [f["path"] for f in root if any(i == "LicenseRef-Commons-Clause" for i, _ in f["ids"])]})
    if state == "source_available":
        bad = [i for i, v in ops.items() if v == "source_available"]
        sig.append({"kind": "source_available", "text": "许可证为 source-available（源码可读，但不是 OSI 批准的开源许可）：" + "、".join(bad), "paths": [f["path"] for f in root]})
    if state == "proprietary":
        sig.append({"kind": "proprietary", "text": "许可文件含「保留所有权利/专有」类表述且未见任何授权用语：可能是专有软件（需人工确认）", "paths": [f["path"] for f in root]})
    if state == "custom":
        sig.append({"kind": "custom", "text": "存在许可文件但文本未能匹配任何已知许可（自定义或改写过的许可）：需人工阅读", "paths": [f["path"] for f in root]})
    agrees = None
    if api_known and root_ids:
        agrees = family(api_id) in {family(i) for i in root_ids}
    return {"state": state, "primary_ids": primary, "kinds": ops, "signals": sig, "api_agrees": agrees}
