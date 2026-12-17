"""C1 漏洞查询：OSV.dev（querybatch + vulns 详情）为主；deps.dev、GitHub Advisory Database 仅用于交叉核对（评估与一致率）。

只回答「这个锁定版本是否出现在已知公告里」，不做可达性/可利用性判断；漏洞库有滞后，没命中不等于没有漏洞。
令牌只发给 api.github.com（GHSA 交叉核对），不会发给 OSV/deps.dev。
"""
from datetime import UTC, datetime
from urllib.parse import quote

from .util import iso

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
DEPSDEV_SYS = {"PyPI": "pypi", "npm": "npm", "Go": "go", "crates.io": "cargo", "Maven": "maven"}
GHSA_ECO = {"PyPI": "pip", "npm": "npm", "Go": "go", "crates.io": "rust", "RubyGems": "rubygems", "Packagist": "composer", "Maven": "maven"}
DEFAULT_PARAMS = {"batch_size": 1000, "max_packages": 2000, "details_cap": 300, "ttl_s": 86400}
SEV_ORDER = ["CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"]


def osv_query(client, pkgs, params=None):
    """pkgs: [{eco,name,version}] → ({(eco,name,version): [id,...]}, {"truncated_pages": n, "failed_batches": n})。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    out, info = {}, {"truncated_pages": 0, "failed_batches": 0}
    pkgs = pkgs[: p["max_packages"]]
    for i in range(0, len(pkgs), p["batch_size"]):
        chunk = pkgs[i:i + p["batch_size"]]
        body = {"queries": [{"package": {"name": x["name"], "ecosystem": x["eco"]}, "version": x["version"]} for x in chunk]}
        r = client.get(OSV_BATCH, post_json=body, ttl=p["ttl_s"])
        res = (r.body or {}).get("results") if r.status == 200 and isinstance(r.body, dict) else None
        if not res or len(res) != len(chunk):
            info["failed_batches"] += 1
            continue
        for x, rr in zip(chunk, res, strict=True):
            out[(x["eco"], x["name"], x["version"])] = [v["id"] for v in (rr or {}).get("vulns", [])]
            info["truncated_pages"] += 1 if (rr or {}).get("next_page_token") else 0
    return out, info


def norm_vuln(raw, eco=None, name=None):
    """OSV 详情 → 精简字段（不带个人信息）。fixed 只取与 (eco,name) 匹配的 affected 范围里的 fixed 事件。"""
    sev = (raw.get("database_specific") or {}).get("severity")
    fixed = set()
    for aff in raw.get("affected") or []:
        pk = aff.get("package") or {}
        if eco and name and not (pk.get("ecosystem", "").split(":")[0] == eco and pk.get("name", "").lower() == name.lower()):
            continue
        for rg in aff.get("ranges") or []:
            for ev in rg.get("events") or []:
                if ev.get("fixed"):
                    fixed.add(ev["fixed"])
    return {"id": raw.get("id"), "aliases": sorted(raw.get("aliases") or []), "summary": (raw.get("summary") or "")[:200], "severity": (str(sev).upper() if sev else None),
            "has_cvss": bool(raw.get("severity")), "fixed": sorted(fixed), "published": (raw.get("published") or "")[:10], "withdrawn": bool(raw.get("withdrawn"))}


def osv_details(client, ids, params=None):
    p = {**DEFAULT_PARAMS, **(params or {})}
    out = {}
    for vid in sorted(set(ids))[: p["details_cap"]]:
        r = client.get(OSV_VULN + quote(vid, safe=""), ttl=p["ttl_s"])
        if r.status == 200 and isinstance(r.body, dict):
            out[vid] = r.body
    return out


def depsdev_ids(client, eco, name, version):
    """deps.dev 对同一包版本给出的公告 key（多为 GHSA/OSV id）；None = 该生态不支持或查询失败。"""
    sysn = DEPSDEV_SYS.get(eco)
    if not sysn:
        return None
    ver = "v" + version if eco == "Go" and not version.startswith("v") else version  # deps.dev 的 Go 版本带前缀 v
    r = client.get(f"https://api.deps.dev/v3/systems/{sysn}/packages/{quote(name, safe='')}/versions/{quote(ver, safe='')}", ttl=DEFAULT_PARAMS["ttl_s"])
    if r.status != 200 or not isinstance(r.body, dict):
        return None
    return sorted({a.get("id") for a in r.body.get("advisoryKeys", []) if a.get("id")})


def ghsa_ids(client, eco, name, version):
    """GitHub Advisory Database（GET /advisories，计入 core 配额）。None = 生态不支持或失败。"""
    e = GHSA_ECO.get(eco)
    if not e:
        return None
    r = client.get("/advisories", params={"ecosystem": e, "affects": f"{name}@{version}", "per_page": 100}, ttl=DEFAULT_PARAMS["ttl_s"])
    if r.status != 200 or not isinstance(r.body, list):
        return None
    return sorted({a.get("ghsa_id") for a in r.body if a.get("ghsa_id")})


def scan(client, pkgs, params=None):
    """查询一批锁定依赖。返回 {vulns:[…], n_queried, n_vulnerable_pkgs, info}；vuln 里挂 pkgs（包名与版本）。"""
    hits, info = osv_query(client, pkgs, params)
    raws = osv_details(client, [i for ids in hits.values() for i in ids], params)
    by_key = {(x["eco"], x["name"], x["version"]): x for x in pkgs}
    vulns = {}
    for k, ids in hits.items():
        for vid in ids:
            if vid not in raws:
                continue
            v = vulns.setdefault(vid, {**norm_vuln(raws[vid], k[0], k[1]), "pkgs": []})
            v["fixed"] = sorted(set(v["fixed"]) | set(norm_vuln(raws[vid], k[0], k[1])["fixed"]))
            x = by_key[k]
            v["pkgs"].append({"eco": k[0], "name": k[1], "version": k[2], "dev": x["dev"]})
    out = sorted(vulns.values(), key=lambda v: (SEV_ORDER.index(v["severity"]) if v["severity"] in SEV_ORDER else 9, v["id"]))
    return {"vulns": out, "n_queried": len(hits), "n_vulnerable_pkgs": sum(1 for ids in hits.values() if ids), "info": info, "details_missing": sum(1 for ids in hits.values() for i in ids if i not in raws)}


def summarize(vulns):
    sev, dev = {}, 0
    for v in vulns:
        sev[v["severity"] or "未标注"] = sev.get(v["severity"] or "未标注", 0) + 1
        dev += 1 if v["pkgs"] and all(p["dev"] for p in v["pkgs"]) else 0
    return {"n": len(vulns), "by_severity": sev, "dev_only": dev, "with_fix": sum(1 for v in vulns if v["fixed"])}


MAX_FILE_BYTES = 5_000_000


def analyze_repo(client, repo_path, params=None):
    """读已克隆仓库里的清单/锁文件（只当文本读，不执行）→ 解析 → OSV 查询。返回写进 metrics["deps"] 的字典。"""

    from . import deps as DP
    from . import gitclone as G
    p = {**DEFAULT_PARAMS, **(params or {})}
    try:
        tree = G.list_tree(repo_path)
        by = {f["path"]: f for f in tree}
        to_read, uns = DP.classify(list(by))
        sel = []
        for x in to_read:
            if (by[x]["size"] or 0) > MAX_FILE_BYTES:
                uns.append({"path": x, "reason": "文件超过 5MB，未读取"})
            else:
                sel.append(x)
        blobs = G.read_blobs(repo_path, [by[x]["sha"] for x in sel], head_bytes=MAX_FILE_BYTES)
        files = {x: blobs[by[x]["sha"]].decode("utf-8", "replace") for x in sel if by[x]["sha"] in blobs}
    except (RuntimeError, ValueError, OSError) as e:
        return {"available": False, "reason": f"读取清单文件失败：{e}"}
    sc = DP.scan_files(files)
    uns = uns + sc["unscannable"]
    pk = sc["packages"]
    out = {"available": True, "files": sorted(files), "n_files": len(files), "n_packages": len(pk), "n_dev": sum(1 for x in pk if x["dev"]),
           "by_eco": {}, "unscannable": uns, "queried_at": iso(datetime.now(UTC)),
           "source": "OSV.dev（/v1/querybatch + /v1/vulns/{id}）", "vulns": [], "summary": summarize([]), "n_queried": 0, "n_not_queried": 0,
           "failed_batches": 0, "details_missing": 0, "truncated_pages": 0}
    for x in pk:
        out["by_eco"][x["eco"]] = out["by_eco"].get(x["eco"], 0) + 1
    if not pk:
        return out
    out["n_not_queried"] = max(0, len(pk) - p["max_packages"])
    res = scan(client, pk, p)
    out.update(vulns=res["vulns"], n_queried=res["n_queried"], n_vulnerable_pkgs=res["n_vulnerable_pkgs"], details_missing=res["details_missing"],
               failed_batches=res["info"]["failed_batches"], truncated_pages=res["info"]["truncated_pages"], summary=summarize(res["vulns"]))
    return out


def public_view(d):
    """公开版：只留计数与公告 id/严重度/是否有修复版本；去掉包名、清单路径与 unscannable 路径（依赖清单本身可用来反查项目）。"""
    if not d or not d.get("available"):
        return d
    d = dict(d)
    d["files"] = []
    d["unscannable"] = [{"path": "（公开版已省略）", "reason": u["reason"]} for u in d.get("unscannable") or []]
    d["vulns"] = [{"id": v["id"], "severity": v["severity"], "fixed": bool(v["fixed"]), "n_pkgs": len(v["pkgs"]), "pkgs": [], "aliases": [], "summary": ""} for v in d.get("vulns") or []]
    return d
