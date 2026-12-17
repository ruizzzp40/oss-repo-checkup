"""C1 评估：①合成 manifest 回归（已知含漏洞版本，应 100% 命中）；②OSV / deps.dev / GHSA 三源一致率（真实锁文件里的包版本）。"""
import json
import os
import random
import sys
from datetime import UTC, datetime

from .. import deps as DP
from .. import vulndb as VD
from . import dataset as DS
from .detectors import register


def _ids(case, key):
    return set(case.data.get(key) or [])


@register("vuln_regression", VD.DEFAULT_PARAMS, "C1 已知漏洞回归：合成 manifest（多种格式）→ 解析 → OSV 查询，应命中预期公告（id 或别名）")
def vuln_regression(case, params):
    hit = bool(case.data["parsed_ok"]) and case.data["expected"] in _ids(case, "osv_ids_aliases")
    return {"flag": hit, "score": 1.0 if hit else 0.0}


def _consistency_summary(cases, params):
    def pair(a, b):
        both = [c for c in cases if c.data.get(a) is not None and c.data.get(b) is not None]
        nz = [c for c in both if c.data[a] or c.data[b]]
        return {"n": len(both), "any_agree": sum(1 for c in both if bool(c.data[a]) == bool(c.data[b])), "n_nonempty": len(nz), "set_equal": sum(1 for c in nz if set(c.data[a]) == set(c.data[b]))}
    s = {"osv_vs_depsdev": pair("osv_ghsa", "dd_ghsa"), "osv_vs_ghsa_api": pair("osv_ghsa", "gh_ghsa"), "depsdev_vs_ghsa_api": pair("dd_ghsa", "gh_ghsa")}
    L = ["\n## 三源一致率（按 GHSA id 集合比较；OSV 的 id 与别名里取 GHSA-*）\n", "| 对比 | 可比包版本数 | 是否有公告一致 | 至少一方非空的数量 | 其中 GHSA 集合完全相等 |\n|---|---|---|---|---|"]
    for k, v in s.items():
        L.append(f"| {k} | {v['n']} | {v['any_agree']}/{v['n']} | {v['n_nonempty']} | {v['set_equal']}/{v['n_nonempty']} |")
    return {"pairs": s, "md_lines": L}


@register("vuln_consistency", VD.DEFAULT_PARAMS, "C1 三源一致：以 OSV 是否有公告为参照，deps.dev 是否也有（另报 GHSA 集合一致率）", summary=_consistency_summary)
def vuln_consistency(case, params):
    dd = case.data.get("dd_any")
    return {"flag": bool(dd), "score": 1.0 if dd else 0.0}


def _tmpl(fmt, pkgs):
    """把 [(eco,name,version)] 渲染成某种锁文件文本（用于合成回归；只生成文本）。"""
    if fmt == "requirements.txt":
        return "\n".join(f"{n}=={v}" for _, n, v in pkgs) + "\n"
    if fmt == "poetry.lock":
        return "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\n\n' for _, n, v in pkgs)
    if fmt == "Pipfile.lock":
        return json.dumps({"default": {n: {"version": "==" + v} for _, n, v in pkgs}, "develop": {}})
    if fmt == "package-lock.json":
        return json.dumps({"lockfileVersion": 2, "packages": {"": {}, **{f"node_modules/{n}": {"version": v} for _, n, v in pkgs}}})
    if fmt == "yarn.lock":
        return "".join(f'"{n}@^{v}":\n  version "{v}"\n\n' for _, n, v in pkgs)
    if fmt == "pnpm-lock.yaml":
        return "lockfileVersion: 5.4\npackages:\n" + "".join(f"  /{n}/{v}:\n    resolution: {{integrity: x}}\n" for _, n, v in pkgs)
    if fmt == "go.mod":
        return "module example.com/m\n\nrequire (\n" + "".join(f"\t{n} v{v}\n" for _, n, v in pkgs) + ")\n"
    if fmt == "Cargo.lock":
        return "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n' for _, n, v in pkgs)
    if fmt == "Gemfile.lock":
        return "GEM\n  remote: remote\n  specs:\n" + "".join(f"    {n} ({v})\n" for _, n, v in pkgs) + "\nPLATFORMS\n  ruby\n"
    if fmt == "pom.xml":
        return "<project><dependencies>" + "".join(f"<dependency><groupId>{n.split(':')[0]}</groupId><artifactId>{n.split(':')[1]}</artifactId><version>{v}</version></dependency>" for _, n, v in pkgs) + "</dependencies></project>"
    raise ValueError(fmt)


FORMATS = {"PyPI": ["requirements.txt", "poetry.lock", "Pipfile.lock"], "npm": ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"], "Go": ["go.mod"], "crates.io": ["Cargo.lock"], "RubyGems": ["Gemfile.lock"], "Maven": ["pom.xml"]}


def build_regression(cases_path, out_path, cache, log=None):
    from ..client import Client
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    spec = json.load(open(cases_path, encoding="utf-8"))["cases"]
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    c.refresh_rate()
    per = {}
    parsed = {}
    for i, k in enumerate(spec):
        fmts = FORMATS[k["eco"]]
        fmt = fmts[per.get(k["eco"], 0) % len(fmts)]
        per[k["eco"]] = per.get(k["eco"], 0) + 1
        text = _tmpl(fmt, [(k["eco"], k["pkg"], k["version"])])
        files = {fmt: text}
        sc = DP.scan_files(files)
        ok = any(x["eco"] == k["eco"] and x["name"].lower() == k["pkg"].lower() and x["version"] == k["version"] for x in sc["packages"])
        parsed[i] = (fmt, ok, sc["packages"])
    pkgs = {}
    for _f, _o, pk in parsed.values():
        for x in pk:
            pkgs[(x["eco"], x["name"], x["version"])] = x
    hits, info = VD.osv_query(c, list(pkgs.values()))
    raws = VD.osv_details(c, [v for ids in hits.values() for v in ids])
    rows = []
    for i, k in enumerate(spec):
        fmt, ok, pk = parsed[i]
        key = next(((x["eco"], x["name"], x["version"]) for x in pk if x["name"].lower() == k["pkg"].lower()), None)
        ids = hits.get(key, []) if key else []
        al = set(ids)
        for v in ids:
            al |= set(raws.get(v, {}).get("aliases", []))
        rows.append(DS.Case(f"vr-{i + 1:03d}", True, k["eco"], {"fmt": fmt, "parsed_ok": ok, "expected": k["expected"], "osv_ids_aliases": sorted(al), "n_osv": len(ids)}, "manual", "已知含漏洞版本（作者写定的真值）"))
    with open(out_path, "w", encoding="utf-8") as f:
        for r in rows:
            DS.validate_case(r)
            f.write(json.dumps({"id": r.id, "label": r.label, "category": r.category, "data": r.data, "source": r.source, "note": r.note}, ensure_ascii=False, sort_keys=True) + "\n")
    return {"n": len(rows), "osv_info": info, "stats": c.stats, "generated_at": datetime.now(UTC).isoformat(timespec="seconds")}


def _ghsa_of(ids):
    return sorted(x for x in ids if x.startswith("GHSA-"))


def build_consistency(clones_dir, out_path, cache, n=150, seed=20261213, log=None):
    from .. import gitclone as G
    from ..client import Client
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    rng = random.Random(seed)  # noqa: S311
    pool = {}
    for nm in sorted(os.listdir(clones_dir)):
        if not nm.endswith(".git"):
            continue
        path = os.path.abspath(os.path.join(clones_dir, nm))
        try:
            tree = G.list_tree(path)
            to_read, _ = DP.classify([f["path"] for f in tree])
            by = {f["path"]: f for f in tree}
            sel = [p for p in to_read if (by[p]["size"] or 0) <= 5_000_000]
            blobs = G.read_blobs(path, [by[p]["sha"] for p in sel], head_bytes=5_000_000)
            files = {p: blobs[by[p]["sha"]].decode("utf-8", "replace") for p in sel if by[p]["sha"] in blobs}
        except (RuntimeError, ValueError, OSError):
            continue
        for x in DP.scan_files(files)["packages"]:
            if x["eco"] in VD.DEPSDEV_SYS:
                pool[(x["eco"], x["name"], x["version"])] = x
    keys = sorted(pool)
    rng.shuffle(keys)
    keys = keys[:n]
    log(f"pool={len(pool)} sampled={len(keys)}")
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    c.refresh_rate()
    hits, info = VD.osv_query(c, [pool[k] for k in keys])
    raws = VD.osv_details(c, [v for ids in hits.values() for v in ids], {"details_cap": 2000})
    rows = []
    for i, k in enumerate(keys):
        ids = hits.get(k, [])
        al = set(ids)
        for v in ids:
            al |= set(raws.get(v, {}).get("aliases", []))
        dd = VD.depsdev_ids(c, *k)
        gh = VD.ghsa_ids(c, *k)
        d = {"eco": k[0], "osv_any": bool(ids), "osv_n": len(ids), "osv_ghsa": _ghsa_of(al), "dd_any": None if dd is None else bool(dd), "dd_ghsa": None if dd is None else _ghsa_of(dd),
             "gh_any": None if gh is None else bool(gh), "gh_ghsa": gh}
        if d["dd_any"] is None:
            d["exclude_binary"] = True
        rows.append(DS.Case(f"vc-{i + 1:03d}", bool(ids), k[0], d, "public-known", "真实锁文件里的包版本；OSV 为参照"))
        if i % 25 == 0:
            log(f"[{i + 1}/{len(keys)}]")
    with open(out_path, "w", encoding="utf-8") as f:
        for r in rows:
            DS.validate_case(r)
            f.write(json.dumps({"id": r.id, "label": r.label, "category": r.category, "data": r.data, "source": r.source, "note": r.note}, ensure_ascii=False, sort_keys=True) + "\n")
    return {"pool": len(pool), "n": len(rows), "osv_info": info, "stats": c.stats, "generated_at": datetime.now(UTC).isoformat(timespec="seconds")}
