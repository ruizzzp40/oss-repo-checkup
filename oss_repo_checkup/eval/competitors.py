"""A2 竞品发现评估：对每个目标项目跑「搜索 → README 相似度排序」，看公认竞品清单的召回@k。"""
import json
import os
import sys
from datetime import UTC, datetime

from .. import competitors as CP
from . import dataset as DS
from .detectors import register


def _summary(cases, params):
    by, pool = {}, 0
    for c in cases:
        t = by.setdefault(c.data["target_repo"], {"n": 0, "hit": 0, "in_pool": 0})
        t["n"] += 1
        t["hit"] += 1 if c.data["rank"] is not None and c.data["rank"] <= params["k"] else 0
        t["in_pool"] += 1 if c.data["rank"] is not None else 0
        pool += 1 if c.data["rank"] is not None else 0
    n = len(cases)
    L = ["\n## 覆盖与分目标召回\n", f"- 公认竞品中出现在搜索候选池里的：{pool}/{n}（候选池没覆盖到的，排序再好也找不到——这是官方搜索 API 的覆盖限制）",
         "\n| 目标 | 清单竞品数 | 在候选池 | 召回@k |\n|---|---|---|---|"]
    for k, v in sorted(by.items()):
        L.append(f"| {k} | {v['n']} | {v['in_pool']} | {v['hit']} |")
    return {"pool_coverage": [pool, n], "by_target": by, "md_lines": L}


@register("competitor_recall", CP.DEFAULT_PARAMS, "A2 竞品召回@k：公认竞品是否出现在前 k 个（搜索候选 + README TF-IDF/主题/描述/语言排序）", summary=_summary)
def competitor_recall(case, params):
    r = case.data["rank"]
    return {"flag": r is not None and r <= params["k"], "score": float(0 if r is None else 1.0 / r)}


def build(targets_path, out_path, top_path, cache, log=None, params=None):
    from ..client import Client
    from ..collect import Collector
    p = {**CP.DEFAULT_PARAMS, **(params or {})}
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    targets = json.load(open(targets_path, encoding="utf-8"))["targets"]
    done = {json.loads(ln)["data"]["target_repo"] for ln in open(out_path, encoding="utf-8") if ln.strip()} if os.path.exists(out_path) else set()
    tops = json.load(open(top_path, encoding="utf-8")) if os.path.exists(top_path) else {}
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    c.refresh_rate()
    n_cases, skipped = 0, {}
    for k, t in enumerate(targets, 1):
        if t["repo"] in done:
            continue
        o, r = t["repo"].split("/")
        col = Collector(c, o, r, {}, log=log)
        try:
            meta = col.meta()
        except RuntimeError as e:
            skipped[t["repo"]] = str(e)
            continue
        readme = col.readme(col.base)
        cp = col.competitor_candidates(meta, p)
        rows = CP.rank(meta, readme, cp["cands"], cp["readmes"], p)
        pos = {(x["full_name"] or "").lower(): i + 1 for i, x in reversed(list(enumerate(rows)))}
        tops[t["repo"]] = {"queries": cp["queries"], "pool_size": cp["pool_size"], "top": [{"rank": i + 1, "repo": x["full_name"], "score": x["score"], "readme_cos": x["readme_cos"]} for i, x in enumerate(rows[:p["k"]])]}
        with open(out_path, "a", encoding="utf-8") as f:
            for gi, grp in enumerate(t["expected"], 1):
                ranks = [pos[g.lower()] for g in grp if g.lower() in pos]
                case = DS.Case(f"cr-{k:02d}-{gi}", True, "recognized-competitor",
                               {"target_repo": t["repo"], "competitor_repo": grp[0], "rank": min(ranks) if ranks else None, "pool_size": cp["pool_size"]}, "manual", "作者凭公开常识写定的公认竞品清单")
                f.write(json.dumps({"id": case.id, "label": True, "category": case.category, "data": case.data, "source": case.source, "note": case.note}, ensure_ascii=False, sort_keys=True) + "\n")
                n_cases += 1
        json.dump(tops, open(top_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
        log(f"[{k}/{len(targets)}] {t['repo']} pool={cp['pool_size']}")
    return {"cases_new": n_cases, "skipped": skipped, "stats": c.stats, "generated_at": datetime.now(UTC).isoformat(timespec="seconds")}
