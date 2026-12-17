"""A4 热度真实性 / A3 名称仿冒与 fork 分类的评估：检测器登记、合成标注集（A3）、真实标注集构建（A4，仅 star 时间线 + 计数）。

真实标注集的伪名化：JSONL 里只有伪名 id + 逐日 star 序列（无日期、无仓库名）+ 计数；id→仓库名→标注来源 在被 gitignore 的私有文件里。
标签分层（category）：boosted-documented（公开报道有当事方承认/媒体核实）、boosted-suspected（研究启发式标记，弱标签）、
organic-control（公认自然增长）、organic-viral（自然爆款，难负例）、organic-sampled（按固定规则抽样、推定自然，可能含未知刷量）。
"""
import json
import os
import random
import sys
from datetime import UTC, datetime

from .. import forks as FK
from .. import popularity as PO
from . import dataset as DS
from .detectors import register
from .metrics import confusion, prf

_NOW = "2026-12-13T00:00:00+00:00"


def _series(case):
    return [(f"d{i}", v) for i, v in enumerate(case.data["daily"])]


def _a4_summary(cases, params):
    outs = []
    for c in cases:
        a = PO.assess(_series(c), c.data["counts"], c.data.get("truncated", False), params)
        outs.append((c, a))
    res = {"by_split": {}, "any_indicator": {}, "indicator_hit_rate": {}, "md_lines": []}
    for split in sorted({c.data.get("split", "all") for c in cases}):
        rows = [(c.label, a["state"] == "suspicious") for c, a in outs if c.data.get("split", "all") == split]
        cf = confusion(rows)
        res["by_split"][split] = {"n": len(rows), "confusion": cf, "metrics": prf(cf)}
    cf1 = confusion([(c.label, a["n_indicators"] >= 1) for c, a in outs])
    res["any_indicator"] = {"confusion": cf1, "metrics": prf(cf1), "note": "放宽到 >= 1 个指示项（即 需关注 以上）时的混淆矩阵"}
    for rid in ("R1", "R2", "R3", "R4"):
        pos = [rid in {i["id"] for i in a["indicators"]} for c, a in outs if c.label]
        neg = [rid in {i["id"] for i in a["indicators"]} for c, a in outs if not c.label]
        res["indicator_hit_rate"][rid] = {"positives": f"{sum(pos)}/{len(pos)}", "negatives": f"{sum(neg)}/{len(neg)}"}
    L = ["\n## 按拆分（dev / heldout；阈值在采集前冻结，两个拆分都未用于调参）\n", "| 拆分 | 例数 | TP | FP | TN | FN | precision | recall |\n|---|---|---|---|---|---|---|---|"]
    for k, v in res["by_split"].items():
        c, m = v["confusion"], v["metrics"]
        L.append(f"| {k} | {v['n']} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} | {m['precision']} | {m['recall']} |")
    c, m = cf1, res["any_indicator"]["metrics"]
    L.append(f"\n放宽到 >= 1 个指示项：TP {c['tp']} FP {c['fp']} TN {c['tn']} FN {c['fn']}（precision {m['precision']}，recall {m['recall']}）")
    L.append("\n## 各指示项在正例/负例中的命中\n\n| 指示项 | 正例命中 | 负例命中 |\n|---|---|---|")
    for rid, v in res["indicator_hit_rate"].items():
        L.append(f"| {rid} | {v['positives']} | {v['negatives']} |")
    res["md_lines"] = L
    return res


@register("star_authenticity", PO.DEFAULT_PARAMS, "A4 热度真实性：star 时间线突增/集中度 + fork、watcher 比例（>= 2 个指示项才报警；不看账号）", summary=_a4_summary)
def star_authenticity(case, params):
    a = PO.assess(_series(case), case.data["counts"], case.data.get("truncated", False), params)
    return {"flag": a["state"] == "suspicious", "score": float(a["n_indicators"])}


@register("name_alike", FK.DEFAULT_PARAMS, "A3 名称近似/仿冒式命名（分隔符/同形字符/编辑距离/诱导词）")
def name_alike(case, params):
    r = FK.name_alike(case.data["target"], case.data["cand"], params)
    return {"flag": r["kind"] not in (None, "same"), "score": 0.0 if r["kind"] in (None, "same") else 1.0}


def _fork_summary(cases, params):
    cnt = {}
    for c in cases:
        r = FK.classify_candidate(c.data["target"], c.data["cand"], datetime.fromisoformat(_NOW), params)
        cnt.setdefault(c.category, {}).setdefault(r["class"], 0)
        cnt[c.category][r["class"]] += 1
    return {"classes_by_category": cnt, "md_lines": ["\n## 各类别的分类分布\n"] + [f"- {k}：{json.dumps(v, ensure_ascii=False)}" for k, v in sorted(cnt.items())]}


@register("fork_class", FK.DEFAULT_PARAMS, "A3 fork/候选分类（元数据；>= 2 个独立指示项且含名称近似才算 可疑）", summary=_fork_summary)
def fork_class(case, params):
    r = FK.classify_candidate(case.data["target"], case.data["cand"], datetime.fromisoformat(_NOW), params)
    return {"flag": r["class"] == "可疑", "score": float(len(r["indicators"]))}


# ---------- 合成标注集（A3） ----------
_TARGETS = ["flask", "django", "requests", "numpy", "pandas", "tensorflow", "pytorch", "kubernetes", "express", "webpack", "tailwindcss", "prometheus", "ripgrep", "terraform",
            "electron", "svelte", "fastapi", "ollama", "langchain", "transformers"]
_LEGIT_SUFFIX = ["contrib", "docs", "examples", "utils", "cli", "plugins", "rest-framework", "login", "extras", "starter-kit", "website", "benchmarks"]
_UNRELATED = ["quokka-sync", "bluebird-lite", "meshgrid-tools", "orbit-notes", "paperclip-ui", "zenith-db", "harbor-gate", "tidepool", "lantern-rs", "mosaic-cache"]
# 真实、合法、仅编辑距离为 1 的不同项目对（诚实的难负例：纯名称规则会误报，由 fork_class 的多指示项规则兜底）
_REAL_NEAR = [("react", "preact"), ("flask", "flash"), ("redux", "redox"), ("vue", "vite"), ("jest", "just"), ("rust", "rest"), ("hugo", "huge"), ("babel", "label")]


def _mut(rng, t, kind):
    if kind == "separator":
        i = rng.randrange(1, len(t))
        return t[:i] + rng.choice(["-", "_", "."]) + t[i:]
    if kind == "homoglyph":
        for a, b in (("o", "0"), ("l", "1"), ("e", "3"), ("a", "4"), ("s", "5")):
            if a in t:
                return t.replace(a, b, 1)
        return t + "1"
    if kind == "edit1":
        i = rng.randrange(1, len(t) - 1)
        return rng.choice([t[:i] + t[i + 1:], t[:i] + t[i] + t[i:], t[:i] + t[i + 1] + t[i] + t[i + 2:]])
    return rng.choice(["official-", "", ""]) + t + rng.choice(["-cracked", "-crack", "-free-download", "-keygen", "-official"])


def synthetic_names(n=240, seed=20261213):
    rng = random.Random(seed)
    cases = []
    for i in range(n):
        t = rng.choice(_TARGETS)
        r = rng.random()
        if r < 0.45:
            kind = rng.choice(["separator", "homoglyph", "edit1", "lure"])
            cand, label, cat = _mut(rng, t, kind), True, f"squat-{kind}"
        elif r < 0.7:
            cand, label, cat = f"{t}-{rng.choice(_LEGIT_SUFFIX)}", False, "legit-ecosystem"
        elif r < 0.9:
            cand, label, cat = rng.choice(_UNRELATED), False, "unrelated"
        else:
            t, cand = rng.choice(_REAL_NEAR)
            label, cat = False, "legit-near-name"
        if FK.name_alike(t, cand)["kind"] == "same":
            cand = cand + "x"
        cases.append(DS.Case(f"nm-{i:04d}", label, cat, {"target": t, "cand": cand}, "synthetic"))
    return cases


def synthetic_forks(n=240, seed=20261213):
    rng = random.Random(seed)
    tgt = {"name": "flask", "stars": 60000, "created_at": "2010-04-06T00:00:00Z", "pushed_at": "2026-12-01T00:00:00Z"}
    stale = dict(tgt, pushed_at="2024-01-01T00:00:00Z")
    cases = []
    for i in range(n):
        r, t = rng.random(), tgt
        base = {"owner_id": 1000 + i, "fork": False, "exe_assets": 0}
        if r < 0.25:
            cat, label = "squat-new-popular", True
            cand = dict(base, name=_mut(rng, "flask", rng.choice(["homoglyph", "edit1", "lure"])), stars=rng.choice([70000, 90000, 200]), created_at="2026-10-01T00:00:00Z", pushed_at="2026-12-10T00:00:00Z", exe_assets=rng.choice([0, 1]))
            if cand["stars"] < 1000:
                cand["exe_assets"] = 1
        elif r < 0.45:
            cat, label = "squat-stale-target", True
            t = stale
            cand = dict(base, name=_mut(rng, "flask", rng.choice(["separator", "homoglyph", "edit1"])), stars=rng.choice([30, 500, 80000]), created_at="2026-06-01T00:00:00Z", pushed_at="2026-12-05T00:00:00Z")
        elif r < 0.52:
            cat, label = "legit-new-near-name", False
            cand = dict(base, name=rng.choice(["flash", "flasky", "flaskr"]), stars=rng.choice([0, 15, 300]), created_at="2026-09-15T00:00:00Z", pushed_at="2026-12-08T00:00:00Z")
        elif r < 0.6:
            cat, label = "legit-near-name", False
            cand = dict(base, name=rng.choice(["flash", "flasky", "flaskr"]), stars=rng.choice([10, 300, 4000]), created_at="2019-03-01T00:00:00Z", pushed_at=rng.choice(["2026-11-20T00:00:00Z", "2025-02-01T00:00:00Z"]))
        elif r < 0.8:
            cat, label = "fork-active", False
            cand = dict(base, name="flask", fork=True, stars=rng.choice([0, 12, 800]), created_at="2022-05-01T00:00:00Z", pushed_at="2026-09-01T00:00:00Z")
        else:
            cat, label = "fork-dormant", False
            cand = dict(base, name="flask", fork=True, stars=0, created_at="2021-05-01T00:00:00Z", pushed_at="2021-05-01T00:00:00Z")
        cases.append(DS.Case(f"fk-{i:04d}", label, cat, {"target": t, "cand": cand}, "synthetic"))
    return cases


# ---------- 真实标注集构建（A4，仅 star 时间线 + 计数） ----------
def build(candidates_path, out_path, excluded_path, cache, log=None, max_pages=40):
    from ..analyze import analyze_star_history
    from ..client import Client
    from ..collect import Collector
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    cands = json.load(open(candidates_path, encoding="utf-8"))["candidates"]
    done = {json.loads(ln)["id"] for ln in open(out_path, encoding="utf-8") if ln.strip()} if os.path.exists(out_path) else set()
    excl = json.load(open(excluded_path, encoding="utf-8")) if os.path.exists(excluded_path) else {}
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    c.refresh_rate()
    n_new = 0
    for k, cand in enumerate(cands, 1):
        if cand["id"] in done or cand["id"] in excl:
            continue
        o, r = cand["repo"].split("/")
        col = Collector(c, o, r, {}, log=log)
        try:
            meta = col.meta()
        except RuntimeError as e:
            excl[cand["id"]] = f"元数据不可用：{e}"
            continue
        sh = col.star_history(max_pages)
        a = analyze_star_history(sh, meta["stargazers_count"], meta["created_at"])
        if not a.get("available"):
            excl[cand["id"]] = f"star 历史不可用：HTTP {a.get('status')}"
            continue
        daily = [v for _, v in a["daily_estimated"]]
        row = {"id": cand["id"], "label": cand["label"], "category": cand["tier"], "source": "public-known", "note": cand["source_ref"],
               "data": {"daily": daily, "truncated": a["truncated"], "split": cand["split"],
                        "counts": {"stars": meta["stargazers_count"], "forks": meta["forks_count"], "subscribers": meta.get("subscribers_count")}}}
        DS.validate_case(DS.Case(row["id"], row["label"], row["category"], row["data"], row["source"], row["note"]))
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        n_new += 1
        log(f"[{k}/{len(cands)}] {cand['id']} ok days={len(daily)}")
    json.dump(excl, open(excluded_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
    return {"collected_new": n_new, "excluded": len(excl), "stats": c.stats, "generated_at": datetime.now(UTC).isoformat(timespec="seconds")}
