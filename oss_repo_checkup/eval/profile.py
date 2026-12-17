"""块 B 评估：画像分类（多分类混淆矩阵）、许可识别与 API 字段一致率、功能/优缺点的证据支持率。

采集（需要网络与克隆）与评估（纯离线）分开：采集时把 classify() 需要的聚合输入写进标注集 jsonl，
评估只读 jsonl，因此任何人拿到标注集都能离线复现混淆矩阵。完整画像（含路径与短引文）只放在被忽略的缓存目录里。
标签只来自公开事实（官方许可文本、项目自述），在看到检测器输出之前写在候选文件里；采集后不再改标签。
"""
import hashlib
import json
import os
import subprocess
import sys
from datetime import UTC, datetime

from .. import profile as PF
from .detectors import register

LABELS = ("open", "source_available", "open_core_cloud", "closed_binary")


def classify_inputs(prof):
    """classify() 实际读取的字段（聚合信息，不含引文）。"""
    lic, oc, bn, cl = prof["license"], prof.get("open_core") or {}, prof.get("binaries") or {}, prof.get("cloud") or {}
    return {"license": {"state": lic["state"], "primary_ids": lic["primary_ids"], "kinds": lic["kinds"]},
            "open_core": {"dirs": [{"dir": d["dir"]} for d in oc.get("dirs", [])], "license_in_dir": bool(oc.get("license_in_dir")), "root_mentions": bool(oc.get("root_mentions"))},
            "binaries": {"n_exec_nonbenign": bn.get("n_exec_nonbenign", 0)},
            "cloud": {"hits": [{"kind": h["kind"]} for h in cl.get("hits", [])], "selfhost": bool(cl.get("selfhost"))}}


@register("profile_class", dict(PF.DEFAULT_PARAMS), "B 块：画像分类（open / source_available / open_core_cloud / closed_binary / no_license / custom），输入是许可与树的聚合特征")
def profile_class(case, params):
    return {"flag": False, "score": 0.0, "class": PF.classify(case.data["inputs"], params)["class"]}


def confusion_matrix(pairs, labels=LABELS, preds=PF.CLASSES):
    m = {lab: dict.fromkeys(preds, 0) for lab in labels}
    for lab, pred in pairs:
        m[lab][pred] += 1
    return m


def per_class(m, labels=LABELS):
    out = {}
    for lab in labels:
        tp = m[lab].get(lab, 0)
        fn = sum(m[lab].values()) - tp
        fp = sum(m[o].get(lab, 0) for o in labels if o != lab)
        out[lab] = {"n": tp + fn, "tp": tp, "fn": fn, "fp": fp, "precision": round(tp / (tp + fp), 4) if tp + fp else None, "recall": round(tp / (tp + fn), 4) if tp + fn else None}
    return out


def load_rows(path):
    return [json.loads(ln) for ln in open(path, encoding="utf-8") if ln.strip()]


def file_hash(path):
    return "sha256:" + hashlib.sha256(open(path, "rb").read()).hexdigest()


def make_record(rows, dataset_path, params=None):
    p = {**PF.DEFAULT_PARAMS, **(params or {})}
    pairs, fails = [], []
    for r in rows:
        pred = PF.classify(r["inputs"], p)
        pairs.append((r["label"], pred["class"]))
        if pred["class"] != r["label"]:
            fails.append({"id": r["id"], "repo": r["repo"], "label": r["label"], "pred": pred["class"], "reasons": pred["reasons"]})
    m = confusion_matrix(pairs)
    acc = round(sum(1 for a, b in pairs if a == b) / len(pairs), 4) if pairs else None
    lic = [r["license_check"] for r in rows if r["license_check"]["agree"] is not None]
    ver = {g: {"n": sum(r["verification"][g]["n"] for r in rows), "supported": sum(r["verification"][g]["supported"] for r in rows)} for g in ("features", "proscons")}
    for v in ver.values():
        v["rate"] = round(v["supported"] / v["n"], 4) if v["n"] else None
    from ..eval import runner as R
    return {"detector": "profile_class", "description": __import__("oss_repo_checkup.eval.detectors", fromlist=["DETECTORS"]).DETECTORS["profile_class"]["description"],
            "params": p, "params_hash": R.params_hash(p), "n_cases": len(rows),
            "dataset": {"name": os.path.splitext(os.path.basename(dataset_path))[0], "n": len(rows), "positives": 0, "sources": sorted({r.get("label_source_kind", "public-known") for r in rows}), "hash": file_hash(dataset_path)},
            "multiclass": {"labels": list(LABELS), "predictions": list(PF.CLASSES), "matrix": m, "per_class": per_class(m), "accuracy": acc, "failures": fails},
            "license_agreement": {"n": len(lic), "agree": sum(1 for x in lic if x["agree"]), "rate": round(sum(1 for x in lic if x["agree"]) / len(lic), 4) if lic else None,
                                  "disagree": [x for x in lic if not x["agree"]]},
            "evidence_support": ver, "code_commit": R._git_commit(), "generated_at": datetime.now(UTC).date().isoformat()}  # 只留日期（UTC）


def record_md(rec):
    mc, d = rec["multiclass"], rec["dataset"]
    L = [f"# 评估记录：{rec['detector']} × {d['name']}\n", f"- 检测项：{rec['description']}",
         f"- 标注集：{d['name']}，{d['n']} 例，哈希 {d['hash'][:19]}", f"- 参数（阈值）：{json.dumps(rec['params'], ensure_ascii=False)}（params_hash {rec['params_hash']}）",
         f"- 代码版本：{rec['code_commit'] or '未知'}；生成时间 {rec['generated_at']}", f"- 整体准确率：{mc['accuracy']}\n", "## 混淆矩阵（行=人工标签，列=检测器预测）\n",
         "| 标签＼预测 | " + " | ".join(mc["predictions"]) + " |", "|---|" + "---|" * len(mc["predictions"])]
    for lab in mc["labels"]:
        L.append(f"| {lab} | " + " | ".join(str(mc["matrix"][lab][p]) for p in mc["predictions"]) + " |")
    L += ["\n## 分类别精确率 / 召回率\n", "| 类别 | 例数 | TP | FN | FP | precision | recall |", "|---|---|---|---|---|---|---|"]
    for lab, v in mc["per_class"].items():
        L.append(f"| {lab} | {v['n']} | {v['tp']} | {v['fn']} | {v['fp']} | {v['precision']} | {v['recall']} |")
    la, ev = rec["license_agreement"], rec["evidence_support"]
    L += ["\n## 许可识别与 API license 字段一致率（本标注集内，仅统计 API 给出明确 SPDX 的仓库）\n", f"- {la['agree']}/{la['n']} = {la['rate']}"]
    L += [f"  - 不一致：{x}" for x in la["disagree"]]
    L += ["\n## 证据支持率（证据指针有效：文件存在/行内容匹配/计数一致；不等于语义正确，语义抽查见另文）\n",
          f"- 功能列表：{ev['features']['supported']}/{ev['features']['n']} = {ev['features']['rate']}", f"- 优缺点：{ev['proscons']['supported']}/{ev['proscons']['n']} = {ev['proscons']['rate']}", "\n## 误分类案例\n"]
    L += [f"- {f['repo']}：标签 {f['label']} → 预测 {f['pred']}（{'；'.join(f['reasons'])}）" for f in mc["failures"]] or ["- 无"]
    L.append("\n## 局限\n- 30 个项目由作者按公开事实挑选，存在选择偏差，类别各 7–8 个，单类别的精确率/召回率误差很大，只能说明方向。\n"
             "- 标签来自许可文本与项目自述；「开放度」本身有争议（如 Directus、Unity 的许可）。\n- 许可一致率里的 API 字段对自定义许可常为 NOASSERTION，这类仓库不计入分母。\n- 检测器规则与阈值在采集前已提交（见 git 历史），采集后未再调整。")
    return "\n".join(L) + "\n"


def write_record(rec, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, f"{rec['detector']}__{rec['dataset']['name']}")
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=1, sort_keys=True)
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(record_md(rec))
    return base + ".json"


# ---------------- 采集（实时；顺序执行） ----------------
def _group_ver(prof):
    claims, bad = prof["claims"], {u["id"] for u in prof["verification"]["unsupported"]}
    out = {}
    for g, keys in (("features", ("features",)), ("proscons", ("strengths", "weaknesses"))):
        ids = [c["id"] for k in keys for c in claims.get(k, [])]
        out[g] = {"n": len(ids), "supported": sum(1 for i in ids if i not in bad)}
    return out


def build(candidates_path, out_path, excluded_path, cache, target=30, limit_main=None, log=None):
    from ..cli import PLANS
    from ..client import Client
    from ..collect import Collector
    from ..gitclone import safe_clone
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    doc = json.load(open(candidates_path, encoding="utf-8"))
    main = [c for c in doc["candidates"] if c["tier"] == "main"][: limit_main or None]
    reserve = [c for c in doc["candidates"] if c["tier"] == "reserve"]
    done = {json.loads(ln)["repo"] for ln in open(out_path, encoding="utf-8")} if os.path.exists(out_path) else set()
    excl = json.load(open(excluded_path, encoding="utf-8")) if os.path.exists(excluded_path) else {}
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    pdir = os.path.join(cache, "profiles")
    os.makedirs(pdir, exist_ok=True)
    clones = {"n": 0, "bytes": 0, "seconds": 0.0}
    queue = list(main)
    used_reserve = set()
    k = 0
    while queue and len(done) < target:
        cand = queue.pop(0)
        repo = cand["repo"]
        if repo in done or repo in excl:
            continue
        k += 1
        o, r = repo.split("/")
        log(f"[{k}] {repo}")
        col = Collector(c, o, r, PLANS["standard"], log=log)
        reason = None
        try:
            meta = col.meta()
            health = col.health(search=False, external=False)
            res = safe_clone(o, r, cache, depth=1, max_age_s=86400)
            if not res.usable:
                reason = f"克隆不可用（{res.status}）：{res.reason}"
            else:
                clones["n"] += 1
                clones["bytes"] += res.size_bytes or 0
                clones["seconds"] += res.seconds
                prof = PF.collect_profile(res.path, o, r, meta, health, clone_info={"status": res.status, "size_bytes": res.size_bytes})
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
            reason = f"采集失败：{e}"
        if reason:
            excl[repo] = reason
            json.dump(excl, open(excluded_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
            same = [x for x in reserve if x["expected"] == cand["expected"] and x["repo"] not in used_reserve]
            if same:
                used_reserve.add(same[0]["repo"])
                queue.insert(0, same[0])
                log(f"  剔除 {repo}：{reason}；递补 {same[0]['repo']}")
            continue
        with open(os.path.join(pdir, repo.replace("/", "__") + ".json"), "w", encoding="utf-8") as f:
            json.dump(prof, f, ensure_ascii=False, indent=1)
        lc = prof["license"]
        api = (prof.get("api_license") or {}).get("spdx_id")
        mine = {i for i in lc["primary_ids"]}
        from .. import licensing as LC
        agree = None if api in (None, "NOASSERTION") else (LC.family(api) in {LC.family(i) for i in mine})
        row = {"id": f"prof-{len(done) + 1:03d}", "repo": repo, "label": cand["expected"], "label_rationale": cand["why"], "label_review_note": cand.get("review_note"),
               "label_source_kind": "public-known", "label_date": "2026-12-13", "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
               "inputs": classify_inputs(prof), "license_check": {"api": api, "mine": sorted(mine), "agree": agree},
               "verification": _group_ver(prof), "clone": prof.get("clone"), "usage": prof.get("usage")}
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        done.add(repo)
    return {"n_rows": len(done), "excluded": excl, "clones": clones, "api": c.stats}


def refresh(dataset_path, cache, log=None):
    """用缓存的克隆与 API 响应重新计算每行的证据复核（标签不变；分类输入必须与原来一致，否则报错）。用于修复证据指针 bug 后重算，不联网重克隆。"""
    from ..cli import PLANS
    from ..client import Client
    from ..collect import Collector
    from ..gitclone import safe_clone
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    rows = load_rows(dataset_path)
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    changed = []
    for r in rows:
        o, name = r["repo"].split("/")
        col = Collector(c, o, name, PLANS["standard"], log=log)
        meta = col.meta()
        health = col.health(search=False, external=False)
        res = safe_clone(o, name, cache, depth=1, max_age_s=10**9)
        prof = PF.collect_profile(res.path, o, name, meta, health, clone_info=r.get("clone"))
        new_in = classify_inputs(prof)
        if new_in != r["inputs"]:
            raise RuntimeError(f"{r['repo']}: 分类输入与原采集不一致（缓存已过期或代码变更），拒绝覆盖")
        old = r["verification"]
        r["verification"] = _group_ver(prof)
        with open(os.path.join(cache, "profiles", r["repo"].replace("/", "__") + ".json"), "w", encoding="utf-8") as f:
            json.dump(prof, f, ensure_ascii=False, indent=1)
        if old != r["verification"]:
            changed.append({"repo": r["repo"], "before": old, "after": r["verification"]})
    with open(dataset_path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"n": len(rows), "changed": changed, "api": c.stats}
