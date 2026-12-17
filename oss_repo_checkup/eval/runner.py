"""评估运行器：跑检测器 → 指标 → 评估记录（JSON + Markdown）；阈值冻结与检查。"""
import hashlib
import json
import os
import re
import subprocess
from datetime import UTC, datetime

from . import dataset as DS
from .detectors import DETECTORS
from .metrics import bootstrap_spearman, confusion, pair_auc, prf, spearman, wilson


def params_hash(params):
    return "sha256:" + hashlib.sha256(json.dumps(params, sort_keys=True).encode()).hexdigest()[:16]  # 前缀同 dataset_hash，避免密钥扫描误判


def evaluate(detector, cases, params=None, max_failures=20):
    d = DETECTORS[detector]
    p = {**d["defaults"], **(params or {})}
    rows, per, fails, rank = [], {}, [], []
    for c in cases:
        out = d["fn"](c, p)
        if "ordinal" in c.data and out.get("scored", True):
            rank.append((c.data["ordinal"], float(out["score"]), c.category))
        if not c.data.get("exclude_binary"):
            rows.append((c.label, out["flag"]))
        cat = per.setdefault(c.category, {"n": 0, "flagged": 0, "label": c.label})
        cat["n"] += 1
        cat["flagged"] += 1 if out["flag"] else 0
        if out["flag"] != c.label and len(fails) < max_failures:
            fails.append({"id": c.id, "category": c.category, "label": c.label, "flagged": out["flag"], "score": round(float(out["score"]), 2)})
    conf = confusion(rows)
    m = prf(conf)
    pos, neg = conf["tp"] + conf["fn"], conf["fp"] + conf["tn"]
    m["recall_ci95"] = wilson(conf["tp"], pos)
    m["fpr_ci95"] = wilson(conf["fp"], neg)
    for v in per.values():
        v["flag_rate"] = round(v["flagged"] / v["n"], 4)
    rec = {"detector": detector, "description": d["description"], "params": p, "params_hash": params_hash(p), "n_cases": len(cases),
           "confusion": conf, "metrics": m, "by_category": per, "failures": fails}
    if rank:
        o, sc = [r[0] for r in rank], [r[1] for r in rank]
        rho = spearman(sc, o)
        rec["ranking"] = {"n_scored": len(rank), "n_not_scored": len(cases) - len(rank), "spearman": round(rho, 4) if rho is not None else None,
                          "spearman_ci95_bootstrap": bootstrap_spearman(sc, o),
                          "auc_healthy_vs_abandoned": pair_auc([s for oo, s, _ in rank if oo == 2], [s for oo, s, _ in rank if oo == 0]),
                          "median_score_by_ordinal": {str(k): round(sorted(s for oo, s, _ in rank if oo == k)[len([1 for oo, _, _ in rank if oo == k]) // 2], 1) for k in sorted(set(o))}}
    if d.get("summary"):
        rec["extra"] = d["summary"](cases, p)
    return rec


def _git_commit():
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=10, check=False)
        head = out.stdout.strip() or None
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True, timeout=10, check=False).stdout.strip()
        return (head + "+dirty") if (head and dirty) else head
    except (OSError, subprocess.SubprocessError):
        return None


def make_record(detector, cases, dataset_name, params=None):
    rec = evaluate(detector, cases, params)
    srcs = sorted({c.source for c in cases})
    rec["dataset"] = {"name": dataset_name, "n": len(cases), "positives": sum(1 for c in cases if c.label), "sources": srcs, "hash": DS.dataset_hash(cases)}
    rec["code_commit"] = _git_commit()
    rec["generated_at"] = datetime.now(UTC).date().isoformat()  # 只留日期（UTC），不记录精确时刻
    return rec


def record_md(rec):
    m, c, d = rec["metrics"], rec["confusion"], rec["dataset"]
    L = [f"# 评估记录：{rec['detector']} × {d['name']}\n", f"- 检测项：{rec['description']}",
         f"- 标注集：{d['name']}，{d['n']} 例（正例 {d['positives']}），来源 {', '.join(d['sources'])}，哈希 {d['hash'][:12]}",
         f"- 参数（阈值）：{json.dumps(rec['params'], ensure_ascii=False)}（params_hash {rec['params_hash']}）",
         f"- 代码版本：{rec['code_commit'] or '未知'}；生成时间 {rec['generated_at']}",
         "\n## 指标\n", "| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |\n|---|---|---|---|---|---|---|---|",
         f"| {m['precision']} | {m['recall']} {m['recall_ci95']} | {m['f1']} | {m['fpr']} {m['fpr_ci95']} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} |",
         "\n## 分类别报警率\n", "| 类别 | 标注 | 例数 | 报警数 | 报警率 |\n|---|---|---|---|---|"]
    for k, v in sorted(rec["by_category"].items()):
        L.append(f"| {k} | {'应报警' if v['label'] else '不应报警'} | {v['n']} | {v['flagged']} | {v['flag_rate']} |")
    rk = rec.get("ranking")
    if rk:
        L += ["\n## 排序一致性（健康分 vs 人工类别：健康=2 / 停更=1 / 弃坑=0）\n",
              f"- 参与排序 {rk['n_scored']} 个（未能计分 {rk['n_not_scored']} 个）；**Spearman ρ = {rk['spearman']}**（95% 自助法区间 {rk['spearman_ci95_bootstrap']}）；暂定标准 ρ ≥ 0.7",
              f"- 随机取一个健康项目与一个弃坑项目，前者得分更高的概率 {rk['auc_healthy_vs_abandoned']}",
              f"- 各类别得分中位数：{rk['median_score_by_ordinal']}"]
    for ln in (rec.get("extra") or {}).get("md_lines", []):
        L.append(ln)
    L.append("\n## 失败案例（最多 20 条）\n")
    L += [f"- {f['id']}（{f['category']}）：标注={'报警' if f['label'] else '不报警'}，检测={'报警' if f['flagged'] else '未报警'}，score={f['score']}" for f in rec["failures"]] or ["- 无"]
    if rec["dataset"]["sources"] == ["synthetic"]:
        L.append("\n## 局限\n- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 P7 补充。\n- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。")
    else:
        L.append("\n## 局限\n- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。\n- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。\n- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。")
    return "\n".join(L) + "\n"


def write_record(rec, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, f"{rec['detector']}__{rec['dataset']['name']}")
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=1, sort_keys=True)
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(record_md(rec))
    return base + ".json"


# ---------- 阈值冻结 ----------
DATASET_FILES_KEY = "_dataset_files"
_PRIVATE_DATASET_RX = re.compile(r"\.private\.|^popularity-v1\.jsonl$")  # gitignored，只在作者本地存在，干净克隆里没有


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _datasets_dir(frozen_path):
    return os.path.join(os.path.dirname(frozen_path) or ".", "datasets")


def tracked_dataset_files(datasets_dir):
    """要登记字节哈希的数据集文件：datasets 目录下除 gitignored 私有文件以外的全部文件（相对 eval/ 的路径，排序）。"""
    if not os.path.isdir(datasets_dir):
        return []
    return sorted("datasets/" + n for n in os.listdir(datasets_dir)
                  if os.path.isfile(os.path.join(datasets_dir, n)) and not _PRIVATE_DATASET_RX.search(n))


def freeze_dataset_files(frozen_path):
    """把 eval/datasets 下所有受版本控制的数据集文件的 SHA-256（按原始字节）登记进冻结文件。"""
    with open(frozen_path, encoding="utf-8") as f:
        frozen = json.load(f)
    base = os.path.dirname(frozen_path) or "."
    frozen[DATASET_FILES_KEY] = {rel: file_sha256(os.path.join(base, rel)) for rel in tracked_dataset_files(_datasets_dir(frozen_path))}
    with open(frozen_path, "w", encoding="utf-8") as f:
        json.dump(frozen, f, ensure_ascii=False, indent=1, sort_keys=True)
    return frozen[DATASET_FILES_KEY]


def check_dataset_files(frozen, frozen_path):
    """数据集哈希检查：① 登记过的文件必须存在且字节哈希一致；② 已存在但未登记的非私有文件要报出来；
    ③ 冻结记录引用的标注集若在本地存在（含 gitignored 私有集），其内容哈希须与冻结时一致；不存在的私有集跳过（干净克隆里没有）。"""
    problems = []
    base = os.path.dirname(frozen_path) or "."
    files = frozen.get(DATASET_FILES_KEY)
    if files is None:
        return [f"{DATASET_FILES_KEY}: 尚未登记数据集文件哈希（运行 python -m oss_repo_checkup.eval freeze-datasets）"]
    for rel, h in sorted(files.items()):
        p = os.path.join(base, rel)
        if not os.path.exists(p):
            problems.append(f"数据集 {rel} 不存在（已登记哈希 {h[:23]}）")
        elif file_sha256(p) != h:
            problems.append(f"数据集 {rel} 内容已变更（{file_sha256(p)[:23]} ≠ 冻结 {h[:23]}）；冻结数据集不得修改，新数据请另起版本并重新登记")
    for rel in tracked_dataset_files(_datasets_dir(frozen_path)):
        if rel not in files:
            problems.append(f"数据集 {rel} 未登记哈希（新数据集请运行 freeze-datasets 登记）")
    for name, fz in sorted(frozen.items()):
        if name == DATASET_FILES_KEY or not isinstance(fz, dict) or not fz.get("dataset_hash"):
            continue
        rp = os.path.join(base, fz.get("record", ""))
        try:
            with open(rp, encoding="utf-8") as f:
                ds_name = json.load(f)["dataset"]["name"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        dp = os.path.join(_datasets_dir(frozen_path), ds_name + ".jsonl")
        if not os.path.exists(dp):
            continue  # 合成集（运行时生成）或干净克隆里没有的私有集
        # 两种哈希口径：一般检测器用 DS.dataset_hash（解析后的用例）；profile_class 这类自带加载器的用原始字节哈希
        raw = file_sha256(dp)
        if raw == fz["dataset_hash"]:
            continue
        try:
            h = DS.dataset_hash(DS.load_jsonl(dp))
        except (ValueError, KeyError, TypeError) as e:
            problems.append(f"{name}: 标注集 {ds_name} 无法读取且字节哈希不一致：{type(e).__name__}")
            continue
        if h != fz["dataset_hash"]:
            problems.append(f"{name}: 标注集 {ds_name} 的内容哈希与冻结记录不一致（{h[:23]} ≠ {fz['dataset_hash'][:23]}）")
    return problems


def freeze(record_paths, frozen_path):
    """把当前默认阈值与对应评估记录登记为“冻结”。需要显式调用（改阈值 → 重跑评估 → 重新冻结）。"""
    frozen = {}
    if os.path.exists(frozen_path):  # 只更新给出的检测器，其他检测器与数据集哈希保持不变
        with open(frozen_path, encoding="utf-8") as f:
            frozen = json.load(f)
    for rp in record_paths:
        with open(rp, encoding="utf-8") as f:
            rec = json.load(f)
        if rec["params"] != DETECTORS[rec["detector"]]["defaults"]:
            raise ValueError(f"{rec['detector']}: 评估记录的参数与代码默认参数不一致，先用默认参数重跑评估")
        frozen[rec["detector"]] = {"params_hash": rec["params_hash"], "record": os.path.relpath(rp, os.path.dirname(frozen_path) or "."),
                                   "dataset_hash": rec["dataset"]["hash"]}
    with open(frozen_path, "w", encoding="utf-8") as f:
        json.dump(frozen, f, ensure_ascii=False, indent=1, sort_keys=True)
    return frozen


def check(frozen_path, only=None):
    """CI 检查：每个已登记的检测器，代码里的默认阈值必须与冻结值一致，且评估记录存在；未登记的检测器报告出来。返回问题列表。"""
    problems = []
    if not os.path.exists(frozen_path):
        return [f"缺少 {frozen_path}"]
    with open(frozen_path, encoding="utf-8") as f:
        frozen = json.load(f)
    for name, d in DETECTORS.items():
        if only and name not in only:
            continue
        fz = frozen.get(name)
        if not fz:
            problems.append(f"{name}: 尚无冻结的评估记录")
            continue
        if params_hash(d["defaults"]) != fz["params_hash"]:
            problems.append(f"{name}: 默认阈值已变更（{params_hash(d['defaults'])} ≠ 冻结 {fz['params_hash']}），请重跑评估并重新冻结")
        if not os.path.exists(os.path.join(os.path.dirname(frozen_path) or ".", fz["record"])):
            problems.append(f"{name}: 评估记录文件 {fz['record']} 不存在")
    if not only:
        problems += check_dataset_files(frozen, frozen_path)
    return problems
