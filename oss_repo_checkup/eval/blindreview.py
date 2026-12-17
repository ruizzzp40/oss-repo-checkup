"""P7 独立盲审评分：把第二评审人（复核员 B）的答案表与 复核员 A 密钥文件对照，计算一致率、Cohen's kappa 与分歧明细。

只输出条目 ID、类别与聚合数，不输出仓库名、路径或源码（密钥与答案文件都留在 gitignored 的 samples-p7/ 下）。
用法：python -m oss_repo_checkup.eval score-blind-review --answers samples-p7/blind-review/reviewer_b-answers.json --key samples-p7/blind-review/DO_NOT_SHARE_reviewer_a_key.json --out samples-p7/blind-review/scores.json
"""
import json
from collections import Counter

from .metrics import wilson

UNSURE = "无法判断"
# Pack A：A1 规则 reviewer_a_similar（是否存在值得注意的代码复用）。主口径把「共同来源或官方关联」也算作「有代码共享」；严格口径只算复制/衍生。
A_SIMILAR_MAIN = {"复制或再发布", "部分复制或衍生", "共同来源或官方关联"}
A_SIMILAR_STRICT = {"复制或再发布", "部分复制或衍生"}
# Pack B：复核员 A 高置信告警 vs 复核员 B「值得关注/明显恶意」。
B_ALERT = {"值得关注", "明显恶意"}
ORD3 = {"无": 0, "低": 0, "中": 1, "高": 2}


def cohen_kappa(pairs):
    """pairs: [(a, b)] 任意可哈希类别。返回 (kappa, po, pe)；只有一类时 kappa=None（无定义）。"""
    n = len(pairs)
    if not n:
        return None, None, None
    po = sum(1 for a, b in pairs if a == b) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    if pe >= 1.0:
        return None, round(po, 4), round(pe, 4)
    return round((po - pe) / (1 - pe), 4), round(po, 4), round(pe, 4)


def weighted_kappa(pairs, k=3):
    """线性加权 kappa（有序类别 0..k-1）。"""
    n = len(pairs)
    if not n:
        return None
    w = lambda i, j: 1 - abs(i - j) / (k - 1)  # noqa: E731
    po = sum(w(a, b) for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[i] * cb[j] * w(i, j) for i in range(k) for j in range(k)) / (n * n)
    return None if pe >= 1.0 else round((po - pe) / (1 - pe), 4)


def _binary_block(name, rows):
    """rows: [(item_id, reviewer_a_bool, reviewer_b_value_or_None)]，reviewer_b None = 无法判断（不进 kappa，单独计数）。"""
    pairs = [(lb, vb) for _, lb, vb in rows if vb is not None]
    kap, po, pe = cohen_kappa(pairs)
    agree = sum(1 for a, b in pairs if a == b)
    conf = Counter((("L+" if a else "L-") + ("V+" if b else "V-")) for a, b in pairs)
    return {"name": name, "n_items": len(rows), "n_unsure": sum(1 for _, _, v in rows if v is None), "n_compared": len(pairs), "agree": agree,
            "agreement": po, "agreement_ci95": wilson(agree, len(pairs)) if pairs else None, "kappa": kap, "pe": pe,
            "confusion": {k: conf.get(k, 0) for k in ("L+V+", "L+V-", "L-V+", "L-V-")},
            "disagreements": [i for i, lb, vb in rows if vb is not None and lb != vb], "unsure_items": [i for i, _, v in rows if v is None]}


def _yn(v):
    return True if v == "是" else (False if v == "否" else None)


def score(answers, key):
    ka = {x["item_id"]: x for x in key["pack_a"]}
    kb = {x["item_id"]: x for x in key["pack_b"]}
    kc = {x["item_id"]: x for x in key["pack_c"]}
    out = {"reviewer_notes": answers.get("notes"), "packs": {}}
    # ---- Pack A
    va = answers["pack_a"]
    rel = Counter(x["relationship"] for x in va)
    rows_main = [(x["item_id"], bool(ka[x["item_id"]]["reviewer_a_similar"]), None if x["relationship"] in (UNSURE, "") else x["relationship"] in A_SIMILAR_MAIN) for x in va]
    rows_strict = [(x["item_id"], bool(ka[x["item_id"]]["reviewer_a_similar"]), None if x["relationship"] in (UNSURE, "") else x["relationship"] in A_SIMILAR_STRICT) for x in va]
    by_rel = {}
    for x in va:
        d = by_rel.setdefault(x["relationship"] or "(空)", {"n": 0, "reviewer_a_similar": 0})
        d["n"] += 1
        d["reviewer_a_similar"] += 1 if ka[x["item_id"]]["reviewer_a_similar"] else 0
    eligible = [x for x in va if ka[x["item_id"]].get("candidate_created_before_target")]
    out["packs"]["A"] = {"reviewer_b_relationship_counts": dict(rel), "reviewer_a_similar_by_reviewer_b_relationship": by_rel,
                         "main": _binary_block("A1 相似（主口径：复制/衍生/共同来源 = 有代码共享）", rows_main),
                         "strict": _binary_block("A1 相似（严格口径：仅复制/衍生）", rows_strict),
                         "eligible_upstream_subset": _binary_block("A1 相似（主口径，仅候选早于目标的条目）", [r for r in rows_main if r[0] in {x["item_id"] for x in eligible}]),
                         "reviewer_b_confidence": dict(Counter(x.get("confidence") for x in va))}
    # ---- Pack B
    vb = answers["pack_b"]
    rows_b = [(x["item_id"], kb[x["item_id"]]["reviewer_a_confidence"] == "高", None if x["category"] in (UNSURE, "") else x["category"] in B_ALERT) for x in vb]
    ordp = [(ORD3[kb[x["item_id"]]["reviewer_a_confidence"]], ORD3[x["concern"]]) for x in vb if x.get("concern") in ORD3 and kb[x["item_id"]]["reviewer_a_confidence"] in ORD3]
    cat_by_group = {}
    for x in vb:
        g = kb[x["item_id"]].get("group") or "?"
        cat_by_group.setdefault(g, Counter())[x["category"]] += 1
    out["packs"]["B"] = {"reviewer_b_category_counts": dict(Counter(x["category"] for x in vb)), "reviewer_b_concern_counts": dict(Counter(x["concern"] for x in vb)),
                         "reviewer_b_category_by_reviewer_a_group": {g: dict(c) for g, c in cat_by_group.items()},
                         "alert": _binary_block("C2 高置信告警 vs 复核员 B 值得关注/明显恶意", rows_b),
                         "ordinal": {"n": len(ordp), "exact_agreement": round(sum(1 for a, b in ordp if a == b) / len(ordp), 4) if ordp else None,
                                     "kappa_unweighted": cohen_kappa(ordp)[0], "kappa_linear_weighted": weighted_kappa(ordp),
                                     "matrix_reviewer_a_rows_reviewer_b_cols": [[sum(1 for a, b in ordp if a == i and b == j) for j in range(3)] for i in range(3)],
                                     "note": "复核员 A 置信度 低/中/高 对 复核员 B 关注程度（无、低→0，中→1，高→2）"}}
    # ---- Pack C
    vc = answers["pack_c"]
    qs = {"c3_docs": ("c3_docs_declare_telemetry", lambda k: k["reviewer_a_c3"]["doc_claim"] == "declares"),
          "c3_code": ("c3_code_telemetry_evidence", lambda k: bool(k["reviewer_a_c3"]["code_evidence"])),
          "c4_privacy": ("c4_privacy_statement", lambda k: bool(k["reviewer_a_c4"]["has_privacy_statement"]))}
    pc = {}
    for q, (field, fn) in qs.items():
        pc[q] = _binary_block(f"{field}：复核员 A 检测器 vs 复核员 B", [(x["item_id"], fn(kc[x["item_id"]]), _yn(x.get(field))) for x in vc])
    man_t = [(x["item_id"], kc[x["item_id"]]["p5b_manual_telemetry_label"] == "declared", _yn(x.get("c3_docs_declare_telemetry")))
             for x in vc if kc[x["item_id"]].get("p5b_manual_telemetry_label") in ("declared", "absent")]
    man_p = [(x["item_id"], bool(kc[x["item_id"]].get("p5b_manual_privacy_label")), _yn(x.get("c4_privacy_statement"))) for x in vc if "p5b_manual_privacy_label" in kc[x["item_id"]]]
    pc["c3_docs_vs_p5b_manual"] = _binary_block("复核员 A P5b 人工文档标签（遥测声明）vs 复核员 B（人与人）", man_t)
    pc["c4_vs_p5b_manual"] = _binary_block("复核员 A P5b 人工隐私标签 vs 复核员 B（人与人）", man_p)
    pc["reviewer_b_value_counts"] = {f: dict(Counter(x.get(f) for x in vc)) for f in ("c3_docs_declare_telemetry", "c3_code_telemetry_evidence", "c4_privacy_statement")}
    out["packs"]["C"] = pc
    return out


def _fmt_block(b):
    k = "无定义（只有一类）" if b["kappa"] is None else b["kappa"]
    ci = b["agreement_ci95"]
    return (f"| {b['name']} | {b['n_items']} | {b['n_compared']} | {b['n_unsure']} | {b['agree']}/{b['n_compared']} = {b['agreement']} {ci} | {k} | "
            f"{b['confusion']['L+V+']}/{b['confusion']['L+V-']}/{b['confusion']['L-V+']}/{b['confusion']['L-V-']} | {', '.join(b['disagreements']) or '—'} |")


def to_markdown(res):
    L = ["| 对照 | 条目 | 参与比较 | 复核员 B 无法判断 | 一致率（95% CI） | Cohen's κ | A+B+/A+B-/A-B+/A-B- | 分歧条目 |", "|---|---|---|---|---|---|---|---|"]
    A, B, C = res["packs"]["A"], res["packs"]["B"], res["packs"]["C"]
    for b in (A["main"], A["strict"], A["eligible_upstream_subset"], B["alert"], C["c3_docs"], C["c3_code"], C["c4_privacy"], C["c3_docs_vs_p5b_manual"], C["c4_vs_p5b_manual"]):
        L.append(_fmt_block(b))
    o = B["ordinal"]
    L += ["", f"- Pack A：复核员 B 关系分布 {json.dumps(A['reviewer_b_relationship_counts'], ensure_ascii=False)}；按 复核员 B 关系分组的 复核员 A「相似」计数 {json.dumps(A['reviewer_a_similar_by_reviewer_b_relationship'], ensure_ascii=False)}",
          f"- Pack B：复核员 B 类别分布 {json.dumps(B['reviewer_b_category_counts'], ensure_ascii=False)}；按 复核员 A 分组 {json.dumps(B['reviewer_b_category_by_reviewer_a_group'], ensure_ascii=False)}",
          f"- Pack B 有序对照（{o['note']}）：n={o['n']}，完全一致 {o['exact_agreement']}，κ={o['kappa_unweighted']}，线性加权 κ={o['kappa_linear_weighted']}，矩阵（行=复核员 A 低/中/高，列=复核员 B）{o['matrix_reviewer_a_rows_reviewer_b_cols']}",
          f"- Pack C：复核员 B 取值分布 {json.dumps(C['reviewer_b_value_counts'], ensure_ascii=False)}"]
    return "\n".join(L) + "\n"


def main_score(answers_path, key_path, out_path=None):
    with open(answers_path, encoding="utf-8") as f:
        answers = json.load(f)
    with open(key_path, encoding="utf-8") as f:
        key = json.load(f)
    res = score(answers, key)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
        with open(out_path.rsplit(".", 1)[0] + ".md", "w", encoding="utf-8") as f:
            f.write(to_markdown(res))
    return res
