"""分类指标（二分类：label=True 表示“该检测项应当报警”）。"""
import math


def confusion(rows):
    """rows: [(label, flagged)]"""
    tp = sum(1 for lab, f in rows if lab and f)
    fp = sum(1 for lab, f in rows if not lab and f)
    tn = sum(1 for lab, f in rows if not lab and not f)
    fn = sum(1 for lab, f in rows if lab and not f)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def _div(a, b):
    return round(a / b, 4) if b else None


def prf(c):
    p, r = _div(c["tp"], c["tp"] + c["fp"]), _div(c["tp"], c["tp"] + c["fn"])
    f1 = round(2 * p * r / (p + r), 4) if p and r else (0.0 if p is not None and r is not None else None)
    return {"precision": p, "recall": r, "f1": f1, "fpr": _div(c["fp"], c["fp"] + c["tn"]),
            "accuracy": _div(c["tp"] + c["tn"], sum(c.values()))}


def _ranks(x):
    """平均秩（并列取平均）。"""
    order = sorted(range(len(x)), key=lambda i: x[i])
    r = [0.0] * len(x)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and x[order[j + 1]] == x[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def spearman(x, y):
    """Spearman 秩相关（平均秩的 Pearson）。任一侧全相同返回 None。"""
    if len(x) != len(y) or len(x) < 3:
        return None
    rx, ry = _ranks(x), _ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    vx, vy = sum((a - mx) ** 2 for a in rx), sum((b - my) ** 2 for b in ry)
    if not vx or not vy:
        return None
    return sum((a - mx) * (b - my) for a, b in zip(rx, ry, strict=True)) / math.sqrt(vx * vy)


def bootstrap_spearman(x, y, n=2000, seed=20261213):
    """Spearman 的自助法 95% 区间（固定种子，可复现）。"""
    import random
    rng = random.Random(seed)
    idx = range(len(x))
    vals = []
    for _ in range(n):
        s = [rng.choice(idx) for _ in idx]
        v = spearman([x[i] for i in s], [y[i] for i in s])
        if v is not None:
            vals.append(v)
    if len(vals) < n // 2:
        return None
    vals.sort()
    return [round(vals[int(0.025 * len(vals))], 4), round(vals[int(0.975 * len(vals)) - 1], 4)]


def pair_auc(pos, neg):
    """随机取一个“更健康”与一个“更差”的样本，前者得分更高的概率（并列算一半）。"""
    if not pos or not neg:
        return None
    w = sum(1.0 if a > b else 0.5 if a == b else 0.0 for a in pos for b in neg)
    return round(w / (len(pos) * len(neg)), 4)


def wilson(k, n, z=1.96):
    """比例的 Wilson 95% 区间（小样本下比正态近似可靠）。"""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]
