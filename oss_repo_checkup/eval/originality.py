"""A1/A2 评估：合成改名/重传/混合拷贝集（用本地已有的公开仓库浅克隆，只读文本、不执行）、负例对、历史特征合成集、竞品召回集。

标注集里只存相似度分数、计数与伪名 id：不含任何源码、仓库名或文件路径。
"""
import json
import os
import random
import re
import sys
from datetime import UTC, datetime

from .. import originality as O
from . import dataset as DS
from .detectors import register


@register("code_similarity", O.DEFAULT_PARAMS, "A1 代码指纹相似度（winnowing 包含度）：改名/重排/删注释/标识符重命名/子集拷贝 vs 独立实现")
def code_similarity(case, params):
    cmp = {k: case.data[k] for k in ("shared", "contain_ab", "contain_ba")}
    return {"flag": O.similar(cmp, params), "score": float(max(cmp["contain_ab"], cmp["contain_ba"]))}


@register("history_flags", O.DEFAULT_PARAMS, "A1 历史特征：压缩成单提交 / 导入式历史 / 大批相同时间戳（只说明「有此特征」，不说明动机）")
def history_flags(case, params):
    f = O.history_features(case.data["recs"], case.data["created_ts"], params)
    flags = O.history_flags(f)
    return {"flag": bool(flags), "score": float(len(flags))}


# ---------- 历史特征合成集 ----------
_T0 = 1_600_000_000


def synthetic_history(n=200, seed=20261213):
    rng = random.Random(seed)  # noqa: S311
    cases = []
    for i in range(n):
        r = rng.random()
        created = _T0 + rng.randrange(0, 5 * 365) * 86400
        m = rng.randrange(8, 120)
        if r < 0.15:
            cat, label = "squashed", True
            recs = [{"at": created + 100, "ct": created + 100, "merge": False} for _ in range(rng.choice([1, 2]))]
        elif r < 0.3:
            cat, label = "imported", True
            start = created - rng.randrange(60, 5 * 365) * 86400
            recs = [{"at": start + j * 86400 * 2, "ct": start + j * 86400 * 2, "merge": False} for j in range(m)]
        elif r < 0.45:
            cat, label = "mass-same-ts", True
            t = created + 3600
            k = int(m * rng.uniform(0.6, 0.95))
            recs = [{"at": created - rng.randrange(0, 40) * 86400, "ct": t, "merge": False} for _ in range(k)] + [{"at": created + j * 86400, "ct": created + j * 86400 + 7, "merge": False} for j in range(m - k + 1)]
        elif r < 0.55:
            cat, label = "young-normal", False
            recs = [{"at": created + j * 3600 * 5, "ct": created + j * 3600 * 5, "merge": False} for j in range(rng.randrange(3, 8))]
        else:
            cat, label = "organic", False
            lead = rng.randrange(0, 20)
            recs = [{"at": created - lead * 86400 + j * 86400 * rng.randrange(1, 3), "ct": created - lead * 86400 + j * 86400 * 2 + j, "merge": False} for j in range(m)]
        cases.append(DS.Case(f"hf-{i:04d}", label, cat, {"recs": recs, "created_ts": created}, "synthetic"))
    return cases


# ---------- 代码相似度：合成变体 + 负例对（从本地浅克隆构造） ----------
def _transform(text, ext):
    t = O.strip_comments(text, ext)
    t = re.sub(r"[A-Za-z_]\w*", lambda m: m.group(0) if m.group(0).lower() in O.KEYWORDS else "zz_" + m.group(0)[::-1], t)
    return re.sub(r"\s+", " ", t)


def _load(path, params):
    return O.load_files(path, params)


def _lang(files):
    from collections import Counter
    c = Counter(O.ext_of(p) for p, _ in files)
    fam = {".py": "py", ".rb": "py", ".sh": "py", ".pl": "py"}
    top = c.most_common(1)[0][0] if c else ""
    return fam.get(top, top)


def build_code_similarity(clones_dir, out_path, n_sources=12, seed=20261213, min_files=20, params=None, log=None):
    p = {**O.DEFAULT_PARAMS, **(params or {})}
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    rng = random.Random(seed)  # noqa: S311
    names = sorted(x for x in os.listdir(clones_dir) if x.endswith(".git"))
    rng.shuffle(names)
    srcs = []
    for nm in names:
        if len(srcs) >= n_sources:
            break
        try:
            files = _load(os.path.abspath(os.path.join(clones_dir, nm)), p)
        except (RuntimeError, ValueError, OSError):
            continue
        if len(files) >= min_files:
            srcs.append(files)
            log(f"source {len(srcs)}: {len(files)} files")
    fps = [O.fingerprint(f, p) for f in srcs]
    cases = []

    def add(cat, label, a, b, same, src="synthetic"):
        c = O.compare(a, b)
        cases.append(DS.Case(f"cs-{len(cases) + 1:03d}", label, cat, {**c, "same_lang": same}, src))

    for i, files in enumerate(srcs):
        r2 = random.Random(f"{seed}:{i}")  # noqa: S311
        other = srcs[(i + 1) % len(srcs)]
        full = [(p_, _transform(t, O.ext_of(p_))) for p_, t in files]
        add("copy-obfuscated", True, fps[i], O.fingerprint(full, p), True)
        moved = [(f"moved/{k}/{p_}", t) for k, (p_, t) in enumerate(files)]
        add("copy-moved-renamed", True, fps[i], O.fingerprint(moved, p), True)
        for frac, cat in ((0.5, "mix-half"), (0.3, "mix-third")):
            pick = r2.sample(files, max(1, int(len(files) * frac)))
            rest = r2.sample(other, min(len(other), int(len(files) * (1 - frac))))
            add(cat, True, fps[i], O.fingerprint([(p_, _transform(t, O.ext_of(p_))) for p_, t in pick] + rest, p), True)
    for i in range(len(srcs)):
        for j in range(i + 1, len(srcs)):
            same = _lang(srcs[i]) == _lang(srcs[j])
            add("neg-same-lang" if same else "neg-cross-lang", False, fps[i], fps[j], same, "public-known")
    with open(out_path, "w", encoding="utf-8") as f:
        for c in cases:
            DS.validate_case(c)
            f.write(json.dumps({"id": c.id, "label": c.label, "category": c.category, "data": c.data, "source": c.source, "note": c.note}, sort_keys=True) + "\n")
    return {"n_sources": len(srcs), "n_cases": len(cases), "generated_at": datetime.now(UTC).isoformat(timespec="seconds")}

