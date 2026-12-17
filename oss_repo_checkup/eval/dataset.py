"""标注集：Case 数据类、JSONL 加载（含个人信息守卫）、合成数据生成、数据集哈希。"""
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field

import numpy as np

SOURCES = ("synthetic", "public-known", "manual")
_FORBIDDEN_KEYS = {"login", "email", "avatar_url", "html_url", "name", "full_name", "bio", "company", "location", "blog"}
_EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,255}\.[A-Za-z]{2,63}")


@dataclass
class Case:
    id: str
    label: bool
    category: str
    data: dict
    source: str = "synthetic"
    note: str = field(default="")


def _pii_check(obj, where="data"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _FORBIDDEN_KEYS:
                raise ValueError(f"标注集不得含个人/可识别字段 {where}.{k}")
            _pii_check(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i in obj:
            _pii_check(i, where)
    elif isinstance(obj, str) and _EMAIL.search(obj):
        raise ValueError(f"标注集字符串疑似邮箱：{where}")


def validate_case(c):
    if not isinstance(c.id, str) or not c.id:
        raise ValueError("case.id 必填")
    if not isinstance(c.label, bool):
        raise ValueError(f"{c.id}: label 必须是 bool")
    if c.source not in SOURCES:
        raise ValueError(f"{c.id}: source 必须是 {SOURCES}")
    _pii_check(c.data)
    return c


def load_jsonl(path):
    cases = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
                cases.append(validate_case(Case(o["id"], o["label"], o.get("category", "default"), o["data"], o.get("source", "synthetic"), o.get("note", ""))))
            except (KeyError, ValueError, TypeError) as e:
                raise ValueError(f"{path}:{n}: {e}") from e
    return cases


def dataset_hash(cases):
    blob = json.dumps([asdict(c) for c in cases], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()  # 带算法前缀，便于识别，也避免被密钥扫描误判为高熵十六进制串


def synthetic_spikes(n=200, seed=20261213, days=120):
    """合成 star 日序列。正例=注入了人为突增（1~3 天、5~50 倍基线）；负例=纯自然波动，
    其中 organic_viral 是自然爆款（单日峰值后指数衰减）——按定义是负例，但任何只看时间曲线的检测器都会把它报出来，
    这正是需要被量化的已知局限（突增 ≠ 刷星）。"""
    rng = np.random.default_rng(seed)
    cases = []
    cats = ["injected_burst", "organic_steady", "organic_growth", "organic_viral"]
    for i in range(n):
        cat = cats[i % 4]
        base = float(rng.choice([4, 10, 30, 80, 200]))
        t = np.arange(days)
        season = 1 + 0.25 * np.sin(2 * np.pi * t / 7)
        trend = np.exp(rng.uniform(0.002, 0.012) * t) if cat == "organic_growth" else np.ones(days)
        lam = base * season * trend
        if cat == "organic_viral":
            at = int(rng.integers(30, days - 15))
            off = np.arange(days) - at
            lam = lam + np.where(off >= 0, base * rng.uniform(10, 40) * np.exp(-off / rng.uniform(1.5, 4)), 0)
        series = rng.poisson(lam).astype(int)
        label = False
        if cat == "injected_burst":
            label = True
            at = int(rng.integers(30, days - 5))
            for d in range(int(rng.integers(1, 4))):
                series[at + d] += int(base * rng.uniform(5, 50))
        cases.append(Case(f"syn-{i:04d}", label, cat, {"daily": [int(x) for x in series]}, "synthetic"))
    return cases
