"""生成 A4 标注集候选清单（私有文件，gitignored）。选择规则在采集 star 时间线之前冻结，见 eval/datasets/popularity-README.md。

本脚本不含任何真实项目名或对具体项目的判断：人工挑选的种子仓库（对照组、难负例、公开报道过的疑似刷量项目）
只从 --input 指定的私有 JSON 文件读取（默认路径在 .gitignore 里，不随公开仓库发布）。格式：

    {"boosted-documented": [{"repo": "owner/name", "source_ref": "公开来源说明"}],
     "organic-control":    [{"repo": "owner/name"}],
     "organic-viral":      [{"repo": "owner/name"}]}

只做存在性/计数检查（GET /repos、1~4 次 Search），不读 star 时间线。令牌只从环境变量 GITHUB_TOKEN 读取。
"""
import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from oss_repo_checkup.client import Client  # noqa: E402
from oss_repo_checkup.collect import Collector, s_search_repos  # noqa: E402

SEED = 20261213
SEARCH_LANGS = ["python", "go", "typescript", "rust"]
MIN_STARS_NOW = 300
TIERS = {  # tier -> (label, 默认来源说明)
    "boosted-documented": (True, "公开报道过的疑似刷量项目（来源见私有输入文件）"),
    "organic-control": (False, "公认自然增长的主流项目（人工挑选）"),
    "organic-viral": (False, "公认的自然爆款（短期内大量真实 star；难负例）"),
}


def load_seeds(path):
    """读取私有种子文件；文件缺失时给出明确提示（不回退到任何内置名单）。"""
    if not os.path.exists(path):
        raise SystemExit(f"找不到私有种子文件 {path}：请用 --input 指定（格式见脚本说明；该文件不随公开仓库发布）")
    data = json.load(open(path, encoding="utf-8"))
    rows = []
    for tier, (label, default_src) in TIERS.items():
        for it in data.get(tier, []):
            rows.append((it["repo"], tier, label, it.get("source_ref") or default_src))
    return rows


def main(out, gist_rows, seeds, cache="cache-p4"):
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=lambda *a: print(*a, file=sys.stderr, flush=True))
    c.refresh_rate()
    rng = random.Random(SEED)  # noqa: S311  抽样可复现，非安全用途
    gist = json.load(open(gist_rows, encoding="utf-8"))
    raw = [(r["name"], "boosted-suspected", True, f"第三方研究启发式名单（低活跃账号 star 占比 {r['p']:.2f}，2025-01 数据；弱标签）：{gist['source']}") for r in gist["rows"]]
    raw += load_seeds(seeds)
    for lang in SEARCH_LANGS:
        q = f"stars:600..3000 language:{lang} created:2019-01-01..2023-12-31 pushed:>2026-06-01 archived:false fork:false"
        r = c.get("/search/repositories", params={"q": q, "sort": "stars", "order": "desc", "per_page": 100}, sanitize=s_search_repos)
        items = (r.body or {}).get("items", []) if r.status == 200 else []
        picks = rng.sample(items, min(4, len(items)))
        for it in picks:
            # search 结果不含 owner 登录名（已脱敏）→ 用 id 反查
            rr = c.get(f"/repositories/{it['id']}", sanitize=lambda b: {"full_name": b.get("full_name")})
            if rr.status == 200:
                raw.append((rr.body["full_name"], "organic-sampled", False, f"按固定规则抽样（{lang}，2019–2023 创建、600–3000 star、近期有推送；推定自然，可能含未知刷量）：seed={SEED}"))
    cands, excluded = [], {}
    seen = set()
    for name, tier, label, src in raw:
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        o, r = name.split("/")
        col = Collector(c, o, r, {}, log=lambda *a: None)
        try:
            m = col.meta()
        except RuntimeError as e:
            excluded[name] = f"{e}"
            continue
        if m["stargazers_count"] < (MIN_STARS_NOW if label else 500):
            excluded[name] = f"当前 star 仅 {m['stargazers_count']}"
            continue
        cands.append({"repo": m.get("full_name") or name, "tier": tier, "label": label, "source_ref": src, "stars_now": m["stargazers_count"]})
    rng.shuffle(cands)
    per = {}
    for i, cd in enumerate(cands, 1):
        cd["id"] = f"pop-{i:03d}"
        k = per.get(cd["tier"], 0)
        per[cd["tier"]] = k + 1
        cd["split"] = "dev" if k % 2 == 0 else "heldout"
    json.dump({"seed": SEED, "candidates": cands, "excluded": excluded}, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps({"n": len(cands), "by_tier": per, "n_excluded": len(excluded), "stats": c.stats}, ensure_ascii=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="生成 A4 标注集候选清单（输入与输出都是 gitignored 私有文件）")
    ap.add_argument("--input", default="eval/datasets/popularity-seeds.private.json", help="私有种子文件（人工挑选的仓库与来源说明）")
    ap.add_argument("--gist-rows", default="eval/datasets/popularity-gist-rows.private.json", help="第三方研究名单的私有副本")
    ap.add_argument("--out", default="eval/datasets/popularity-candidates-v1.private.json")
    a = ap.parse_args()
    main(a.out, a.gist_rows, a.input)
