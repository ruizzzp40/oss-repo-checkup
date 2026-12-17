"""块 D 评估：检测器注册（健康分排序 + 停更判定）与标注集构建（实时采集 → 只保存聚合特征，之后离线可复现）。

标注集 activity-v1.jsonl 的每一行 = 一个公开仓库：类别标签（healthy/stalled/abandoned）+ 标签来源与理由 + 采集时的聚合特征（activity.inputs）。
不含任何个人信息：只有组织名下的仓库名、计数、天数、占比。
"""
import json
import os
import re
import sys
from datetime import UTC, datetime
from functools import partial

from .. import activity as ACT
from .detectors import register

ORD = {"healthy": 2, "stalled": 1, "abandoned": 0}
ABANDON_RE = re.compile(r"\b(?:no longer (?:be )?(?:maintained|supported|developed|actively developed)|\bunmaintained\b|\bdeprecated\b|end[- ]of[- ]life|sunset)\b", re.I)
MAINT_RE = re.compile(r"\b(?:maintenance[- ]mode|maintenance[- ]only|in maintenance|legacy (?:project|status)|no longer in active development|not (?:being )?actively developed|"
                      r"only (?:critical|security)|security (?:fixes|patches) only|project status|stopped (?:being )?(?:active|maintained)|LTS)\b", re.I)


# ---------------- 检测器 ----------------
def _crosscheck_summary(cases, params):
    w = [c.data["crosscheck"]["weekly_52"] for c in cases if (c.data.get("crosscheck") or {}).get("weekly_52")]
    t = [c.data["crosscheck"]["total_commits"] for c in cases if (c.data.get("crosscheck") or {}).get("total_commits")]
    out = {"weekly_52": {"n": len(w), "within_tolerance": sum(1 for x in w if x["within_tolerance"]), "median_abs_delta": _med([abs(x["delta"]) for x in w]),
                         "median_corr": _med([x["corr"] for x in w if x["corr"] is not None])},
           "total_commits": {"n": len(t), "within_tolerance": sum(1 for x in t if x["within_tolerance"]), "median_abs_delta": _med([abs(x["delta"]) for x in t])}}
    L = ["\n## git log 与 API 交叉核对\n",
         f"- 近 52 周提交数（git vs stats/participation）：{out['weekly_52']['within_tolerance']}/{out['weekly_52']['n']} 个仓库在容差内（±max(3, 5%)）；差值绝对值中位 {out['weekly_52']['median_abs_delta']}；周序列相关系数中位 {out['weekly_52']['median_corr']}",
         f"- 默认分支总提交数（git rev-list vs API 分页）：{out['total_commits']['within_tolerance']}/{out['total_commits']['n']} 个仓库在容差内（±max(2, 1%)）；差值绝对值中位 {out['total_commits']['median_abs_delta']}",
         "- 不一致的主要来源：participation 是 GitHub 后台缓存值可能滞后；采集的两个时刻不同（克隆在先、API 在后，期间有新提交）；git 侧含合并提交与机器人提交（API 亦含）。"]
    # 类别构成
    cats = {}
    for c in cases:
        cats[c.category] = cats.get(c.category, 0) + 1
    L.append(f"- 标注集构成：{cats}")
    out["md_lines"] = L
    return out


def _med(v):
    v = sorted(v)
    return round(v[len(v) // 2], 2) if v else None


@register("activity_health", {k: v for k, v in ACT.DEFAULT_PARAMS.items()},
          "D 块：活动判定（最后人类提交距今>365 天 → 停更/弃坑）与健康评分排序；输入是 activity.inputs 聚合特征", summary=_crosscheck_summary)
def activity_health(case, params):
    res = ACT.score_and_verdict(case.data["inputs"], params)
    return {"flag": bool(res["stale_flag"]), "score": res["total"] if res["total"] is not None else 0.0, "scored": res["total"] is not None}


# ---------------- 标注集构建（实时采集） ----------------
def _quote(text, rx, width=70):
    m = rx.search(text or "")
    if not m:
        return None
    a, b = max(0, m.start() - width), min(len(text), m.end() + width)
    q = re.sub(r"\s+", " ", text[a:b])
    q = re.sub(r"\S*@\S*", "", q)          # 不留任何类似邮箱/提及的字符串
    return q.strip()


def consistency(cand, meta, readme):
    """按固定规则核对预期类别（只看 archived 标记与 README 顶部声明，不看任何活动数据）。
    返回 (类别, 分类, 来源说明, 引文) 或 (None, None, 原因, None) 表示剔除。"""
    head = (readme or "")[:3000]
    exp = cand["expected"]
    if meta.get("owner_type") != "Organization":
        return None, None, f"所有者类型 {meta.get('owner_type')}，不是组织，按规则剔除（避免个人账号）", None
    if meta.get("archived"):
        return "abandoned", "abandoned_archived", "GitHub 仓库 archived=true（API 字段，采集时读取；维护者明确设为只读）", None
    if exp == "abandoned":
        q = _quote(head, ABANDON_RE)
        if q:
            return "abandoned", "abandoned_notice", "README 顶部有弃用/不再维护声明（未归档）", q
        return None, None, "预期弃坑，但未归档且 README 顶部无弃用声明——证据不足，剔除", None
    if exp == "stalled":
        q = _quote(head, MAINT_RE)
        if q:
            return "stalled", "stalled_notice", "README 顶部有维护模式/停止积极开发声明（未归档）", q
        return None, None, "预期停更，但 README 顶部无维护模式声明——证据不足，剔除", None
    q = _quote(readme[:1500] if readme else "", ABANDON_RE) or _quote(readme[:1500] if readme else "", MAINT_RE)
    if q:
        return None, None, f"预期健康，但 README 顶部出现维护/弃用类措辞，按规则剔除：{q}", None
    return "healthy", "healthy", "未归档；README 顶部无弃用/维护模式声明；" + cand["why"], None


def build(candidates_path, out_path, excluded_path, cache, limit=None, log=None):
    from ..cli import LOG_MAX, PLANS
    from ..client import Client
    from ..collect import Collector
    from ..gitclone import commit_count, git_log_raw, safe_clone
    from ..util import Pseudo
    log = log or (lambda *a: print(*a, file=sys.stderr, flush=True))
    cands = json.load(open(candidates_path, encoding="utf-8"))["candidates"][: limit or None]
    done = {}
    if os.path.exists(out_path):
        done = {json.loads(ln)["data"]["repo"]: ln for ln in open(out_path, encoding="utf-8") if ln.strip()}
    excl = json.load(open(excluded_path, encoding="utf-8")) if os.path.exists(excluded_path) else {}
    token = os.environ.get("GITHUB_TOKEN")
    c = Client(cache, token=token.strip() if token else None, log=log)
    c.refresh_rate()
    pseudo = Pseudo(cache)
    clones = {"n": 0, "bytes": 0, "seconds": 0.0}
    for k, cand in enumerate(cands, 1):
        repo = cand["repo"]
        if repo in done or repo in excl:
            continue
        o, r = repo.split("/")
        log(f"[{k}/{len(cands)}] {repo}")
        col = Collector(c, o, r, PLANS["standard"], log=log)
        try:
            meta = col.meta()
        except RuntimeError as e:
            excl[repo] = f"元数据不可用：{e}"
            continue
        readme = col._safe("README", partial(col.readme, col.base))
        cls, cat, src, quote = consistency(cand, meta, readme)
        if cls is None:
            excl[repo] = src
            json.dump(excl, open(excluded_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
            continue
        now = datetime.now(UTC)
        api = col.health(search=False, external=False)
        resp = col.response_sample(now, meta=meta)
        res = safe_clone(o, r, cache, filter="tree:0", max_age_s=86400)
        recs = gcount = None
        if res.usable:
            for attempt in (1, 2):
                try:
                    recs = ACT.parse_log(git_log_raw(res.path, max_count=LOG_MAX), pseudo.salt)
                    gcount = commit_count(res.path)
                    break
                except (RuntimeError, ValueError) as e:
                    recs = None
                    col.notes.append(f"git 读取失败（第 {attempt} 次）：{e}")
                    log(f"git 读取失败（第 {attempt} 次）：{e}")
            clones["n"] += 1
            clones["bytes"] += res.size_bytes or 0
            clones["seconds"] += res.seconds
        act = ACT.compute_activity(meta, api, recs, resp, now.timestamp(), gcount, LOG_MAX)
        data = {"repo": repo, "class": cls, "ordinal": ORD[cls], "label_source": src, "label_rationale": cand["why"], "label_notice_url": cand.get("notice_url"),
                "label_quote": quote, "label_date": now.strftime("%Y-%m-%d"), "collected_at": act["generated_at"], "inputs": act["inputs"], "crosscheck": act["crosscheck"],
                "clone": {"status": res.status, "size_bytes": res.size_bytes, "seconds": round(res.seconds, 1), "reason": res.reason}, "notes": col.notes}
        if cls == "stalled":
            data["exclude_binary"] = True  # 维护模式项目既不是明确的停更也不是健康：只进排序评估，不进二分类混淆矩阵
        case = {"id": f"act-{k:03d}", "label": cls == "abandoned", "category": cat, "data": data, "source": "public-known", "note": ""}
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(case, ensure_ascii=False, sort_keys=True) + "\n")
        json.dump(excl, open(excluded_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    usage = c.finish()
    summary = {"api_stats": c.stats, "endpoints": c.endpoints, "core_non304_requests": usage.get("core_non304_requests"), "rate_limit_endpoint": usage.get("rate_limit_endpoint"), "clones": clones}
    json.dump(excl, open(excluded_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return summary
