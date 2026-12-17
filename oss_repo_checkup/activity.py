"""块 D：活跃与维护——纯函数（不做任何网络/磁盘访问），生产路径与评估框架共用同一套公式。

数据来源（均为官方接口/本地只读克隆）：
- git log（安全克隆的 commits-only 部分克隆，不下载文件内容）：最后一次人类提交、近 52 周活跃周、近 12 个月作者集中度（bus factor）、近 90 天活跃作者；
- GitHub API：stats/participation（52 周提交数）、contributors 计数、提交总数、releases、issue 响应抽样、已关闭 PR；
- OpenSSF Scorecard：与本模块的健康评分「并列展示、不混算」。

隐私：作者邮箱/姓名只在内存里用于去重与机器人识别，立刻变成加盐哈希；输出里只有计数与占比，没有任何个人标识。
"""
import hashlib
import math
import re
import statistics as st
from collections import Counter
from datetime import UTC, datetime

from .eval.metrics import wilson

DAY = 86400

# 评分与判定参数：公式与权重公开；改动须重跑评估并重新冻结（见 oss_repo_checkup/eval）。
DEFAULT_PARAMS = {
    "recency_full_days": 30, "recency_zero_days": 730,       # 最后一次人类提交距今：<=30 天满分，>=730 天 0 分（对数插值）
    "consistency_full_weeks": 26,                            # 近 52 周内有提交的周数 >=26 满分
    "bus_full": 3, "authors90_full": 3,                      # 近 12 个月 bus factor>=3、近 90 天活跃作者>=3 满分
    "resp_fast_days": 3, "resp_slow_days": 60, "resp_min_n": 8,   # 首次回复中位数：<=3 天满分，>=60 天 0 分；响应样本<8 不计分
    "release_full_days": 90, "release_zero_days": 1095,      # 最近 release 距今：<=90 天满分，>=1095 天 0 分
    "w_recency": 0.30, "w_consistency": 0.20, "w_breadth": 0.15, "w_response": 0.25, "w_release": 0.10,
    "min_weight_covered": 0.5,                               # 有数据的分项权重合计 <50% → 不给总分（无法判断）
    "slow_days": 120, "stale_days": 365, "abandoned_days": 730,   # 活动状态：<=120 活跃；<=365 放缓；<=730 停更；更久 疑似弃坑
}
SUBS = ("recency", "consistency", "breadth", "response", "release")

BOT_RE = re.compile(r"\[bot\]|dependabot|renovate|greenkeeper|github-actions|snyk-bot|copybara|allcontributors|semantic-release|pre-commit-ci|weblate|transifex|crowdin", re.I)
_NOREPLY_ID = re.compile(r"^(\d+)\+[^@]+@users\.noreply\.github\.com$", re.I)
_NOREPLY = re.compile(r"^([^@]+)@users\.noreply\.github\.com$", re.I)
MAINT_ASSOC = {"OWNER", "MEMBER", "COLLABORATOR"}


def _iso_z(dt):
    """ISO 8601（UTC 用 Z 结尾）。"""
    s = dt.isoformat(timespec="seconds")
    return s[:-6] + "Z" if s.endswith("+00:00") else s


def _parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# ---------------- git log ----------------
def author_key(email):
    e = (email or "").strip().lower()
    m = _NOREPLY_ID.match(e)
    if m:
        return "gh:" + m.group(1)
    m = _NOREPLY.match(e)
    return ("ghl:" + m.group(1)) if m else "e:" + e


def parse_log(raw, salt):
    """解析 git log 原始输出（字段 %at %ct %ae %an %P，\x1f 分隔，\x1e 结尾）。作者只保留加盐哈希。"""
    recs = []
    for rec in raw.decode("utf-8", "replace").split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        f = rec.split("\x1f")
        if len(f) < 5:
            continue
        try:
            at, ct = int(f[0]), int(f[1])
        except ValueError:
            continue
        key = hashlib.sha256(f"{salt}:author:{author_key(f[2])}".encode()).hexdigest()[:12]
        recs.append({"at": at, "ct": ct, "a": key, "bot": bool(BOT_RE.search(f[2]) or BOT_RE.search(f[3])), "merge": len(f[4].split()) > 1})
    return recs


def week_start(ts):
    """GitHub 统计周：周日 00:00 UTC 起。"""
    d = int(ts // DAY)
    return (d - ((d + 4) % 7)) * DAY


def weekly_counts(recs, now_ts, key="at", human_only=False, weeks=52, lag=0):
    """近 weeks 周的逐周提交数（最后一个元素＝当前周减去 lag 周；周为周日 00:00 UTC 起，作者时间/提交者时间由 key 决定）。
    lag=1 对应 GitHub stats/participation 的实测对齐方式：最后一个元素是「上一个完整周」，进行中的当前周不在其中。"""
    cur = week_start(now_ts) - lag * 7 * DAY
    out = [0] * weeks
    for r in recs:
        if human_only and r["bot"]:
            continue
        i = (cur - week_start(r[key])) // (7 * DAY)
        if 0 <= i < weeks:
            out[weeks - 1 - int(i)] += 1
    return out


def bus_factor(counts):
    tot = sum(counts)
    if not tot:
        return 0
    acc = 0
    for n, c in enumerate(sorted(counts, reverse=True), 1):
        acc += c
        if acc * 2 >= tot:
            return n
    return len(counts)


def log_aggregates(recs, now_ts, max_count=None):
    """从提交记录得到 D 的 git 侧聚合。max_count 用于识别被截断（最早的提交未读到）。"""
    human = [r for r in recs if not r["bot"]]
    out = {"n_commits_read": len(recs), "n_human": len(human), "n_bot": len(recs) - len(human)}
    out["truncated"] = bool(max_count and len(recs) >= max_count)
    oldest = min((r["at"] for r in recs), default=None)
    out["window_complete"] = (not out["truncated"]) or (oldest is not None and oldest < now_ts - 365 * DAY)
    last = max((r["ct"] for r in human), default=None)
    out["last_human_commit_age_days"] = round((now_ts - last) / DAY, 1) if last else None
    wk = weekly_counts(human, now_ts, "at")
    out["weekly_human_52"] = wk
    out["active_weeks_52"] = sum(1 for x in wk if x)
    out["commits_52w_human"] = sum(wk)
    y = [r for r in human if not r["merge"] and r["at"] >= now_ts - 365 * DAY]
    cnt = Counter(r["a"] for r in y)
    out["commits_12m"] = len(y)
    out["authors_12m"] = len(cnt)
    out["bus_factor"] = bus_factor(list(cnt.values())) if y else 0
    srt = sorted(cnt.values(), reverse=True)
    out["top1_share"] = round(srt[0] / len(y), 3) if y else None
    out["top3_share"] = round(sum(srt[:3]) / len(y), 3) if y else None
    out["authors_90d"] = len({r["a"] for r in human if not r["merge"] and r["at"] >= now_ts - 90 * DAY})
    prev = {r["a"] for r in human if not r["merge"] and now_ts - 730 * DAY <= r["at"] < now_ts - 365 * DAY}
    out["authors_prev_12m"] = len(prev)
    out["authors_12m_also_in_prev"] = len(prev & set(cnt))
    out["authors_all_time"] = len({r["a"] for r in human if not r["merge"]})
    return out


# ---------------- 统计辅助 ----------------
def median_ci(values):
    """中位数的 95% 区间（不依赖分布的次序统计量法）。n<6 返回 None。"""
    x = sorted(values)
    n = len(x)
    if n < 6:
        return None
    lo = max(1, math.floor((n - 1.96 * math.sqrt(n)) / 2))
    hi = min(n, math.ceil(1 + (n + 1.96 * math.sqrt(n)) / 2))
    return [round(x[lo - 1], 2), round(x[hi - 1], 2)]


def response_stats(sample, params=None):
    """sample: 采集器给出的 [{first_response_days, maint, ...}]；未回复的 first_response_days 为 None。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    n = len(sample or [])
    out = {"n": n}
    if not n:
        return out
    ans = [s["first_response_days"] for s in sample if s.get("first_response_days") is not None]
    out["answered"] = len(ans)
    out["unanswered_ratio"] = round(1 - len(ans) / n, 3)
    out["unanswered_ci95"] = wilson(n - len(ans), n)
    out["median_days"] = round(st.median(ans), 2) if ans else None
    out["median_ci95"] = median_ci(ans)
    out["maint_share"] = round(sum(1 for s in sample if s.get("first_response_days") is not None and s.get("maint")) / len(ans), 3) if ans else None
    out["sufficient"] = n >= p["resp_min_n"]
    return out


def release_stats(releases, now_ts):
    rel = [r for r in (releases or []) if not r.get("draft") and r.get("published_at")]
    out = {"n": len(rel)}
    if not rel:
        return out
    ts = sorted((_parse_ts(r["published_at"]).timestamp() for r in rel), reverse=True)
    out["latest_age_days"] = round((now_ts - ts[0]) / DAY, 1)
    gaps = [(a - b) / DAY for a, b in zip(ts, ts[1:], strict=False)]
    out["median_interval_days"] = round(st.median(gaps), 1) if gaps else None
    out["n_prerelease"] = sum(1 for r in rel if r.get("prerelease"))
    return out


def pr_stats(prs):
    prs = prs or []
    out = {"n": len(prs)}
    if not prs:
        return out
    merged = [x for x in prs if x.get("merged_at")]
    out["merged_ratio"] = round(len(merged) / len(prs), 3)
    d = [(_parse_ts(x["merged_at"]) - _parse_ts(x["created_at"])).total_seconds() / DAY for x in merged]
    out["median_days_to_merge"] = round(st.median(d), 2) if d else None
    out["median_ci95"] = median_ci(d)
    return out


# ---------------- git 与 API 交叉核对 ----------------
def crosscheck(recs, participation, api_commit_count, git_commit_count, now_ts, tol_rel=0.05, tol_abs=3):
    """同一批 52 周提交，用 git log 与 API(stats/participation) 各算一次。
    对齐方式（P3 修正）：实测 participation 的最后一个元素是「上一个完整周」（周日 00:00 UTC 起；进行中的当前周不计入），
    git 侧必须用同样的窗口比较；旧实现把最后一个元素当作当前周，整体错位一周，导致总数吻合而逐周相关系数很低（P2 中位 0.25，修正后见 P3 记录）。
    为避免 API 行为变化时再次静默错位，这里对 (作者时间/提交者时间) × (lag=1 上一个完整周 / lag=0 含当前周) 四种对齐都计算，
    取逐周绝对差之和最小者并在结果里写明用了哪一种（并列时优先作者时间、lag=1）。其余口径（合并提交、机器人提交都计入，只看默认分支）与 API 一致。
    注意：participation 为 GitHub 后台缓存值，可能滞后。"""
    out = {}
    allw = (participation or {}).get("all") if isinstance(participation, dict) else None
    if allw and len(allw) == 52 and recs:
        best = None
        for lag in (1, 0):
            for key in ("at", "ct"):
                g = weekly_counts(recs, now_ts, key, lag=lag)
                tot_g, tot_a = sum(g), sum(allw)
                delta = tot_g - tot_a
                l1 = sum(abs(x - y) for x, y in zip(g, allw, strict=True))
                row = {"time_field": "作者时间" if key == "at" else "提交者时间", "window": "上一个完整周为末位" if lag == 1 else "含当前周", "lag_weeks": lag,
                       "git_52w": tot_g, "api_52w": tot_a, "delta": delta, "within_tolerance": abs(delta) <= max(tol_abs, tol_rel * max(tot_a, 1)),
                       "weeks_exact_equal": sum(1 for x, y in zip(g, allw, strict=True) if x == y), "abs_diff_sum": l1, "corr": _pearson(g, allw)}
                if best is None or l1 < best["abs_diff_sum"]:
                    best = row
        out["weekly_52"] = best
    if api_commit_count is not None and git_commit_count is not None:
        d = git_commit_count - api_commit_count
        out["total_commits"] = {"git": git_commit_count, "api": api_commit_count, "delta": d,
                                "within_tolerance": abs(d) <= max(2, 0.01 * max(api_commit_count, 1))}
    return out


def _pearson(a, b):
    if len(a) != len(b) or len(a) < 3:
        return None
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    va, vb = sum((x - ma) ** 2 for x in a), sum((y - mb) ** 2 for y in b)
    if not va or not vb:
        return None
    return round(sum((x - ma) * (y - mb) for x, y in zip(a, b, strict=True)) / math.sqrt(va * vb), 4)


# ---------------- 输入汇总、评分、判定 ----------------
def build_inputs(meta, api, log_agg, resp_sample, now_ts):
    """把各来源汇总成「评分输入」：评估框架只存这个（全部是聚合数，无个人信息），之后可以用任意参数重新计分。"""
    api = api or {}
    inp = {"archived": bool(meta.get("archived")), "owner_type": meta.get("owner_type"), "has_issues": meta.get("has_issues")}
    part = api.get("participation") if isinstance(api.get("participation"), dict) else None
    allw = part.get("all") if part else None
    if log_agg:
        inp["git_available"] = True
        inp["age_days"] = log_agg["last_human_commit_age_days"]
        inp["age_source"] = "git"
        inp["active_weeks_52"] = log_agg["active_weeks_52"]
        inp["commits_52w"] = log_agg["commits_52w_human"]
        if log_agg["window_complete"]:
            for k in ("bus_factor", "top1_share", "top3_share", "authors_90d", "authors_12m", "commits_12m", "authors_prev_12m", "authors_12m_also_in_prev"):
                inp[k] = log_agg[k]
        inp["truncated"] = log_agg["truncated"]
        inp["authors_all_time"] = log_agg["authors_all_time"]
    else:
        inp["git_available"] = False
        pushed = meta.get("pushed_at")
        pushed_age = round((now_ts - _parse_ts(pushed).timestamp()) / DAY, 1) if pushed else None
        if allw:
            inp["active_weeks_52"] = sum(1 for x in allw if x)
            inp["commits_52w"] = sum(allw)
            nz = [i for i, x in enumerate(allw) if x]
            if nz:
                inp["age_days"] = round((51 - nz[-1]) * 7 + 3.5, 1)
                inp["age_source"] = "participation(±7天，含机器人提交)"
            else:
                inp["age_days"] = max(364, pushed_age or 0)
                inp["age_source"] = "participation(近52周无提交，下界)"
        elif pushed_age is not None:
            inp["age_days"] = pushed_age
            inp["age_source"] = "pushed_at(含机器人/任意分支推送，仅供参考)"
    rs = response_stats(resp_sample)
    inp["resp_n"] = rs.get("n", 0)
    if rs.get("n"):
        inp["resp_unanswered"] = rs["unanswered_ratio"]
        inp["resp_median_days"] = rs["median_days"]
        inp["resp_answered"] = rs["answered"]
    rl = release_stats(api.get("releases"), now_ts)
    inp["release_n"] = rl["n"]
    inp["release_latest_age_days"] = rl.get("latest_age_days")
    inp["release_median_interval_days"] = rl.get("median_interval_days")
    inp["contributors_api"] = api.get("contributors_count")
    return inp


def _lerp_log(x, full, zero):
    if x <= full:
        return 100.0
    if x >= zero:
        return 0.0
    return 100.0 * (1 - math.log(x / full) / math.log(zero / full))


def _lin(x, best, worst):
    if x <= best:
        return 1.0
    if x >= worst:
        return 0.0
    return (worst - x) / (worst - best)


def subscores(inp, p):
    s = dict.fromkeys(SUBS)
    why = {}
    if inp.get("age_days") is not None:
        s["recency"] = _lerp_log(inp["age_days"], p["recency_full_days"], p["recency_zero_days"])
    else:
        why["recency"] = "无法确定最后一次提交时间"
    if inp.get("active_weeks_52") is not None:
        s["consistency"] = 100.0 * min(1.0, inp["active_weeks_52"] / p["consistency_full_weeks"])
    else:
        why["consistency"] = "无 52 周提交分布"
    if inp.get("bus_factor") is not None:
        s["breadth"] = 100.0 * (0.5 * min(1.0, inp["bus_factor"] / p["bus_full"]) + 0.5 * min(1.0, (inp.get("authors_90d") or 0) / p["authors90_full"]))
    else:
        why["breadth"] = "无 git 提交历史（未克隆/超限/截断），无法计算作者集中度"
    if inp.get("has_issues") is False:
        why["response"] = "仓库关闭了 issue 功能"
    elif (inp.get("resp_n") or 0) < p["resp_min_n"]:
        why["response"] = f"响应样本不足（{inp.get('resp_n') or 0} < {p['resp_min_n']}）"
    else:
        t = 0.0 if inp.get("resp_median_days") is None else _lin(inp["resp_median_days"], p["resp_fast_days"], p["resp_slow_days"])
        s["response"] = 100.0 * (0.6 * (1 - inp["resp_unanswered"]) + 0.4 * t)
    if not inp.get("release_n"):
        why["release"] = "没有 release（不扣分，不计入）"
    else:
        s["release"] = _lerp_log(inp["release_latest_age_days"], p["release_full_days"], p["release_zero_days"])
    return s, why


def score_and_verdict(inp, params=None):
    """返回 {subscores, total, covered_weight, level, ...}。level 只看活动信号（不看 archived），archived 单独给。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    s, why = subscores(inp, p)
    w = {k: p["w_" + k] for k in SUBS}
    cov = sum(w[k] for k in SUBS if s[k] is not None)
    tot = round(sum(w[k] * s[k] for k in SUBS if s[k] is not None) / cov, 1) if cov >= p["min_weight_covered"] and cov > 0 else None
    age = inp.get("age_days")
    if age is None:
        level = "unknown"
    elif age <= p["slow_days"]:
        level = "active"
    elif age <= p["stale_days"]:
        level = "slowing"
    elif age <= p["abandoned_days"]:
        level = "stalled"
    else:
        level = "abandoned"
    return {"subscores": {k: (round(v, 1) if v is not None else None) for k, v in s.items()}, "not_scored": why, "weights": w,
            "covered_weight": round(cov, 2), "total": tot, "level": level, "stale_flag": level in ("stalled", "abandoned"),
            "archived": bool(inp.get("archived"))}


LEVEL_TEXT = {"active": "活跃", "slowing": "放缓", "stalled": "停更", "abandoned": "疑似弃坑", "unknown": "无法判断"}

# ---------------- P7 v2：维护者声明（停更但未归档的补强） ----------------
# P2 的缺口：活动判定只看最后一次人类提交距今，维护者在 README/简介里明确声明「已弃用/不再维护/维护模式」但仍有零星提交、又没有归档的项目
# 会被判为「活跃/放缓」（P2 标注集里 6/6 个 stalled_notice 均如此）。v2 把维护者自己的声明作为独立证据，与活动判定并列给出，不改健康分。
NOTICE_PARAMS = {"notice_head_chars": 3000, "notice_version": "p7-v3"}  # p7-v3：unmaintained / no longer maintained 要求本项目为主语
_SUBJ = r"(?:this (?:project|repo|repository|library|package|module|tool|plugin|extension|sdk|gem|crate|action|app|fork|codebase|software)|\bit|{name})"
_DEPR_CORE = r"(?:deprecated|unmaintained|abandoned|discontinued|archived|end[- ]of[- ]life|no longer (?:being )?(?:maintained|supported|developed|updated))"
NOTICE_DEPRECATED_RX = (
    r"{subj}\s+(?:is|has been|was|are)\s+(?:now\s+|officially\s+|fully\s+|effectively\s+)?" + _DEPR_CORE + r"\b"
    r"|(?<!which is )(?<!which are )(?<!that is )(?<!who is )\bno longer (?!actively\b)(?:being )?(?:maintained|developed)\b"
    r"|(?<!which )(?<!that )\b(?:not|isn't|is not)\s+(?:being\s+)?maintained\s+(?:anymore|any longer)\b"
    # p7-v3：裸词 unmaintained 必须以本项目为主语——出现在行首横幅/状态字段，或句子主语是本项目（上面的 {subj} 分支）；
    # 「replaces the unmaintained X」「fork of unmaintained Y」这类描述别人的写法不算
    r"|^(?:[#>*_\s]|\[!\w+\]|⚠️|:warning:){0,8}(?:\*\*)?unmaintained\b(?!\s+(?:dependenc|upstream|librar(?:y|ies) (?:it|we)))"
    r"|\b(?:project |maintenance )?status\s*[:：]\s*(?:\*\*|_)?unmaintained\b"
    r"|^(?:[#>*_\s]|\[!\w+\]|⚠️|:warning:){0,8}(?:deprecated|deprecation notice)\b(?!\s+(?:api|apis|method|methods|option|options|function|functions|feature|features|flag|flags)\b)")
NOTICE_MAINT_RX = re.compile(
    r"\bmaintenance[- ]mode\b|\bmaintenance[- ]only\b|\bin maintenance\b|\blegacy (?:project|status|mode)\b"
    r"|\bno longer (?:being )?actively (?:maintained|developed)\b|\bno longer (?:in|under) active development\b|\bnot (?:being )?actively (?:developed|maintained)\b"
    r"|\bonly (?:critical |security )?(?:bug ?fixes|security (?:fixes|patches|updates))\b|\b(?:will|do|does) not (?:be )?(?:accept|add)(?:ing)? (?:any )?new features\b|\bno new features\b", re.I | re.M)
_CODE_FENCE_RX = re.compile(r"\x60\x60\x60.*?\x60\x60\x60|<pre>.*?</pre>", re.S | re.I)
_HTML_TAG_RX = re.compile(r"<[^>\n]{1,300}>")


def _notice_text(text, n):
    t = _CODE_FENCE_RX.sub(" ", (text or "")[: n * 2])
    return _HTML_TAG_RX.sub(" ", t)[:n]


def maintainer_notice(readme, description=None, name=None, params=None):
    """维护者在 README 开头（前 notice_head_chars 字符，去掉代码块与 HTML 标签）或仓库简介里的状态声明。
    返回 {"kind": "deprecated"|"maintenance", "source": "readme"|"description", "phrase": 命中短语} 或 None。弃用声明优先。"""
    p = {**NOTICE_PARAMS, **(params or {})}
    nm = re.escape(name) if name else r"(?!x)x"
    depr = re.compile(NOTICE_DEPRECATED_RX.replace("{subj}", _SUBJ.replace("{name}", nm)), re.I | re.M)
    for src, txt in (("description", description or ""), ("readme", _notice_text(readme, p["notice_head_chars"]))):
        m = depr.search(txt)
        if m:
            return {"kind": "deprecated", "source": src, "phrase": re.sub(r"\s+", " ", m.group(0)).strip()[:60]}
    for src, txt in (("description", description or ""), ("readme", _notice_text(readme, p["notice_head_chars"]))):
        m = NOTICE_MAINT_RX.search(txt)
        if m:
            return {"kind": "maintenance", "source": src, "phrase": re.sub(r"\s+", " ", m.group(0)).strip()[:60]}
    return None


STATUS_TEXT = {"archived": "已归档", "declared_deprecated": "维护者声明已弃用/不再维护", "declared_maintenance": "维护者声明维护模式（仅修复、不加新功能）"}


def maintenance_status(res, notice):
    """v2 综合维护状态：archived > 维护者弃用声明 > 维护模式声明 > 活动判定。flag = 应提示「停更/弃坑/维护模式」。不改健康分。"""
    if res.get("archived"):
        st_ = "archived"
    elif notice and notice["kind"] == "deprecated":
        st_ = "declared_deprecated"
    elif notice:
        st_ = "declared_maintenance"
    else:
        st_ = res["level"]
    return {"status": st_, "flag": st_ in ("archived", "declared_deprecated", "declared_maintenance", "stalled", "abandoned"),
            "activity_level": res["level"], "notice": notice, "version": NOTICE_PARAMS["notice_version"]}


def compute_activity(meta, api, recs, resp_sample, now_ts, git_commit_count=None, max_count=None, params=None, readme=None):
    """生产路径入口：返回写入 metrics['activity'] 的字典（不含原始记录）。readme：目标 README 文本（P7 v2 维护者声明；None 时只看简介）。"""
    agg = log_aggregates(recs, now_ts, max_count) if recs else None
    inp = build_inputs(meta, api, agg, resp_sample, now_ts)
    res = score_and_verdict(inp, params)
    out = {"inputs": inp, "result": res, "git": ({k: v for k, v in agg.items()} if agg else None),
           "response": response_stats(resp_sample, params), "release": release_stats((api or {}).get("releases"), now_ts),
           "pulls": pr_stats((api or {}).get("recent_closed_pulls")), "params": {**DEFAULT_PARAMS, **(params or {})},
           "generated_at": _iso_z(datetime.fromtimestamp(now_ts, UTC))}
    out["maintenance"] = maintenance_status(res, maintainer_notice(readme, meta.get("description"), meta.get("name")))
    out["crosscheck"] = crosscheck(recs, (api or {}).get("participation"), (api or {}).get("commits_count"), git_commit_count, now_ts) if recs else {}
    return out
