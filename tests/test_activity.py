import json
import math
from datetime import UTC, datetime

import pytest

from oss_repo_checkup import activity as A

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=UTC).timestamp()  # 周日
DAY = 86400


def rec(days_ago, a="a", bot=False, merge=False):
    t = int(NOW - days_ago * DAY)
    return {"at": t, "ct": t, "a": a, "bot": bot, "merge": merge}


def test_parse_log_hashes_authors_and_drops_identity():
    raw = ("1700000000\x1f1700000001\x1f111+alice@users.noreply.github.com\x1fAlice A\x1f" + "p1\x1e\n"
           "1700000100\x1f1700000100\x1f111+alice-renamed@users.noreply.github.com\x1fAlice B\x1fp1 p2\x1e\n"
           "1700000200\x1f1700000200\x1f49699333+dependabot[bot]@users.noreply.github.com\x1fdependabot[bot]\x1fp3\x1e\n"
           "bad record\x1e\n"
           "1700000300\x1f1700000300\x1fcarol@example.invalid\x1fCarol\x1f\x1e")
    r = A.parse_log(raw.encode(), "salt")
    assert len(r) == 4
    assert r[0]["a"] == r[1]["a"]  # 同一 GitHub 数字 id（改过用户名）算同一个人
    assert r[1]["merge"] and not r[0]["merge"] and r[2]["bot"] and not r[0]["bot"]
    assert r[0]["a"] != A.parse_log(raw.encode(), "other-salt")[0]["a"]
    dumped = json.dumps(r)
    assert "alice" not in dumped.lower() and "carol" not in dumped.lower() and "@" not in dumped


def test_week_start_and_buckets_use_sunday_utc_weeks():
    ws = A.week_start(NOW)
    assert datetime.fromtimestamp(ws, UTC) == datetime(2026, 12, 13, tzinfo=UTC)
    recs = [rec(0), rec(1), rec(8), rec(50 * 7 + 3), rec(52 * 7 + 20), rec(0, bot=True)]
    w = A.weekly_counts(recs, NOW, "at", human_only=True)
    assert len(w) == 52 and w[51] == 1 and w[50] == 1 and w[49] == 1 and w[0] == 1 and sum(w) == 4
    assert A.weekly_counts(recs, NOW, "at")[51] == 2  # 含机器人


def test_bus_factor():
    assert A.bus_factor([]) == 0
    assert A.bus_factor([5, 3, 2]) == 1
    assert A.bus_factor([3, 3, 3, 1]) == 2
    assert A.bus_factor([1, 1, 1, 1]) == 2


def test_log_aggregates_excludes_bots_and_merges_from_concentration():
    recs = ([rec(d, "a") for d in range(1, 11)] + [rec(d * 3, "b") for d in range(1, 7)] + [rec(40 + d, "c") for d in range(4)]
            + [rec(2, "bot1", bot=True) for _ in range(5)] + [rec(3, "a", merge=True) for _ in range(3)] + [rec(500, "old")])
    g = A.log_aggregates(recs, NOW)
    assert g["n_bot"] == 5 and g["n_human"] == len(recs) - 5
    assert g["commits_12m"] == 20 and g["authors_12m"] == 3 and g["bus_factor"] == 1
    assert g["top1_share"] == 0.5 and g["top3_share"] == 1.0
    assert g["authors_90d"] == 3 and g["authors_all_time"] == 4 and g["authors_prev_12m"] == 1 and g["authors_12m_also_in_prev"] == 0
    assert g["last_human_commit_age_days"] == pytest.approx(1.0, abs=0.01)
    assert g["window_complete"] and not g["truncated"]


def test_truncated_log_window_flag():
    recs = [rec(d, "a") for d in range(1, 50)]
    assert A.log_aggregates(recs, NOW, max_count=49)["window_complete"] is False  # 截断且最早的提交仍在 12 个月内
    old = recs + [rec(400, "a")]
    assert A.log_aggregates(old, NOW, max_count=50)["window_complete"] is True


def test_median_ci_distribution_free():
    assert A.median_ci([1, 2, 3, 4, 5]) is None
    assert A.median_ci(list(range(1, 21))) == [5, 16]


def test_response_stats():
    s = [{"first_response_days": d, "maint": d < 4} for d in (1, 2, 3, 4, 5, 6, 7)] + [{"first_response_days": None, "maint": None}] * 3
    r = A.response_stats(s)
    assert r["n"] == 10 and r["answered"] == 7 and r["unanswered_ratio"] == 0.3 and r["median_days"] == 4 and r["sufficient"]
    assert r["maint_share"] == round(3 / 7, 3) and len(r["unanswered_ci95"]) == 2
    assert not A.response_stats(s[:5])["sufficient"] and A.response_stats([]) == {"n": 0}


def test_release_and_pr_stats():
    rels = [{"published_at": "2026-12-03T12:00:00Z", "draft": False}, {"published_at": "2026-11-03T12:00:00Z"}, {"published_at": "2026-10-04T12:00:00Z", "prerelease": True},
            {"published_at": "2026-01-01T00:00:00Z", "draft": True}]
    r = A.release_stats(rels, NOW)
    assert r["n"] == 3 and r["latest_age_days"] == 10.0 and r["n_prerelease"] == 1 and r["median_interval_days"] == 30.0
    assert A.release_stats([], NOW) == {"n": 0}
    p = A.pr_stats([{"merged_at": "2026-01-02T00:00:00Z", "created_at": "2026-01-01T00:00:00Z"}, {"merged_at": None, "created_at": "2026-01-01T00:00:00Z"}])
    assert p["merged_ratio"] == 0.5 and p["median_days_to_merge"] == 1.0


FULL = {"age_days": 30, "active_weeks_52": 26, "bus_factor": 3, "authors_90d": 3, "resp_n": 10, "resp_unanswered": 0.0, "resp_median_days": 3,
        "release_n": 1, "release_latest_age_days": 90}


def test_scoring_corners_and_monotonicity():
    r = A.score_and_verdict(FULL)
    assert r["total"] == 100.0 and r["level"] == "active" and not r["stale_flag"] and r["covered_weight"] == 1.0
    assert A.subscores({"age_days": 730}, A.DEFAULT_PARAMS)[0]["recency"] == 0.0
    assert A.subscores({"age_days": 120}, A.DEFAULT_PARAMS)[0]["recency"] == pytest.approx(100 * (1 - math.log(4) / math.log(730 / 30)), abs=1e-6)
    ages = [10, 60, 200, 400, 800]
    totals = [A.score_and_verdict({**FULL, "age_days": a})["total"] for a in ages]
    assert totals == sorted(totals, reverse=True) and totals[0] > totals[-1]


def test_missing_components_are_reweighted_or_refused():
    no_rel = A.score_and_verdict({**FULL, "release_n": 0, "release_latest_age_days": None})
    assert no_rel["total"] == 100.0 and no_rel["covered_weight"] == 0.9 and "release" in no_rel["not_scored"]
    thin = A.score_and_verdict({"age_days": 30})
    assert thin["total"] is None and thin["covered_weight"] < 0.5  # 覆盖不足 → 不给分（无法判断）
    low_resp = A.score_and_verdict({**FULL, "resp_n": 3})
    assert low_resp["subscores"]["response"] is None and "样本不足" in low_resp["not_scored"]["response"]
    closed = A.score_and_verdict({**FULL, "has_issues": False})
    assert "关闭了 issue" in closed["not_scored"]["response"]


def test_levels_use_activity_only_and_archived_is_separate():
    lv = {a: A.score_and_verdict({"age_days": a})["level"] for a in (10, 121, 366, 731)}
    assert lv == {10: "active", 121: "slowing", 366: "stalled", 731: "abandoned"}
    r = A.score_and_verdict({"age_days": 20, "archived": True})
    assert r["level"] == "active" and r["archived"] is True and not r["stale_flag"]  # 评估“活动检测器”不能靠 archived 标记作弊
    assert A.score_and_verdict({})["level"] == "unknown"
    assert A.score_and_verdict({"age_days": 100}, {"slow_days": 50})["level"] == "slowing"


def test_crosscheck_match_and_mismatch():
    recs = [rec(d) for d in (0, 1, 2, 9, 9, 16, 30, 30, 30, 100)]
    allw = A.weekly_counts(recs, NOW, "at")
    ok = A.crosscheck(recs, {"all": allw}, 10, 10, NOW)
    assert ok["weekly_52"]["delta"] == 0 and ok["weekly_52"]["within_tolerance"] and ok["weekly_52"]["weeks_exact_equal"] == 52 and ok["total_commits"]["within_tolerance"]
    bad = A.crosscheck(recs, {"all": [x + 1 for x in allw]}, 400, 10, NOW)
    assert not bad["weekly_52"]["within_tolerance"] and bad["weekly_52"]["delta"] == -52 and not bad["total_commits"]["within_tolerance"]
    assert A.crosscheck(recs, None, None, None, NOW) == {}
    # 提交者时间与作者时间不同：取更接近 API 的一种并写明
    r2 = [dict(r, ct=r["at"] + 20 * DAY) for r in recs]
    got = A.crosscheck(r2, {"all": allw}, None, None, NOW)["weekly_52"]
    assert got["time_field"] == "作者时间" and got["delta"] == 0


def test_crosscheck_aligns_api_last_element_to_last_complete_week():
    """P3 回归：GitHub participation 的末位是「上一个完整周」，当前（进行中）周不在其中。旧实现把末位当作当前周，错位一周，总数吻合而逐周相关系数很低。"""
    recs = [rec(0.2), rec(1), rec(2), rec(9), rec(10), rec(11), rec(16), rec(23), rec(23), rec(40), rec(100)]   # NOW 是周日中午：0.2 天前在当前周，其余在更早的周
    api = A.weekly_counts(recs, NOW, "at", lag=1)
    assert api[51] == 2 and api[50] == 3 and sum(api) == 10   # 当前周的 1 次提交（0.2 天前）不在 API 窗口里
    old_style = A.weekly_counts(recs, NOW, "at")
    assert A._pearson(old_style, api) < 0.9   # 旧对齐：错位一周，相关系数明显低于 1
    got = A.crosscheck(recs, {"all": api}, None, None, NOW)["weekly_52"]
    assert got["corr"] == 1.0 and got["lag_weeks"] == 1 and got["weeks_exact_equal"] == 52 and got["window"] == "上一个完整周为末位" and got["abs_diff_sum"] == 0
    # API 行为若改为含当前周，自动选 lag=0 并写明，不会静默错位
    got0 = A.crosscheck(recs, {"all": old_style}, None, None, NOW)["weekly_52"]
    assert got0["lag_weeks"] == 0 and got0["corr"] == 1.0 and got0["window"] == "含当前周"
    # 周界：周日 00:00 UTC 起算（不是周一），并按作者时间（UTC）分桶
    sat, sun = int(A.week_start(NOW)) - 1, int(A.week_start(NOW))
    r2 = [{"at": sat, "ct": sat, "a": "x", "bot": False, "merge": False}, {"at": sun, "ct": sun, "a": "x", "bot": False, "merge": False}]
    assert A.weekly_counts(r2, NOW, "at", lag=1)[51] == 1 and A.weekly_counts(r2, NOW, "at")[51] == 1
    # 合并提交与机器人提交都计入（与 API 口径一致）
    r3 = [rec(9, merge=True), rec(10, bot=True)]
    assert sum(A.weekly_counts(r3, NOW, "at", lag=1)) == 2


def test_build_inputs_api_only_fallbacks():
    meta = {"archived": False, "pushed_at": "2026-12-10T00:00:00Z", "owner_type": "Organization", "has_issues": True}
    w = [0] * 52
    w[49] = 3
    i = A.build_inputs(meta, {"participation": {"all": w}, "releases": []}, None, [], NOW)
    assert i["git_available"] is False and i["age_days"] == 17.5 and "participation" in i["age_source"] and i["active_weeks_52"] == 1 and "bus_factor" not in i
    z = A.build_inputs(meta, {"participation": {"all": [0] * 52}}, None, None, NOW)
    assert z["age_days"] >= 364 and "下界" in z["age_source"]
    p = A.build_inputs(meta, {}, None, None, NOW)
    assert p["age_source"].startswith("pushed_at") and p["resp_n"] == 0


def test_compute_activity_end_to_end_is_aggregate_only():
    recs = [rec(d, "a" if d % 2 else "b") for d in range(1, 60)] + [rec(2, "bot", bot=True)]
    meta = {"archived": False, "pushed_at": "2026-12-12T00:00:00Z", "owner_type": "Organization", "has_issues": True}
    api = {"participation": {"all": A.weekly_counts(recs, NOW, "at")}, "releases": [{"published_at": "2026-12-01T00:00:00Z"}], "commits_count": 60}
    act = A.compute_activity(meta, api, recs, [{"first_response_days": 1.0, "maint": True}] * 9, NOW, git_commit_count=60, max_count=100000)
    assert act["inputs"]["bus_factor"] == 1 and act["result"]["total"] is not None and act["crosscheck"]["total_commits"]["delta"] == 0
    assert "weekly_human_52" in act["git"]
    assert "@" not in json.dumps(act)
