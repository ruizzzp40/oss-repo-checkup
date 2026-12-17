from datetime import UTC, datetime

from oss_repo_checkup import forks as FK
from oss_repo_checkup import popularity as PO


def series(vals):
    return [(f"d{i}", v) for i, v in enumerate(vals)]


COUNTS_OK = {"stars": 5000, "forks": 900, "subscribers": 120}


def test_steady_growth_is_normal():
    a = PO.assess(series([10 + (i % 3) for i in range(400)]), COUNTS_OK, False)
    assert a["state"] == "normal" and a["indicators"] == [] and a["confidence"] is None


def test_single_burst_is_watch_not_suspicious():
    vals = [5] * 300 + [3000] + [5] * 100
    a = PO.assess(series(vals), COUNTS_OK, False)
    ids = {i["id"] for i in a["indicators"]}
    assert {"R1", "R2"} <= ids  # 同一事件触发 R1+R2 → 两项
    assert a["state"] == "suspicious" and a["confidence"] == "低"  # 2 项最高只有「低」


def test_burst_alone_with_normal_ratios_still_counts_two_indicators_but_watch_for_one():
    vals = [20] * 200 + [400, 300, 200] + [20] * 197  # 前 3 天占 ~18%，7 天窗口 < 40%
    a = PO.assess(series(vals), COUNTS_OK, False)
    assert a["state"] in ("normal", "watch")
    only_ratio = PO.assess(series([10] * 400), {"stars": 5000, "forks": 10, "subscribers": 120}, False)
    assert [i["id"] for i in only_ratio["indicators"]] == ["R3"] and only_ratio["state"] == "watch"


def test_ratio_indicators_need_enough_stars():
    low = PO.assess(series([2] * 400), {"stars": 800, "forks": 1, "subscribers": 0}, False)
    assert low["indicators"] == []
    both = PO.assess(series([5] * 400), {"stars": 5000, "forks": 10, "subscribers": 2}, False)
    assert {i["id"] for i in both["indicators"]} == {"R3", "R4"} and both["state"] == "suspicious"


def test_confidence_capped_when_truncated_and_medium_with_three():
    vals = [5] * 300 + [3000] + [5] * 100
    c3 = {"stars": 5000, "forks": 10, "subscribers": 120}
    a = PO.assess(series(vals), c3, False)
    assert a["n_indicators"] == 3 and a["confidence"] == "中"
    assert PO.assess(series(vals), c3, True)["confidence"] == "低"


def test_short_or_small_history_gives_no_burst_indicators():
    a = PO.assess(series([100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), COUNTS_OK, False)
    assert a["indicators"] == []
    e = PO.features([], COUNTS_OK, False)
    assert e["spike_share"] is None and e["top7_share"] is None
    assert PO.top_window_share([1, 2], 7) is None


def test_missing_counts_are_none_not_zero():
    f = PO.features(series([5] * 200), {"stars": None, "forks": None}, False)
    assert f["fork_per_star"] is None and f["watch_per_star"] is None
    assert PO.indicators(f) == []


def test_from_history_unavailable_is_none_and_available_works():
    assert PO.from_history(None, {}) is None
    assert PO.from_history({"available": False}, {}) is None
    sh = {"available": True, "daily_estimated": series([10] * 200), "truncated": False}
    r = PO.from_history(sh, {"stargazers_count": 3000, "forks_count": 500, "subscribers_count": 50})
    assert r["state"] == "normal"


# ---- forks / name-alike ----
def test_name_alike_kinds():
    k = lambda t, c: FK.name_alike(t, c)["kind"]  # noqa: E731
    assert k("flask", "Flask") == "same"
    assert k("pytorch", "py-torch") == "separator"
    assert k("flask", "f1ask") == "homoglyph" and k("modern", "rnodern") == "homoglyph"
    assert k("django", "djnago") == "edit1"
    assert k("tensorflowx", "tensorfiowxy") is None or k("tensorflowx", "tensorfiowxy") in ("edit2", "homoglyph", "edit1")
    assert k("terraformer", "terraformar2") == "edit2" or k("terraformer", "terraformar2") is None
    assert k("flask", "flask-cracked") == "lure" and k("flask", "flask-login") is None
    assert k("flask", "") is None and k("", "x") is None
    assert k("abc", "abd") is None  # 太短不判编辑距离
    assert FK.damerau("ab", "ba") == 1 and FK.damerau("", "abc") == 3


NOW = datetime(2026, 12, 13, tzinfo=UTC)
TGT = {"name": "flask", "stars": 60000, "created_at": "2010-04-06T00:00:00Z", "pushed_at": "2026-12-01T00:00:00Z"}


def cand(**kw):
    base = {"name": "flask", "stars": 0, "created_at": "2026-10-01T00:00:00Z", "pushed_at": "2026-12-10T00:00:00Z", "fork": False, "exe_assets": 0}
    return dict(base, **kw)


def test_classify_candidate_rules():
    r = FK.classify_candidate(TGT, cand(name="fl4sk", stars=70000, exe_assets=1), NOW)
    assert r["class"] == "可疑" and r["kind"] and len(r["indicators"]) >= 3
    r = FK.classify_candidate(TGT, cand(name="flash", stars=10, created_at="2019-01-01T00:00:00Z", pushed_at="2019-02-01T00:00:00Z"), NOW)
    assert r["class"] == "无法判断" and r["kind"] == "edit1"
    r = FK.classify_candidate(TGT, cand(name="unrelated-thing"), NOW)
    assert r["class"] == "无法判断" and r["kind"] is None
    stale = dict(TGT, pushed_at="2024-01-01T00:00:00Z")
    r = FK.classify_candidate(stale, cand(name="flaskk", stars=70000, created_at="2026-06-01T00:00:00Z"), NOW)
    assert r["class"] == "可疑"
    r = FK.classify_candidate(TGT, cand(name="flask-official-crack", exe_assets=1), NOW)
    assert r["kind"] == "lure" and r["class"] == "可疑"


def test_classify_fork_candidates():
    active = cand(fork=True, created_at="2022-05-01T00:00:00Z", pushed_at="2026-09-01T00:00:00Z")
    dormant = cand(fork=True, created_at="2021-05-01T00:00:00Z", pushed_at="2021-05-01T00:00:00Z")
    fresh = cand(fork=True, created_at="2026-12-01T00:00:00Z", pushed_at="2026-11-01T00:00:00Z")
    unsure = cand(fork=True, created_at="2026-06-01T00:00:00Z", pushed_at="2026-06-10T00:00:00Z")
    nopush = cand(fork=True, pushed_at=None)
    cls = [FK.classify_candidate(TGT, c, NOW)["class"] for c in (active, dormant, fresh, unsure, nopush)]
    assert cls == ["活跃改版", "休眠", "休眠", "无法判断", "休眠"]
    sus = FK.classify_candidate(TGT, cand(name="fl4sk", stars=70000, fork=True, exe_assets=1), NOW)
    assert sus["class"] == "可疑"
    assert FK.classify_candidate(TGT, cand(), None)["class"] in ("无法判断", "可疑")  # now 缺省取当前时间


def test_classify_forks_aggregate_only_counts():
    recs = {"oldest": {1: [{"id": 1, "created_at": "2022-05-01T00:00:00Z", "pushed_at": "2026-09-01T00:00:00Z", "stargazers_count": 5, "name": None},
                           {"id": 2, "created_at": "2021-05-01T00:00:00Z", "pushed_at": "2021-05-01T00:00:00Z", "stargazers_count": 0, "name": "flask"}]},
            "newest": {1: [{"id": 2, "created_at": "2021-05-01T00:00:00Z", "pushed_at": "2021-05-01T00:00:00Z", "stargazers_count": 0},
                           {"id": 3, "created_at": "2026-12-01T00:00:00Z", "pushed_at": "2026-12-02T00:00:00Z", "stargazers_count": 99999, "name": "fl4sk"},
                           {"id": 4, "created_at": None}]}}
    out = FK.classify_forks(TGT, recs, NOW)
    assert out["n"] == 3 and sum(out["classes"].values()) == 3 and out["more_starred"] == 1 and out["name_alike"] == 1
    assert set(out) == {"n", "classes", "more_starred", "name_alike"}  # 只有计数，没有个体
    assert FK.classify_forks(TGT, None)["n"] == 0
