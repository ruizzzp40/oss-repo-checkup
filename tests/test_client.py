import pytest

from oss_repo_checkup.client import Client, QuotaInconsistent


def mk(tmp_path, token="test-token-not-real", **kw):
    return Client(str(tmp_path / "cache"), token=token, log=lambda *a: None, **kw)


def test_error_message_saved_for_403_and_404(net, tmp_path):
    net.add(r"/repos/demo_org/r/stargazers$", (403, {"message": "Resource not accessible by personal access token", "documentation_url": "https://docs.github.com/x"}))
    net.add(r"/repos/demo_org/r/gone$", (404, {"message": "Not Found"}))
    c = mk(tmp_path)
    r = c.get("/repos/demo_org/r/stargazers")
    assert r.status == 403 and r.message == "Resource not accessible by personal access token"
    assert ("/repos/{o}/{r}/stargazers", 403, r.message) in c.error_log
    r1 = c.get("/repos/demo_org/r/gone")
    assert r1.status == 404 and r1.message == "Not Found"
    r2 = c.get("/repos/demo_org/r/gone")  # 404 会缓存，缓存里也保留 message
    assert r2.from_cache and r2.message == "Not Found"


def test_ledger_records_per_response_headers(net, tmp_path):
    net.add(r"/repos/demo_org/r/stargazers/count", (200, {"count": 1}))
    c = mk(tmp_path)
    c.get("/repos/demo_org/r/stargazers/count")
    e = c.ledger[-1]
    assert e["resource"] == "core" and e["limit"] == 5000 and e["used"] == 1 and e["remaining"] == 4999 and e["reset"] > 0


def test_guard_does_not_trip_on_user_vs_repos_vs_core_divergence(net, tmp_path):
    """实测：/user/{id} 与 /repos/{o}/{r} 的 used 序列与其它 core 端点不一致；交错调用不应误报。"""
    net.add(r"/repos/demo_org/r$", (200, {"id": 1}))
    net.add(r"/user/\d+$", (200, {"id": 1}))
    net.add(r"/repos/demo_org/r/stargazers/count", (200, {"count": 1}))
    net.n["real"] = 30  # 真实序列从 30 开始，影子序列从 0 开始
    c = mk(tmp_path)
    for i in range(1, 8):
        c.get("/repos/demo_org/r/stargazers/count", params={"i": i})
        c.get(f"/user/{i}")
        c.get("/repos/demo_org/r", params={"i": i})
    assert c.quota_anomalies == []
    used = {(e["tag"]): e["used"] for e in c.ledger}
    assert used["/user/{id}"] > 0 and used["/repos/{o}/{r}/stargazers/count"] > 30


def test_guard_trips_when_same_series_goes_backwards(net, tmp_path):
    """同一序列内同一窗口 used 回退（像是被另一个出口/身份计费）必须停止。"""
    net.add(r"/repos/demo_org/r/stargazers/count", (200, {"count": 1}))
    c = mk(tmp_path)
    c.get("/repos/demo_org/r/stargazers/count", params={"a": 1})
    c.get("/repos/demo_org/r/stargazers/count", params={"a": 2})
    net.n["real"] = 0  # 模拟换了出口：计数回到更小的值
    with pytest.raises(QuotaInconsistent):
        c.get("/repos/demo_org/r/stargazers/count", params={"a": 3})
    assert c.quota_anomalies


def test_guard_trips_on_limit_change(net, tmp_path):
    net.add(r"/repos/demo_org/r/stargazers/count", (200, {"count": 1}))
    c = mk(tmp_path)
    c.get("/repos/demo_org/r/stargazers/count", params={"a": 1})
    orig = net.rate_headers
    net.rate_headers = lambda url: (lambda k, h, lim: (k, dict(h, **{"x-ratelimit-limit": 60}), lim))(*orig(url))
    with pytest.raises(QuotaInconsistent):
        c.get("/repos/demo_org/r/stargazers/count", params={"a": 2})


def test_effective_remaining_is_the_tightest_series(net, tmp_path):
    net.add(r"/repos/demo_org/r$", (200, {"id": 1}))
    net.add(r"/repos/demo_org/r/stargazers/count", (200, {"count": 1}))
    c = mk(tmp_path)
    net.n["phantom"] = 4900
    c.get("/repos/demo_org/r")
    c.get("/repos/demo_org/r/stargazers/count")
    assert c._effective_remaining("core")[0] == 5000 - 4901


def test_usage_summary_has_both_views(net, tmp_path):
    net.add(r"/repos/demo_org/r/stargazers/count", (200, {"count": 1}))
    c = mk(tmp_path)
    c.refresh_rate()
    for i in range(3):
        c.get("/repos/demo_org/r/stargazers/count", params={"i": i})
    u = c.finish()
    assert u["rate_limit_endpoint"]["core"]["delta"] == 3
    assert u["core_non304_requests"] == 3 and u["core_unaccounted"] == 0
    assert any(s["tag"].endswith("/stargazers/count") and s["n"] == 3 for s in u["header_series"])
