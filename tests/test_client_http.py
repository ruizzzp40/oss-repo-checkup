"""客户端协议级测试：真实 HTTP（本地 mock server）。覆盖 200/304/202/403(主/二级限流)/422/404/5xx、令牌只发给 GitHub 主机、白名单。"""
import time

import pytest
from mockserver import MockServer, rl

import oss_repo_checkup.client as cm
from oss_repo_checkup.client import BudgetExhausted, Client, QuotaInconsistent
from oss_repo_checkup.hosts import DisallowedHost

TOK = "test-token-not-real"


@pytest.fixture
def srv():
    s = MockServer().start()
    yield s
    s.stop()


@pytest.fixture
def sleeps(monkeypatch):
    rec = []
    monkeypatch.setattr(cm.time, "sleep", lambda s: rec.append(s))
    return rec


def mk(tmp_path, srv, token=TOK, **kw):
    return Client(str(tmp_path / "cache"), token=token, log=lambda *a: None, api=srv.base, allowed_hosts={"127.0.0.1"}, **kw)


def test_etag_revalidation_304_is_free_and_served_from_cache(srv, tmp_path, sleeps):
    def handler(h):
        if h.get("If-None-Match") == '"v1"':
            return 304, {"etag": '"v1"', **rl(5)}, ""
        return 200, {"etag": '"v1"', **rl(5)}, {"a": 1}
    srv.scripts["/thing"] = handler
    c = mk(tmp_path, srv, ttl=0)
    r1 = c.get("/thing")
    r2 = c.get("/thing")
    assert r1.status == 200 and r2.status == 200 and r2.from_cache and r2.body == {"a": 1}
    assert c.stats["not_modified_304"] == 1 and c.ledger[-1]["conditional"] is True and c.ledger[-1]["status"] == 304
    assert c.ledger[0]["used"] == c.ledger[1]["used"] == 5  # 304 不增加 used


def test_cache_hit_within_ttl_makes_no_request(srv, tmp_path, sleeps):
    srv.script("/thing", (200, rl(1), {"a": 1}))
    c = mk(tmp_path, srv)
    c.get("/thing")
    r = c.get("/thing")
    assert r.from_cache and srv.hits("/thing") == 1 and c.stats["cache_hits"] == 1


def test_secondary_limit_honours_retry_after(srv, tmp_path, sleeps):
    srv.script("/x", (403, {"retry-after": "2"}, {"message": "You have exceeded a secondary rate limit"}), (200, rl(1), {"ok": True}))
    c = mk(tmp_path, srv)
    r = c.get("/x")
    assert r.status == 200 and c.stats["secondary_limit_backoffs"] == 1 and any(s >= 3 for s in sleeps)
    assert srv.hits("/x") == 2


def test_secondary_limit_without_wait_stops(srv, tmp_path, sleeps):
    srv.script("/x", (403, {"retry-after": "30"}, {"message": "secondary rate limit"}))
    with pytest.raises(BudgetExhausted):
        mk(tmp_path, srv, wait=False).get("/x")


def test_secondary_limit_text_without_header_uses_exponential_backoff(srv, tmp_path, sleeps):
    srv.script("/x", (403, {}, {"message": "You have exceeded a secondary rate limit."}), (200, rl(1), {}))
    c = mk(tmp_path, srv)
    assert c.get("/x").status == 200 and any(s >= 60 for s in sleeps)


def test_primary_limit_waits_until_reset(srv, tmp_path, sleeps):
    reset = int(time.time()) + 5
    srv.script("/x", (403, {**rl(5000, reset=reset), "x-ratelimit-remaining": "0"}, {"message": "API rate limit exceeded"}), (200, rl(1, reset=reset + 3600), {}))
    c = mk(tmp_path, srv)
    assert c.get("/x").status == 200 and c.stats["rate_limit_waits"] >= 1 and any(5 <= s <= 12 for s in sleeps)
    srv.scripts["/y"] = [(403, {**rl(5000, reset=reset), "x-ratelimit-remaining": "0"}, {"message": "API rate limit exceeded"})]
    with pytest.raises(BudgetExhausted):
        mk(tmp_path / "other", srv, wait=False).get("/y")


def test_202_is_retried_then_ok(srv, tmp_path, sleeps):
    srv.script("/stats", (202, rl(1), {}), (200, rl(2), {"all": [1]}))
    c = mk(tmp_path, srv)
    assert c.get("/stats").body == {"all": [1]} and any(s >= 4 for s in sleeps)


def test_5xx_retried_then_exhausted(srv, tmp_path, sleeps):
    srv.script("/ok-after-502", (502, rl(1), {}), (200, rl(2), {"v": 1}))
    assert mk(tmp_path, srv).get("/ok-after-502").body == {"v": 1}
    srv.script("/down", (500, rl(3), {"message": "boom"}))
    r = mk(tmp_path / "b", srv).get("/down")
    assert r.status == 500 and r.message == "重试耗尽" and srv.hits("/down") == 6


def test_caching_rules_404_422_cached_403_not(srv, tmp_path, sleeps):
    srv.script("/nf", (404, rl(1), {"message": "Not Found"}))
    srv.script("/unp", (422, rl(2), {"message": "Validation Failed", "documentation_url": "https://docs.github.com/x"}))
    srv.script("/forb", (403, rl(3), {"message": "Resource not accessible by personal access token"}))
    c = mk(tmp_path, srv)
    for p in ("/nf", "/unp", "/forb"):
        c.get(p)
        c.get(p)
    assert srv.hits("/nf") == 1 and srv.hits("/unp") == 1 and srv.hits("/forb") == 2
    assert c.get("/unp").message == "Validation Failed"


def test_token_is_sent_only_to_the_github_host(srv, tmp_path, sleeps):
    ext = MockServer().start()
    try:
        srv.script("/gh", (200, rl(1), {}))
        ext.script("/scorecard", (200, {}, {"score": 1}))
        c = mk(tmp_path, srv)
        c.get("/gh")
        c.get(ext.base + "/scorecard")  # 同为 127.0.0.1 但端口不同 → 不是 GitHub API 主机
        assert srv.log[-1][1].get("authorization") == "Bearer " + TOK
        assert "authorization" not in ext.log[-1][1] and "x-github-api-version" not in ext.log[-1][1]
        assert c.stats["external_calls"] == 1 and c.stats["core_calls"] == 1
        assert srv.log[-1][1]["user-agent"].startswith("oss-repo-checkup/")
    finally:
        ext.stop()


def test_unauthenticated_sends_no_authorization(srv, tmp_path, sleeps):
    srv.script("/gh", (200, rl(1), {}))
    c = mk(tmp_path, srv, token=None)
    c.refresh_rate()
    c.get("/gh")
    assert all("authorization" not in h for _, h in srv.log)


def test_rate_limit_snapshot_uses_auth_and_records(srv, tmp_path, sleeps):
    srv.script("/rate_limit", (200, {}, {"resources": {"core": {"limit": 5000, "used": 7, "remaining": 4993, "reset": 9999999999}}}))
    c = mk(tmp_path, srv)
    c.refresh_rate()
    assert srv.log[-1][1].get("authorization") == "Bearer " + TOK
    assert c.rl_start["resources"]["core"]["used"] == 7
    u = c.finish()
    assert u["rate_limit_endpoint"]["core"]["delta"] == 0


def test_quota_anomaly_over_http(srv, tmp_path, sleeps):
    srv.script("/a", (200, rl(10), {}))
    srv.script("/b", (200, rl(10), {}))
    srv.script("/c", (200, rl(3), {}))
    c = mk(tmp_path, srv)
    c.get("/a", params={"i": 1})
    c.get("/a", params={"i": 2})
    srv.scripts["/a"] = [(200, rl(2), {})]
    with pytest.raises(QuotaInconsistent):
        c.get("/a", params={"i": 3})


def test_allowlist_rejects_foreign_and_lookalike_hosts(tmp_path):
    c = Client(str(tmp_path / "c"), token=TOK, log=lambda *a: None)
    for url in ("https://evil.example.invalid/x", "https://api.github.com.evil.example.invalid/x", "http://127.0.0.1:1/x", "https://github.com/demo_org/r"):
        with pytest.raises(DisallowedHost):
            c.get(url)


def test_network_error_is_retried_and_reported(tmp_path, sleeps):
    c = Client(str(tmp_path / "c"), token=None, log=lambda *a: None, api="http://127.0.0.1:1", allowed_hosts={"127.0.0.1"})
    r = c.get("/x")
    assert r.status == 0 and r.message == "重试耗尽" and c.stats["errors"] == 6
