from conftest import OWNER, REPO, install_repo

from oss_repo_checkup import analyze as A
from oss_repo_checkup.client import Client
from oss_repo_checkup.collect import Collector

PLAN = {"star_pages": 3, "spike_pages": 1}


def col(net, tmp_path, token="test-token-not-real"):
    c = Client(str(tmp_path / "cache"), token=token, log=lambda *a: None)
    return Collector(c, OWNER, REPO, PLAN, log=lambda *a: None), c


def test_stargazers_never_requested_policy_blocked(net, tmp_path):
    """第三方 stargazer 账号列表实测 403，不请求；无论 token 与服务端状态。"""
    for status, token in ((403, "test-token-not-real"), (200, "test-token-not-real"), (403, None)):
        install_repo(net, stars_status=status)
        k, _ = col(net, tmp_path, token=token)
        sg = k.stargazers(1000)
        assert sg["access"]["state"] == "policy_blocked" and sg["access"]["requested"] is False and sg["pages"] == {}
        assert sg["total_pages"] == 10 and not k.notes
    assert not any(c[0].endswith("/stargazers") for c in net.calls)


def test_star_history_collect_and_analyze(net, tmp_path):
    install_repo(net)
    k, _ = col(net, tmp_path)
    h = k.star_history(max_pages=40)
    assert h["available"] and len(h["weeks"]) == 20 and not h["truncated"]
    assert h["weeks"][0]["week"] < h["weeks"][-1]["week"]  # 已按时间升序
    out = A.analyze_star_history(h, h["count"], "2025-01-07T00:00:00Z")
    assert out["available"] and out["reaches_creation"] and out["diff_vs_count"] == 0
    assert out["sum_history"] == out["count_endpoint"]
    assert [x["date"] for x in out["spikes"]] == ["2025-03-18"]  # 第 10 周第 3 天
    assert out["top_days"][0]["stars"] == 400


def test_star_history_truncated_is_flagged(net, tmp_path):
    install_repo(net)
    k, _ = col(net, tmp_path)
    # 把页大小的上限压到 0 页以内无意义：直接模拟“只读了最近一部分周”
    h = k.star_history(max_pages=1)
    h["truncated"] = True
    h["weeks"] = h["weeks"][-5:]
    out = A.analyze_star_history(h, h["count"], "2025-01-07T00:00:00Z")
    assert out["truncated"] and not out["reaches_creation"]
    assert out["cum_points"][-1][1] == h["count"]  # 截断时以 count 为终点回推


def test_star_history_unavailable(net, tmp_path):
    install_repo(net, history=False)
    k, _ = col(net, tmp_path)
    h = k.star_history(max_pages=5)
    assert not h["available"] and h["status"] == 404
    assert A.analyze_star_history(h, 10, "2025-01-07T00:00:00Z")["available"] is False
    assert any("star 历史不可用" in n for n in k.notes)
