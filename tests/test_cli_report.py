import os

from conftest import TOKEN, install_repo, run_cli

from oss_repo_checkup.report import render

run = run_cli


def test_policy_blocked_wording_and_degradation(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    code, md, m, d = run(tmp_path, monkeypatch, net)
    assert code == 0 and m["partial"] is False
    assert m["star_access"]["state"] == "policy_blocked" and m["star_access"]["requested"] is False
    assert "第三方仓库实测 403" in md and "重跑即可补齐" not in md and "未认证模式下无法获取" not in md
    # stargazer 账号画像 = 无法判断
    assert "无法判断" in md and m["star_accounts"]["n_profiles"] == 0
    # A4：history 曲线可用，且有 A4.4 热度真实性与 fork 分类
    assert m["star_history"]["available"] and m["star_history"]["reaches_creation"]
    assert m["popularity"]["features"]["visible_stars"] > 0 and m["fork_classes"]["n"] >= 0
    assert "热度曲线与下游 fork" in md
    assert "stars_history_daily.png" in md and os.path.exists(d / "charts" / "stars_history_daily.png")
    assert any("star" in s["title"] and "突增" in s["title"] for s in m["signals"])
    # (c) 记账
    u = m["api"]["usage"]
    assert u["rate_limit_endpoint"]["core"]["delta"] is not None and u["header_series"]
    assert (d / "ledger.jsonl").exists()
    assert not any(c[0].endswith("/stargazers") for c in net.calls)
    # token 不得出现在任何输出里
    for f in d.rglob("*"):
        if f.is_file() and f.suffix in (".md", ".json", ".jsonl"):
            assert TOKEN not in f.read_text(encoding="utf-8")


def test_unauthenticated_also_policy_blocked_no_stargazer_call(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    code, md, m, d = run(tmp_path, monkeypatch, net, token=False, extra=("--plan", "lite"))
    assert m["star_access"]["state"] == "policy_blocked"
    assert "已认证但无权（403）" not in md and "重跑即可补齐" not in md
    assert not any(c[0].endswith("/stargazers") for c in net.calls)


def test_ok_server_state_is_still_not_requested(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=200)
    code, md, m, d = run(tmp_path, monkeypatch, net)
    assert m["star_access"]["state"] == "policy_blocked"
    assert m["partial"] is False and code == 0, m["partial_reasons"]


def test_budget_exhausted_is_partial(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    code, md, m, d = run(tmp_path, monkeypatch, net, extra=("--max-core-calls", "6"))
    assert code == 2 and any("预算" in n or "未完成" in n for n in m["partial_reasons"])


def _metrics(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    return run(tmp_path, monkeypatch, net)[2]


def test_baseline_column_hidden_without_data(tmp_path, monkeypatch, net):
    m = _metrics(tmp_path, monkeypatch, net)
    m["baseline_repo"] = "demo_org/base"
    m["baseline"] = {"repo": "demo_org/base", "star_accounts": {"n_profiles": 0, "share_age_lt_30d": None},
                     "fork_accounts": {"n_profiles": 0}}
    md = render(m, m["signals"], [])
    hdr = [ln for ln in md.splitlines() if ln.startswith("| 指标 |")][0]
    assert "对照" not in hdr  # (b) 列被隐藏，表头里没有对照列
    assert "已隐藏列" in md


def test_baseline_column_relabelled_when_forker_data(tmp_path, monkeypatch, net):
    m = _metrics(tmp_path, monkeypatch, net)
    m["baseline_repo"] = "demo_org/base"
    m["baseline"] = {"repo": "demo_org/base", "star_accounts": {"n_profiles": 0},
                     "fork_accounts": {"n_profiles": 40, "share_age_lt_30d": 0.05, "median_age_days": 1000.0}}
    md = render(m, m["signals"], [])
    hdr = [ln for ln in md.splitlines() if ln.startswith("| 指标 |")][0]
    assert "对照 demo_org/base forker" in hdr and "对照 demo_org/base stargazer" not in hdr
    assert "5.0%" in md


def test_only_allowlisted_hosts_and_single_identity(tmp_path, monkeypatch, net):
    """合规守护：只访问三个官方 API 主机；全程只出现同一个 Authorization 值（单一身份）。"""
    from urllib.parse import urlparse
    install_repo(net, stars_status=403)
    run(tmp_path, monkeypatch, net)
    hosts = {urlparse(c[0]).hostname for c in net.calls}
    assert hosts <= {"api.github.com", "api.securityscorecards.dev", "api.deps.dev"}, hosts
    assert net.tokens_seen == {"Bearer " + TOKEN}
