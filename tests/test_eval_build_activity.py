"""build-activity 的离线测试：FakeNet + 本地 git 仓库，不访问外网。"""
import json

import pytest
from conftest import NOW_TS, fx, install_repo, make_history_repo
from test_activity_e2e import SPEC

from oss_repo_checkup import gitclone as G
from oss_repo_checkup.eval import activity as EA

REPOS = {
    "org_h/healthy": ("healthy", False, "Organization", "Just a normal library README."),
    "org_s/stalled": ("stalled", False, "Organization", "This project is in maintenance mode only."),
    "org_a/archived": ("abandoned", True, "Organization", "Old project."),
    "org_n/notice": ("abandoned", False, "Organization", "DEPRECATED: this project is no longer maintained."),
    "org_x/mismatch": ("stalled", False, "Organization", "Actively developed library."),
    "sample_user/personal": ("healthy", False, "User", "Personal project."),
    "org_m/missing": ("healthy", False, "Organization", None),
    "org_c/noclone": ("healthy", False, "Organization", "Another normal README."),
}


@pytest.fixture
def hist(tmp_path):
    return make_history_repo(tmp_path / "src.git", NOW_TS, SPEC)


def _add(net, pattern, handler):
    import re as _re
    net.routes.insert(0, (_re.compile(pattern), handler))  # FakeNet 先注册先匹配，覆盖路由要插到最前


def _setup(net, monkeypatch, hist):
    for full, (_exp, archived, otype, readme) in REPOS.items():
        o, r = full.split("/")
        install_repo(net, owner=o, repo=r)
        base = rf"/repos/{o}/{r}"
        if full == "org_m/missing":
            _add(net, base + "$", (401, {"message": "Requires authentication"}))
            continue
        meta = dict(fx("repo.json", o, r), archived=archived)
        meta["owner"] = dict(meta["owner"], type=otype)
        _add(net, base + "$", (200, meta))
        _add(net, base + "/readme$", (200, readme))

    def fake(owner, repo, cache, **kw):
        assert kw.get("filter") == "tree:0"
        if f"{owner}/{repo}" == "org_c/noclone":
            return G.CloneResult("oversize", None, 600 * 2**20, 1.0, "超过上限")
        return G.CloneResult("ok", hist, 1000, 0.1)
    monkeypatch.setattr(G, "safe_clone", fake)


def _cands(tmp_path):
    p = tmp_path / "cands.json"
    p.write_text(json.dumps({"candidates": [{"repo": k, "expected": v[0], "why": "测试理由"} for k, v in REPOS.items()]}), encoding="utf-8")
    return str(p)


def test_build_labels_excludes_and_resumes(tmp_path, monkeypatch, net, hist):
    _setup(net, monkeypatch, hist)
    monkeypatch.setenv("GITHUB_TOKEN", "t0ken-for-test")
    out, exc = tmp_path / "out.jsonl", tmp_path / "exc.json"
    summary = EA.build(_cands(tmp_path), str(out), str(exc), str(tmp_path / "cache"), log=lambda *a: None)
    rows = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    got = {r["data"]["repo"]: r for r in rows}
    assert set(got) == {"org_h/healthy", "org_s/stalled", "org_a/archived", "org_n/notice", "org_c/noclone"}
    assert got["org_h/healthy"]["category"] == "healthy" and got["org_h/healthy"]["label"] is False
    assert got["org_s/stalled"]["category"] == "stalled_notice" and got["org_s/stalled"]["data"]["exclude_binary"] is True
    assert got["org_a/archived"]["category"] == "abandoned_archived" and got["org_a/archived"]["label"] is True
    assert got["org_n/notice"]["category"] == "abandoned_notice"
    assert got["org_h/healthy"]["data"]["inputs"]["git_available"] is True
    assert got["org_c/noclone"]["data"]["clone"]["status"] == "oversize" and got["org_c/noclone"]["data"]["inputs"]["git_available"] is False
    excluded = json.loads(exc.read_text(encoding="utf-8"))
    assert set(excluded) == {"org_x/mismatch", "sample_user/personal", "org_m/missing"}
    assert "401" in excluded["org_m/missing"]
    assert summary["clones"]["n"] == 4
    blob = out.read_text(encoding="utf-8")
    assert "@" not in blob and "pii" not in blob.lower()
    # 续跑：已完成与已剔除的候选都跳过，文件不重复追加
    s2 = EA.build(_cands(tmp_path), str(out), str(exc), str(tmp_path / "cache"), log=lambda *a: None)
    assert len(out.read_text(encoding="utf-8").splitlines()) == len(rows) and s2["clones"]["n"] == 0


def test_build_records_git_read_failure(tmp_path, monkeypatch, net, hist):
    _setup(net, monkeypatch, hist)
    from oss_repo_checkup import gitclone

    def boom(*a, **k):
        raise RuntimeError("模拟读取失败")
    monkeypatch.setattr(gitclone, "git_log_raw", boom)
    out, exc = tmp_path / "o.jsonl", tmp_path / "e.json"
    EA.build(_cands(tmp_path), str(out), str(exc), str(tmp_path / "cache"), limit=1, log=lambda *a: None)
    row = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert any("git 读取失败" in n for n in row["data"]["notes"]) and row["data"]["inputs"]["git_available"] is False
