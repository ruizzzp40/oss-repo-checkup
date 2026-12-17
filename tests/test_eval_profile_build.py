import json

import pytest
from test_profile import META, OPEN_CORE, make_repo

from oss_repo_checkup import gitclone as G
from oss_repo_checkup.eval import profile as EP
from oss_repo_checkup.eval.__main__ import main as eval_main


class FakeClient:
    stats = {"core_calls": 0}

    def __init__(self, cache, token=None, log=None, **kw):
        self.token = token


class FakeCollector:
    def __init__(self, c, o, r, plan, log=None):
        self.o, self.r = o, r

    def meta(self):
        if self.r == "gone":
            raise RuntimeError("404")
        return dict(META, license={"spdx_id": "MIT", "name": "MIT"})

    def health(self, search=False, external=False):
        return {"releases": []}


@pytest.fixture
def patched(monkeypatch, tmp_path):
    import oss_repo_checkup.client as client_mod
    import oss_repo_checkup.collect as collect_mod
    monkeypatch.setattr(client_mod, "Client", FakeClient)
    monkeypatch.setattr(collect_mod, "Collector", FakeCollector)
    calls = []

    def fake_clone(o, r, cache, **kw):
        calls.append((o, r, kw))
        if r == "big":
            return G.CloneResult("oversize", None, 1, 0.1, "太大")
        d = tmp_path / f"w{len(calls)}"
        d.mkdir()
        return G.CloneResult("ok", make_repo(d, OPEN_CORE), 1000, 0.1)
    monkeypatch.setattr(G, "safe_clone", fake_clone)
    return calls


def cand(repo, tier, expected, why="x"):
    return {"repo": repo, "tier": tier, "expected": expected, "why": why}


def test_build_substitutes_same_class_reserve_and_records_exclusions(tmp_path, patched, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    cands = tmp_path / "c.json"
    cands.write_text(json.dumps({"candidates": [cand("sample_owner/one", "main", "open_core_cloud"), cand("sample_owner/big", "main", "open_core_cloud"), cand("sample_owner/gone", "main", "open"),
                                                cand("sample_owner/res1", "reserve", "open_core_cloud"), cand("sample_owner/res2", "reserve", "open")]}), encoding="utf-8")
    out, excl = tmp_path / "o.jsonl", tmp_path / "e.json"
    res = EP.build(str(cands), str(out), str(excl), str(tmp_path / "cache"), target=3, log=lambda *a: None)
    rows = EP.load_rows(str(out))
    assert [r["repo"] for r in rows] == ["sample_owner/one", "sample_owner/res1", "sample_owner/res2"] and res["n_rows"] == 3
    ex = json.loads(excl.read_text(encoding="utf-8"))
    assert "oversize" in ex["sample_owner/big"] and "404" in ex["sample_owner/gone"]
    r0 = rows[0]
    assert r0["label"] == "open_core_cloud" and r0["inputs"]["open_core"]["dirs"] == [{"dir": "ee"}] and r0["license_check"]["agree"] is True
    assert r0["verification"]["features"]["n"] > 0 and (tmp_path / "cache" / "profiles" / "sample_owner__one.json").exists()
    # 再跑一次：已完成的不重复采集
    n_before = len(patched)
    EP.build(str(cands), str(out), str(excl), str(tmp_path / "cache"), target=3, log=lambda *a: None)
    assert len(patched) == n_before


def test_refresh_recomputes_verification_and_refuses_drift(tmp_path, patched, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    cands = tmp_path / "c.json"
    cands.write_text(json.dumps({"candidates": [cand("sample_owner/one", "main", "open_core_cloud")]}), encoding="utf-8")
    out = tmp_path / "o.jsonl"
    EP.build(str(cands), str(out), str(tmp_path / "e.json"), str(tmp_path / "cache"), target=1, log=lambda *a: None)
    rows = EP.load_rows(str(out))
    rows[0]["verification"]["proscons"]["supported"] = 0
    out.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
    res = EP.refresh(str(out), str(tmp_path / "cache"), log=lambda *a: None)
    assert res["n"] == 1 and res["changed"][0]["repo"] == "sample_owner/one"
    assert EP.load_rows(str(out))[0]["verification"]["proscons"]["supported"] > 0
    rows = EP.load_rows(str(out))
    rows[0]["inputs"]["binaries"]["n_exec_nonbenign"] = 99
    out.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="不一致"):
        EP.refresh(str(out), str(tmp_path / "cache"), log=lambda *a: None)


def test_eval_cli_build_refresh_and_requires_dataset(tmp_path, patched, monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    cands = tmp_path / "c.json"
    cands.write_text(json.dumps({"candidates": [cand("sample_owner/one", "main", "open_core_cloud")]}), encoding="utf-8")
    out = tmp_path / "o.jsonl"
    assert eval_main(["build-profile", "--candidates", str(cands), "--out", str(out), "--excluded", str(tmp_path / "e.json"), "--cache", str(tmp_path / "cache"), "--target", "1"]) == 0
    assert eval_main(["refresh-profile", "--dataset-file", str(out), "--cache", str(tmp_path / "cache")]) == 0
    assert '"n": 1' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        eval_main(["run", "--detector", "profile_class"])
