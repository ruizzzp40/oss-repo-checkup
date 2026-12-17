import json

import pytest

from oss_repo_checkup.eval import dataset as DS
from oss_repo_checkup.eval import popularity as EP
from oss_repo_checkup.eval import runner as R
from oss_repo_checkup.eval.__main__ import main as eval_main


def test_synthetic_a3_sets_are_deterministic_and_labeled():
    a, b = EP.synthetic_names(60, 1), EP.synthetic_names(60, 1)
    assert [c.data for c in a] == [c.data for c in b]
    cats = {c.category for c in EP.synthetic_names(300, 2)}
    assert {"squat-edit1", "squat-lure", "legit-ecosystem", "legit-near-name"} <= cats
    f = EP.synthetic_forks(300, 2)
    assert {"squat-new-popular", "fork-active", "fork-dormant", "legit-new-near-name"} <= {c.category for c in f}
    rec = R.make_record("name_alike", EP.synthetic_names(300, 3), "t")
    assert rec["metrics"]["recall"] == 1.0  # 构造的仿冒名都应命中
    rec2 = R.make_record("fork_class", EP.synthetic_forks(300, 3), "t")
    assert rec2["metrics"]["precision"] == 1.0 and "classes_by_category" in rec2["extra"]


def _a4_case(i, label, daily, counts, split):
    return DS.Case(f"pop-{i:03d}", label, "x", {"daily": daily, "counts": counts, "truncated": False, "split": split}, "public-known", "src")


def test_star_authenticity_detector_and_summary():
    bad = [5] * 300 + [3000] + [5] * 100
    cases = [_a4_case(1, True, bad, {"stars": 5000, "forks": 10, "subscribers": 2}, "dev"),
             _a4_case(2, False, [10] * 400, {"stars": 5000, "forks": 900, "subscribers": 100}, "dev"),
             _a4_case(3, True, [10] * 400, {"stars": 5000, "forks": 900, "subscribers": 100}, "heldout"),
             _a4_case(4, False, bad, {"stars": 5000, "forks": 900, "subscribers": 100}, "heldout")]
    rec = R.make_record("star_authenticity", cases, "t")
    assert rec["confusion"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    ex = rec["extra"]
    assert set(ex["by_split"]) == {"dev", "heldout"} and ex["any_indicator"]["confusion"]["tp"] == 1
    assert ex["indicator_hit_rate"]["R3"]["positives"] == "1/2"
    md = R.record_md(rec)
    assert "按拆分" in md and "各指示项" in md


def test_eval_cli_runs_synthetic_a3(tmp_path):
    out = tmp_path / "rec"
    assert eval_main(["run", "--detector", "name_alike", "--dataset", "synthetic-names-v1", "--n", "50", "--out", str(out)]) == 0
    assert eval_main(["run", "--detector", "fork_class", "--dataset", "synthetic-forks-v1", "--n", "50", "--out", str(out)]) == 0
    assert (out / "name_alike__synthetic-names-v1.json").exists()


class FakeClient:
    stats = {"core_calls": 0}

    def __init__(self, cache, token=None, log=None, **kw):
        pass

    def refresh_rate(self):
        return {}


class FakeCollector:
    def __init__(self, c, o, r, plan, log=None):
        self.r = r

    def meta(self):
        if self.r == "gone":
            raise RuntimeError("404")
        return {"stargazers_count": 3000, "forks_count": 400, "subscribers_count": 30, "created_at": "2024-01-01T00:00:00Z"}

    def star_history(self, max_pages):
        if self.r == "nohist":
            return {"available": False, "status": 404, "message": None, "weeks": []}
        return {"available": True, "status": 200, "message": None, "count": 70, "truncated": False, "pages_fetched": 1,
                "weeks": [{"week": 1704067200 + 604800 * i, "days": [1] * 7} for i in range(10)]}


def test_build_popularity_pseudonymous_rows_and_exclusions(tmp_path, monkeypatch):
    import oss_repo_checkup.client as client_mod
    import oss_repo_checkup.collect as collect_mod
    monkeypatch.setattr(client_mod, "Client", FakeClient)
    monkeypatch.setattr(collect_mod, "Collector", FakeCollector)
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    cands = [{"id": "pop-001", "repo": "demo_org/real", "label": True, "tier": "boosted-suspected", "source_ref": "s", "split": "dev"},
             {"id": "pop-002", "repo": "demo_org/gone", "label": False, "tier": "organic-control", "source_ref": "s", "split": "heldout"},
             {"id": "pop-003", "repo": "demo_org/nohist", "label": False, "tier": "organic-control", "source_ref": "s", "split": "dev"}]
    cp, out, ex = tmp_path / "c.json", tmp_path / "o.jsonl", tmp_path / "e.json"
    cp.write_text(json.dumps({"candidates": cands}), encoding="utf-8")
    res = EP.build(str(cp), str(out), str(ex), str(tmp_path / "cache"), log=lambda *a: None)
    assert res["collected_new"] == 1 and res["excluded"] == 2
    row = json.loads(out.read_text(encoding="utf-8").strip())
    assert row["id"] == "pop-001" and "demo_org/real" not in json.dumps(row) and "real" not in json.dumps(row["data"])
    assert len(row["data"]["daily"]) >= 10 and row["data"]["split"] == "dev"
    # 续跑：已采集/已排除的不再请求
    res2 = EP.build(str(cp), str(out), str(ex), str(tmp_path / "cache"), log=lambda *a: None)
    assert res2["collected_new"] == 0
    assert eval_main(["build-popularity", "--candidates", str(cp), "--out", str(out), "--excluded", str(ex), "--cache", str(tmp_path / "cache")]) == 0


def test_pii_guard_rejects_login_keys():
    with pytest.raises(ValueError):
        DS.validate_case(DS.Case("x", True, "c", {"login": "someone"}, "public-known"))
