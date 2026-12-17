import json
import shutil

from test_originality import _gen, _gen_other
from test_profile import make_repo

from oss_repo_checkup import competitors as CP
from oss_repo_checkup.eval import competitors as EC
from oss_repo_checkup.eval import originality as EO
from oss_repo_checkup.eval import runner as R
from oss_repo_checkup.eval.__main__ import main as eval_main

META = {"id": 1, "description": "A fast http client library for python", "language": "Python", "topics": ["http", "client", "python"]}


def test_keywords_queries_and_scores():
    assert "http" in CP.keywords("A fast http client library for python") or "client" in CP.keywords("A fast http client library for python")
    qs = dict(CP.build_queries(META))
    assert "topic:http topic:client language:Python" in qs["topics"] and qs["topics2"].startswith("topic:python") and "in:description,readme" in qs["keywords"]
    assert CP.build_queries({"description": None, "topics": []}) == []
    assert CP.build_queries(META, {"topic_queries": 0, "keyword_queries": 0}) == []
    c = CP.tfidf_cosines("http client for python", ["python http client", "bake bread recipe", ""])
    assert c[0] > 0.8 and c[1] == 0.0 and c[2] == 0.0


def test_rank_orders_by_similarity_and_marks_readme_use():
    cands = [{"id": 1, "full_name": "demo_org/a", "description": "bread recipes", "topics": [], "language": "Go", "stargazers_count": 9000},
             {"id": 2, "full_name": "demo_org/b", "description": "http client for python", "topics": ["http", "client"], "language": "Python", "stargazers_count": 10}]
    rows = CP.rank(META, "an http client for python", cands, {2: "http client python library"})
    assert rows[0]["id"] == 2 and rows[0]["readme_used"] and not rows[1]["readme_used"]
    assert CP.pre_score(META, cands[1]) > CP.pre_score(META, cands[0])
    assert CP.rank(META, None, [], {}) == []


def test_competitor_recall_detector_and_summary():
    cases = []
    for i, r in enumerate([1, 5, 11, None]):
        cases.append(EC.DS.Case(f"c{i}", True, "recognized-competitor", {"target_repo": "target_org/r", "competitor_repo": f"comp_org/{i}", "rank": r}, "manual"))
    rec = R.make_record("competitor_recall", cases, "t")
    assert rec["confusion"]["tp"] == 2 and rec["extra"]["pool_coverage"] == [3, 4]


class FakeClient:
    stats = {"core_calls": 0}

    def __init__(self, cache, token=None, log=None, **kw):
        pass

    def refresh_rate(self):
        return {}


class FakeCollector:
    def __init__(self, c, o, r, plan, log=None):
        self.r = r
        self.base = f"/repos/{o}/{r}"

    def meta(self):
        if self.r == "gone":
            raise RuntimeError("404")
        return META

    def readme(self, path):
        return "http client"

    def competitor_candidates(self, meta, p):
        return {"queries": ["q"], "pool_size": 2, "readmes": {2: "http client python"},
                "cands": [{"id": 2, "full_name": "Demo_Org/Client", "description": "http client", "topics": ["http"], "language": "Python", "stargazers_count": 5},
                          {"id": 3, "full_name": "other_org/other", "description": "bread", "topics": [], "language": "Go", "stargazers_count": 1}]}


def test_build_competitors_with_fakes(tmp_path, monkeypatch):
    import oss_repo_checkup.client as client_mod
    import oss_repo_checkup.collect as collect_mod
    monkeypatch.setattr(client_mod, "Client", FakeClient)
    monkeypatch.setattr(collect_mod, "Collector", FakeCollector)
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    tp = tmp_path / "t.json"
    tp.write_text(json.dumps({"targets": [{"repo": "demo_org/real", "expected": [["demo_org/client"], ["no_org/where", "also_org/no"]]}, {"repo": "demo_org/gone", "expected": [["sample_owner/b"]]}]}), encoding="utf-8")
    out, top = tmp_path / "o.jsonl", tmp_path / "top.json"
    res = EC.build(str(tp), str(out), str(top), str(tmp_path / "c"), log=lambda *a: None)
    rows = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    assert res["cases_new"] == 2 and "demo_org/gone" in res["skipped"] and [r["data"]["rank"] for r in rows] == [1, None]
    assert json.loads(top.read_text(encoding="utf-8"))["demo_org/real"]["top"][0]["repo"] == "Demo_Org/Client"
    assert EC.build(str(tp), str(out), str(top), str(tmp_path / "c"), log=lambda *a: None)["cases_new"] == 0  # 续跑跳过已完成
    assert eval_main(["build-competitors", "--targets", str(tp), "--out", str(out), "--top", str(top), "--cache", str(tmp_path / "c")]) == 0


def test_build_code_similarity_and_detectors(tmp_path):
    clones = tmp_path / "clones"
    clones.mkdir()
    for i, code in enumerate([_gen(1, 60), _gen_other(2, 400), _gen(3, 60)]):
        d = tmp_path / f"w{i}"
        d.mkdir()
        p = make_repo(d, {"src/m.py": code})
        shutil.copytree(p, clones / f"r{i}.git")
    out = tmp_path / "cs.jsonl"
    res = EO.build_code_similarity(str(clones), str(out), n_sources=3, min_files=1, log=lambda *a: None)
    assert res["n_sources"] == 3 and res["n_cases"] == 3 * 4 + 3
    cases = EO.DS.load_jsonl(str(out))
    assert all("src" not in json.dumps(c.data) for c in cases)
    rec = R.make_record("code_similarity", cases, "t")
    cats = rec["by_category"]
    assert cats["copy-obfuscated"]["flag_rate"] >= 0.66 and cats["copy-moved-renamed"]["flag_rate"] >= 0.66 and cats["neg-cross-lang"]["flagged"] == 0 if "neg-cross-lang" in cats else True
    assert eval_main(["build-codesim", "--clones", str(clones), "--out", str(tmp_path / "cs2.jsonl")]) == 0


def test_history_detector_and_synthetic():
    cases = EO.synthetic_history(120, 5)
    assert {c.category for c in cases} >= {"squashed", "imported", "mass-same-ts", "organic", "young-normal"}
    rec = R.make_record("history_flags", cases, "t")
    assert rec["metrics"]["recall"] == 1.0 and rec["metrics"]["fpr"] == 0.0
