import json
import os

import pytest

from oss_repo_checkup.eval import __main__ as EM
from oss_repo_checkup.eval import dataset as DS
from oss_repo_checkup.eval import runner as R
from oss_repo_checkup.eval.detectors import DETECTORS
from oss_repo_checkup.eval.metrics import confusion, prf, wilson

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_metrics_hand_computed():
    c = confusion([(True, True)] * 8 + [(True, False)] * 2 + [(False, True)] * 1 + [(False, False)] * 9)
    assert c == {"tp": 8, "fn": 2, "fp": 1, "tn": 9}
    m = prf(c)
    assert m["precision"] == round(8 / 9, 4) and m["recall"] == 0.8 and m["fpr"] == 0.1 and m["accuracy"] == 0.85
    assert prf(confusion([]))["precision"] is None  # 无样本 → 不假装有数
    lo, hi = wilson(8, 10)
    assert 0.49 < lo < 0.5 and 0.94 < hi < 0.95 and wilson(0, 0) is None
    assert wilson(0, 20)[0] == 0.0 and wilson(20, 20)[1] == 1.0


def test_synthetic_dataset_is_deterministic_and_balanced():
    a, b = DS.synthetic_spikes(40, 1), DS.synthetic_spikes(40, 1)
    assert DS.dataset_hash(a) == DS.dataset_hash(b) != DS.dataset_hash(DS.synthetic_spikes(40, 2))
    assert sum(c.label for c in a) == 10 and {c.category for c in a} == {"injected_burst", "organic_steady", "organic_growth", "organic_viral"}
    assert all(c.source == "synthetic" for c in a)


def test_pii_guard_rejects_identifying_fields_and_emails():
    for data in ({"login": "x"}, {"a": {"email": "e"}}, {"note": "someone@example.invalid"}, {"l": [{"avatar_url": "u"}]}):
        with pytest.raises(ValueError):
            DS.validate_case(DS.Case("c", True, "k", data))
    with pytest.raises(ValueError):
        DS.validate_case(DS.Case("c", 1, "k", {}))
    with pytest.raises(ValueError):
        DS.validate_case(DS.Case("c", True, "k", {}, source="scraped"))
    with pytest.raises(ValueError):
        DS.validate_case(DS.Case("", True, "k", {}))


def test_load_jsonl_roundtrip_and_error_has_line_number(tmp_path):
    good = tmp_path / "g.jsonl"
    good.write_text(json.dumps({"id": "1", "label": True, "data": {"daily": [1, 2]}}) + "\n\n" + json.dumps({"id": "2", "label": False, "data": {"daily": []}, "source": "manual"}) + "\n", encoding="utf-8")
    assert [c.id for c in DS.load_jsonl(str(good))] == ["1", "2"]
    bad = tmp_path / "b.jsonl"
    bad.write_text(json.dumps({"id": "1", "label": True, "data": {}}) + "\n" + json.dumps({"id": "2", "label": True, "data": {"email": "q"}}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"b.jsonl:2"):
        DS.load_jsonl(str(bad))


def test_star_spikes_detector_behaviour():
    flat = DS.Case("f", False, "flat", {"daily": [10, 11, 9, 10, 12, 10, 9, 11] * 8})
    burst = DS.Case("b", True, "burst", {"daily": [10, 11, 9, 10, 12, 10, 9, 11] * 7 + [10, 600, 10]})
    f = DETECTORS["star_spikes"]
    p = f["defaults"]
    assert f["fn"](flat, p)["flag"] is False and f["fn"](burst, p)["flag"] is True
    assert f["fn"](burst, {**p, "thr": 1e9})["flag"] is False  # 阈值确实起作用


def test_evaluate_and_record_files(tmp_path):
    cases = DS.synthetic_spikes(40, 3)
    rec = R.make_record("star_spikes", cases, "tiny")
    assert rec["n_cases"] == 40 and rec["dataset"]["positives"] == 10 and rec["confusion"]["tp"] + rec["confusion"]["fn"] == 10
    assert rec["metrics"]["recall"] is not None and set(rec["by_category"]) == {"injected_burst", "organic_steady", "organic_growth", "organic_viral"}
    base = R.write_record(rec, str(tmp_path))
    md = open(base.replace(".json", ".md"), encoding="utf-8").read()
    assert "评估记录" in md and "局限" in md and rec["params_hash"] in md
    # 评估记录里没有任何个人信息键
    assert not any(k in json.dumps(rec) for k in ("login", "email"))


def test_freeze_and_check_detect_threshold_change(tmp_path, monkeypatch):
    rec = R.make_record("star_spikes", DS.synthetic_spikes(40, 3), "tiny")
    rp = R.write_record(rec, str(tmp_path / "records"))
    fz = str(tmp_path / "frozen.json")
    R.freeze([rp], fz)
    assert R.check(fz, ["star_spikes"]) == []
    monkeypatch.setitem(DETECTORS["star_spikes"], "defaults", {**DETECTORS["star_spikes"]["defaults"], "thr": 9.0})
    probs = R.check(fz, ["star_spikes"])
    assert len(probs) == 1 and "默认阈值已变更" in probs[0]
    with pytest.raises(ValueError, match="不一致"):
        R.freeze([rp], fz)
    os.remove(rp)
    monkeypatch.undo()
    assert "不存在" in R.check(fz, ["star_spikes"])[0]
    assert "缺少" in R.check(str(tmp_path / "none.json"))[0]


def test_committed_thresholds_are_frozen_with_a_record():
    """CI 门：改了默认阈值而没重跑评估/没重新冻结 → 失败。"""
    assert R.check(os.path.join(ROOT, EM.FROZEN)) == []


def test_cli_run_freeze_check(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert EM.main(["list"]) == 0 and "star_spikes" in capsys.readouterr().out
    assert EM.main(["run", "--detector", "star_spikes", "--n", "40", "--param", "thr=4.0", "--out", "rec"]) == 0
    rp = "rec/star_spikes__synthetic-spikes-v1.json"
    assert json.load(open(rp))["params"]["thr"] == 4.0
    with pytest.raises(ValueError):
        EM.main(["freeze", rp, "--file", "fz.json"])  # 非默认参数不能冻结
    assert EM.main(["run", "--detector", "star_spikes", "--n", "40", "--out", "rec"]) == 0
    assert EM.main(["freeze", rp, "--file", "fz.json"]) == 0 and EM.main(["check", "--file", "fz.json", "--only", "star_spikes"]) == 0
    assert EM.main(["check", "--file", "nope.json"]) == 1
