import json

from oss_repo_checkup.eval import profile as EP
from oss_repo_checkup.eval.__main__ import main as eval_main
from oss_repo_checkup.eval.detectors import DETECTORS


def row(i, label, state, ids=("MIT",), kinds=None, oc=None, nb=0, api="MIT", agree=True, ver=(5, 5, 4, 4)):
    return {"id": f"prof-{i:03d}", "repo": f"o{i}/r{i}", "label": label, "label_rationale": "x", "label_source_kind": "public-known",
            "inputs": {"license": {"state": state, "primary_ids": list(ids), "kinds": kinds or {}},
                       "open_core": oc or {"dirs": [], "license_in_dir": False, "root_mentions": False}, "binaries": {"n_exec_nonbenign": nb}, "cloud": {"hits": [], "selfhost": False}},
            "license_check": {"api": api, "mine": list(ids), "agree": agree},
            "verification": {"features": {"n": ver[0], "supported": ver[1]}, "proscons": {"n": ver[2], "supported": ver[3]}}}


ROWS = [row(1, "open", "open"), row(2, "open", "open"),
        row(3, "source_available", "source_available", ("BUSL-1.1",), {"BUSL-1.1": "source_available"}),
        row(4, "open_core_cloud", "open", oc={"dirs": [{"dir": "ee"}], "license_in_dir": True, "root_mentions": False}),
        row(5, "closed_binary", "none", ids=(), api=None, agree=None),  # 无许可无二进制 → no_license（已知局限，计入误分类）
        row(6, "closed_binary", "proprietary", ids=(), api="NOASSERTION", agree=None, ver=(5, 4, 4, 4))]


def test_confusion_and_per_class():
    m = EP.confusion_matrix([("open", "open"), ("open", "custom"), ("closed_binary", "no_license")])
    assert m["open"]["open"] == 1 and m["open"]["custom"] == 1 and m["closed_binary"]["no_license"] == 1
    pc = EP.per_class(m)
    assert pc["open"]["recall"] == 0.5 and pc["open"]["precision"] == 1.0
    assert pc["closed_binary"]["recall"] == 0.0 and pc["closed_binary"]["precision"] is None
    assert pc["source_available"]["recall"] is None


def test_make_record_and_markdown(tmp_path):
    ds = tmp_path / "profile-test.jsonl"
    ds.write_text("\n".join(json.dumps(r) for r in ROWS) + "\n", encoding="utf-8")
    rec = EP.make_record(EP.load_rows(str(ds)), str(ds))
    mc = rec["multiclass"]
    assert rec["n_cases"] == 6 and mc["accuracy"] == round(5 / 6, 4)
    assert mc["failures"][0]["repo"] == "o5/r5" and mc["failures"][0]["pred"] == "no_license"
    assert mc["per_class"]["closed_binary"]["recall"] == 0.5
    assert rec["license_agreement"] == {"n": 4, "agree": 4, "rate": 1.0, "disagree": []}
    assert rec["evidence_support"]["features"] == {"n": 30, "supported": 29, "rate": round(29 / 30, 4)}
    assert rec["params_hash"].startswith("sha256:") and rec["dataset"]["hash"].startswith("sha256:")
    path = EP.write_record(rec, str(tmp_path / "rec"))
    md = open(path.replace(".json", ".md"), encoding="utf-8").read()
    assert "混淆矩阵" in md and "o5/r5" in md and "局限" in md


def test_detector_registered_and_run_cli(tmp_path, capsys):
    assert "profile_class" in DETECTORS
    ds = tmp_path / "p.jsonl"
    ds.write_text("\n".join(json.dumps(r) for r in ROWS) + "\n", encoding="utf-8")
    assert eval_main(["run", "--detector", "profile_class", "--dataset-file", str(ds), "--out", str(tmp_path / "o")]) == 0
    assert "accuracy=" in capsys.readouterr().out
    out = DETECTORS["profile_class"]["fn"](type("C", (), {"data": {"inputs": ROWS[0]["inputs"]}})(), DETECTORS["profile_class"]["defaults"])
    assert out["class"] == "open"


def test_classify_inputs_roundtrip():
    prof = {"license": {"state": "open", "primary_ids": ["MIT"], "kinds": {"MIT": "osi"}, "files_detail": [{"path": "LICENSE"}]},
            "open_core": {"dirs": [{"dir": "ee", "n_files": 9}], "license_in_dir": ["ee/LICENSE"], "root_mentions": False},
            "binaries": {"n_exec_nonbenign": 2, "examples": [{"path": "x"}]}, "cloud": {"hits": [{"kind": "vendor_key", "path": "README.md"}], "selfhost": []}}
    inp = EP.classify_inputs(prof)
    assert inp["open_core"] == {"dirs": [{"dir": "ee"}], "license_in_dir": True, "root_mentions": False}
    assert "path" not in json.dumps(inp["cloud"]) and inp["binaries"] == {"n_exec_nonbenign": 2}
