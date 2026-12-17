import json
import os

import pytest

from oss_repo_checkup import licensing as LC

TEXTS = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "license_texts.json"), encoding="utf-8"))


@pytest.mark.parametrize("spdx", sorted(TEXTS))
def test_identify_standard_texts(spdx):
    ids = [i for i, _ in LC.identify_text(TEXTS[spdx])["ids"]]
    assert ids, spdx
    assert LC.family(spdx) in {LC.family(i) for i in ids}


def test_identify_proprietary_empty_and_known_source_available():
    r = LC.identify_text("All rights reserved. Proprietary software, no license is granted.")
    assert r["custom"] and not r["ids"]
    assert LC.identify_text("hello")["empty"]
    assert [i for i, _ in LC.identify_text("Business Source License 1.1\nLicensor: X")["ids"]] == ["BUSL-1.1"]


def test_expression_normalization_and_kinds():
    assert LC.split_expression("MIT OR (Apache-2.0 AND GPL-3.0-only)") == ["MIT", "Apache-2.0", "GPL-3.0-only"]
    assert LC.normalize_id("apache 2.0") == "Apache-2.0"
    assert LC.normalize_id("GPLv3") == "GPL-3.0"
    assert LC.family("GPL-3.0-or-later") == LC.family("GPL-3.0-only") == "GPL-3.0"
    assert LC.is_osi("MIT") is True
    assert LC.kind_of("BUSL-1.1") == "source_available"
    assert LC.kind_of("MIT") == "osi" and LC.openness("CC0-1.0") == "open"


def test_license_and_manifest_file_names():
    assert LC.is_license_file("LICENSE.md") and LC.is_license_file("ee/LICENSE") and LC.is_license_file("COPYING")
    assert not LC.is_license_file("src/notice.txt") and not LC.is_license_file("src/main.py")
    assert LC.is_manifest("a/package.json") and not LC.is_manifest("a/readme.md")


@pytest.mark.parametrize("path,text,ids", [
    ("package.json", '{"name":"x","license":"MIT"}', ["MIT"]),
    ("Cargo.toml", '[package]\nname="x"\nlicense = "MIT OR Apache-2.0"\n', ["Apache-2.0", "MIT"]),
    ("pyproject.toml", '[project]\nname="x"\nlicense = "Apache-2.0"\n', ["Apache-2.0"]),
    ("setup.py", "setup(name='x', license='BSD')", ["BSD-3-Clause"]),
    ("pom.xml", "<project><licenses><license><name>Apache License 2.0</name></license></licenses></project>", ["Apache-2.0"]),
    ("composer.json", '{"license":"MIT"}', ["MIT"]),
    ("setup.cfg", "[metadata]\nlicense = MIT\n", ["MIT"]),
])
def test_parse_manifest(path, text, ids):
    assert sorted(LC.parse_manifest(path, text)["ids"]) == ids


def test_header_ids():
    assert LC.header_ids("# SPDX-License-Identifier: MIT\n") == ["MIT"]
    assert LC.header_ids("nothing here") == []


def _f(path, ids, prop=False, custom=False):
    return {"path": path, "depth": path.count("/"), "ids": [(i, "full") for i in ids], "proprietary": prop, "custom": custom}


NOHDR = {"sampled": 0, "with_spdx": 0, "ids": {}}


def test_evaluate_states():
    assert LC.evaluate({"spdx_id": "MIT"}, [_f("LICENSE", ["MIT"])], [], NOHDR)["state"] == "open"
    assert LC.evaluate(None, [], [], NOHDR)["state"] == "none"
    assert LC.evaluate(None, [_f("LICENSE", [], prop=True)], [], NOHDR)["state"] == "proprietary"
    assert LC.evaluate(None, [_f("LICENSE", [], custom=True)], [], NOHDR)["state"] == "custom"
    assert LC.evaluate(None, [_f("LICENSE", ["BUSL-1.1"])], [], NOHDR)["state"] == "source_available"


def test_evaluate_conflicts_and_multiple():
    r = LC.evaluate({"spdx_id": "Apache-2.0"}, [_f("LICENSE", ["MIT"])], [], NOHDR)
    assert r["api_agrees"] is False and r["signals"]
    r = LC.evaluate({"spdx_id": "MIT"}, [_f("LICENSE", ["MIT"]), _f("COPYING", ["GPL-3.0"])], [], NOHDR)
    assert any("多个" in s["text"] or "multiple" in s["kind"] for s in r["signals"])
    r = LC.evaluate({"spdx_id": "MIT"}, [_f("LICENSE", ["MIT"])], [{"path": "package.json", "kind": "npm", "raw": ["GPL-3.0"], "ids": ["GPL-3.0"], "references_file": False}], NOHDR)
    assert r["signals"]
