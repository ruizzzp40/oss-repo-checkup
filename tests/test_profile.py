import json
import os
import subprocess

import pytest

from oss_repo_checkup import profile as PF
from oss_repo_checkup.gitclone import list_tree, read_blobs

TEXTS = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "license_texts.json"), encoding="utf-8"))
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x.invalid", "GIT_CONFIG_GLOBAL": "/dev/null"}
README = "# Foo\n\n> A tool\n\n## Features\n- Fast parsing of things\n- Plugin system\n\n## Install\n\n    pip install foo\n\nSet FOO_API_KEY to your key.\n"
PYPROJECT = '[project]\nname="foo"\nlicense = "MIT"\ndependencies=["requests"]\n[project.scripts]\nfoo="foo.cli:main"\n'


def make_repo(tmp_path, files, binaries=None):
    d = str(tmp_path / "repo")
    os.makedirs(d)

    def sh(*a):
        subprocess.run(a, cwd=d, check=True, capture_output=True, env=ENV)
    sh("git", "init", "-q", "-b", "main")
    for p, t in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, p)) or d, exist_ok=True)
        with open(os.path.join(d, p), "w", encoding="utf-8") as f:
            f.write(t)
    for p, b in (binaries or {}).items():
        os.makedirs(os.path.dirname(os.path.join(d, p)) or d, exist_ok=True)
        with open(os.path.join(d, p), "wb") as f:
            f.write(b)
    sh("git", "add", "-A")
    sh("git", "commit", "-qm", "i")
    return d + "/.git"


META = {"license": {"spdx_id": "MIT", "name": "MIT"}, "description": "A tool", "default_branch": "main", "archived": False}
OPEN_CORE = {"LICENSE": TEXTS["MIT"], "README.md": README, "pyproject.toml": PYPROJECT, "foo/cli.py": "def main():\n    pass\n", "ee/LICENSE": "Foo Enterprise License. All rights reserved. Proprietary.",
             **{f"ee/f{i}.py": "x=1\n" for i in range(6)}, "tests/test_a.py": "def test_a(): pass\n", ".github/workflows/ci.yml": "on: push\n"}


def test_list_tree_and_read_blobs(tmp_path):
    repo = make_repo(tmp_path, {"a.txt": "hello", "b/c.txt": "x" * 100})
    ents = {e["path"]: e for e in list_tree(repo)}
    assert set(ents) == {"a.txt", "b/c.txt"} and ents["b/c.txt"]["size"] == 100
    got = read_blobs(repo, [ents["a.txt"]["sha"], ents["b/c.txt"]["sha"]], head_bytes=10)
    assert got[ents["a.txt"]["sha"]] == b"hello" and len(got[ents["b/c.txt"]["sha"]]) == 10
    assert read_blobs(repo, []) == {}


def test_collect_profile_open_core_and_claims_verify(tmp_path):
    repo = make_repo(tmp_path, OPEN_CORE, {"bin/tool": b"\x7fELF" + b"\x00" * 100})
    prof = PF.collect_profile(repo, "foo", "foo", META, {"releases": []})
    assert prof["license"]["state"] == "open" and prof["license"]["api_agrees"] is True
    assert prof["open_core"]["dirs"][0]["dir"] == "ee" and prof["open_core"]["license_in_dir"] == ["ee/LICENSE"]
    assert prof["classification"]["class"] == "open_core_cloud"
    assert prof["binaries"]["n_exec_nonbenign"] == 1
    assert prof["verification"]["n"] >= 8 and prof["verification"]["supported"] == prof["verification"]["n"]
    ids = [c["id"] for g in ("features", "strengths", "weaknesses") for c in prof["claims"][g]]
    assert "S-ci" in ids and "W-binaries" in ids
    json.dumps(prof)


def test_public_view_has_no_paths_or_text(tmp_path):
    repo = make_repo(tmp_path, OPEN_CORE)
    prof = PF.collect_profile(repo, "foo", "foo", META, {"releases": []})
    pv = json.dumps(PF.public_view(prof), ensure_ascii=False)
    for secret in ("ee/LICENSE", "Fast parsing", "foo/cli.py", "FOO_API_KEY", "pyproject.toml", "A tool", "C-foo"):
        assert secret not in pv
    assert PF.public_view(None) is None


def test_tampered_claim_fails_verification(tmp_path):
    from oss_repo_checkup import features as FT
    repo = make_repo(tmp_path, OPEN_CORE)
    prof = PF.collect_profile(repo, "foo", "foo", META, {"releases": []})
    claims = json.loads(json.dumps(prof["claims"]))
    claims["features"][0]["evidence"] = [{"t": "file", "path": "no/such/file.py"}]
    claims["features"][1]["evidence"] = []
    r = FT.verify_claims(claims, [e["path"] for e in list_tree(repo)], lambda p: None, {})
    assert {claims["features"][0]["id"], claims["features"][1]["id"]} <= {u["id"] for u in r["unsupported"]}
    assert all(u["reason"] for u in r["unsupported"])


def _prof(state, ids=(), kinds=None, oc=None, nb=0, hits=(), selfhost=False):
    return {"license": {"state": state, "primary_ids": list(ids), "kinds": kinds or {}}, "open_core": oc or {}, "binaries": {"n_exec_nonbenign": nb},
            "cloud": {"hits": [{"kind": h} for h in hits], "selfhost": selfhost}}


@pytest.mark.parametrize("prof,cls", [
    (_prof(None), "unknown"),
    (_prof("proprietary"), "closed_binary"),
    (_prof("source_available", ["BUSL-1.1"], {"BUSL-1.1": "source_available"}), "source_available"),
    (_prof("none"), "no_license"),
    (_prof("none", nb=3), "closed_binary"),
    (_prof("custom"), "custom"),
    (_prof("open", ["MIT"], oc={"dirs": [{"dir": "ee"}], "license_in_dir": ["ee/LICENSE"]}), "open_core_cloud"),
    (_prof("open", ["MIT"], oc={"dirs": [{"dir": "ee"}], "root_mentions": True}), "open_core_cloud"),
    (_prof("open", ["MIT"], oc={"dirs": [{"dir": "ee"}]}), "open"),
    (_prof("open", ["MIT"], nb=4), "closed_binary"),
    (_prof("open", ["MIT"], hits=["vendor_key"]), "open_core_cloud"),
    (_prof("open", ["MIT"], hits=["vendor_key"], selfhost=True), "open"),
    (_prof("open", ["MIT"]), "open"),
])
def test_classify_rules(prof, cls):
    r = PF.classify(prof)
    assert r["class"] == cls and r["reasons"]
