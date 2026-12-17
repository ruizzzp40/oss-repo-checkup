import struct

import pytest
from test_profile import make_repo

from oss_repo_checkup import gitclone as G
from oss_repo_checkup import licensing as LC
from oss_repo_checkup import openness as OP


def _pe():
    h = bytearray(b"MZ" + b"\x00" * 0x7E)
    h[0x3C:0x40] = struct.pack("<I", 0x40)
    h[0x40:0x44] = b"PE\x00\x00"
    return bytes(h)


@pytest.mark.parametrize("head,path,kind", [
    (_pe(), "a.dll", "pe"), (b"\xfe\xed\xfa\xcf", "a", "macho"), (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "a", "macho"), (b"dex\n035", "classes.dex", "dex"),
    (b"!<arch>\nxx", "liba.a", "ar_lib"), (b"PK\x03\x04", "a.jar", "jar"), (b"\x1f\x8b\x08", "a.gz", "gzip"), (b"BZh9", "a.bz2", "bzip2"), (b"\xfd7zXZ\x00", "a.xz", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "a.7z", "7z"), (b"Rar!\x1a", "a.rar", "rar"), (b"\x00\x00\r\n\x00", "a.pyc", "pyc"), (b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x00\x02", "a", "elf"),
])
def test_more_magic_kinds(head, path, kind):
    assert OP.magic_kind(head, path)[0] == kind


def test_pe_without_pe_header_is_not_a_binary():
    assert OP.magic_kind(b"MZ" + b"\x00" * 0x7E, "a.exe") == (None, None)


def test_more_manifests():
    assert LC.parse_manifest("composer.json", "{bad") is None
    assert LC.parse_manifest("composer.json", '{"license": ["MIT", "Apache-2.0"]}')["ids"] == ["Apache-2.0", "MIT"]
    assert LC.parse_manifest("x.gemspec", "s.license = 'MIT'")["ids"] == ["MIT"]
    assert LC.parse_manifest("README.md", "x") is None
    assert LC.parse_manifest("package.json", '{"license": "SEE LICENSE IN LICENSE"}')["references_file"] is False


def _f(path, ids, prop=False, custom=False):
    return {"path": path, "depth": path.count("/"), "ids": [(i, "full") for i in ids], "proprietary": prop, "custom": custom}


def test_evaluate_more_signals():
    m = [{"path": "package.json", "kind": "npm", "raw": ["GPL-3.0"], "ids": ["GPL-3.0"], "references_file": False}]
    r = LC.evaluate({"spdx_id": "MIT"}, [_f("LICENSE", ["MIT"])], m, {"sampled": 0, "with_spdx": 0, "ids": {}})
    assert "conflict_manifest" in {s["kind"] for s in r["signals"]}
    h = LC.evaluate({"spdx_id": "MIT"}, [_f("LICENSE", ["MIT"])], [], {"sampled": 5, "with_spdx": 5, "ids": {"GPL-3.0": 4}})
    assert "conflict_header" in {s["kind"] for s in h["signals"]}
    cc = LC.evaluate(None, [_f("LICENSE", ["MIT", "LicenseRef-Commons-Clause"])], [], {"sampled": 0, "with_spdx": 0, "ids": {}})
    assert "commons_clause" in {s["kind"] for s in cc["signals"]}
    none = LC.evaluate(None, [], [], {"sampled": 0, "with_spdx": 0, "ids": {}})
    assert none["state"] == "none" and none["signals"][0]["kind"] == "no_license"
    assert LC.evaluate({"spdx_id": "NOASSERTION"}, [], [], {"sampled": 0, "with_spdx": 0, "ids": {}})["state"] in ("none", "custom")


def test_git_read_timeout_and_failure_become_runtime_errors(tmp_path):
    repo = make_repo(tmp_path, {"a.txt": "x"})
    with pytest.raises(RuntimeError, match="失败"):
        G.git_read(repo, ["cat-file", "-p", "deadbeef"])
    with pytest.raises(ValueError, match="上限"):
        G.git_read(repo, ["cat-file", "-p", "HEAD"], max_output=3)
    assert G.head_of(str(tmp_path / "nope")) is None


def test_read_blobs_skips_missing_and_times_out(tmp_path):
    repo = make_repo(tmp_path, {"a.txt": "hello"})
    sha = G.list_tree(repo)[0]["sha"]
    got = G.read_blobs(repo, ["0" * 40, sha])
    assert list(got) == [sha]
    with pytest.raises(Exception):  # noqa: B017,PT011  超时 → TimeoutExpired
        G.read_blobs(repo, [sha], timeout_s=-1)
