from oss_repo_checkup import openness as OP
from oss_repo_checkup.profile import DEFAULT_PARAMS as P


def test_magic_kinds():
    assert OP.magic_kind(b"\x7fELF....", "a")[0] == "elf"
    assert OP.magic_kind(b"PK\x03\x04", "a.zip")[0] == "zip"
    assert OP.magic_kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x34", "A.class")[0] == "java_class"
    assert OP.magic_kind(b"\x00asm", "a.wasm")[0] == "wasm"
    assert OP.magic_kind(b"hello", "a.txt") == (None, None)


def test_classify_binaries_benign_paths_and_unread_heads():
    ents = [{"path": "bin/tool", "size": 10, "sha": "a"}, {"path": "tests/x.so", "size": 10, "sha": "b"}, {"path": "lib/a.zip", "size": 5, "sha": "c"},
            {"path": "fw/blob.bin", "size": 9, "sha": "d"}, {"path": "gradle/wrapper/gradle-wrapper.jar", "size": 9, "sha": "e"}]
    heads = {"a": b"\x7fELF", "b": b"\x7fELF", "c": b"PK\x03\x04", "e": b"PK\x03\x04"}
    r = OP.classify_binaries(ents, heads, P)
    assert r["n_exec_nonbenign"] == 2 and r["n_exec_benign"] == 2 and r["n_archives"] == 1 and r["unread_heads"] == 1
    assert {e["path"] for e in r["examples"]} == {"bin/tool", "fw/blob.bin"}
    r2 = OP.classify_binaries([{"path": "x.bin", "size": 3, "sha": "z"}], {"z": b"ab\x00cd"}, P)
    assert r2["by_kind"] == {"bin_ext": 1}


def test_release_assets_summary():
    r = OP.release_assets_summary([{"assets": [{"name": "a.exe"}, {"name": "a.sha256"}]}, {"draft": True, "assets": [{"name": "z.exe"}]}], [".github/workflows/ci.yml"])
    assert r["n_releases"] == 1 and r["n_binary_assets"] == 1 and r["n_integrity_assets"] == 1 and r["has_ci_config"] is True
    assert OP.release_assets_summary([], None)["has_ci_config"] is None


def test_open_core_markers():
    paths = ["ee/LICENSE"] + [f"ee/f{i}.py" for i in range(6)] + ["src/x.py"]
    lic = [{"path": "ee/LICENSE", "custom": False, "proprietary": True, "ids": []}]
    r = OP.open_core_markers(paths, lic, ["Portions of this software are licensed as follows: ee/"], P)
    assert r["dirs"][0]["dir"] == "ee" and r["license_in_dir"] == ["ee/LICENSE"] and r["root_mentions"]
    assert OP.open_core_markers(["ee/a.py"], [], [], P)["dirs"] == []


def test_cloud_hints_vendor_key_account_and_selfhost():
    docs = [{"path": "README.md", "text": "Set FOO_API_KEY.\nYou need to create an account.\nsee self-host docs\nThis is cloud-only."},
            {"path": ".env.example", "text": "FOO_API_KEY=\nsign up for an account"}]
    r = OP.cloud_hints("foo", "foo", docs, P)
    kinds = [h["kind"] for h in r["hits"]]
    assert kinds.count("vendor_key") == 2 and "account_phrase" in kinds and "hosted_only" in kinds
    assert r["selfhost"]
    # 与项目无关的密钥前缀不算
    assert OP.cloud_hints("bar", "bar", [{"path": "README.md", "text": "export OPENAI_API_KEY=x"}], P)["hits"] == []
