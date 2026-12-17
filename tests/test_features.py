import pytest

from oss_repo_checkup import features as FT

README = """Foo Project
===========

Foo is a fast parser for the things that you need to parse every day.

## Features

- Blazing fast parsing of things
- Plugin system for extensions
    - nested ignored detail line
1. Numbered feature item here
```
- inside a fence is ignored
```

## Install

pip install foo
"""


def test_parse_readme_setext_title_tagline_features_and_fences():
    r = FT.parse_readme(README)
    assert r["title"] == "Foo Project" and r["has_install"] and r["code_fences"] == 1
    assert r["tagline"]["text"].startswith("Foo is a fast parser")
    assert [f["text"] for f in r["features"]][:2] == ["Blazing fast parsing of things", "Plugin system for extensions"]
    assert all("inside a fence" not in f["text"] for f in r["features"])
    assert r["feature_heading"]["text"] == "Features"
    assert FT.parse_readme("")["features"] == [] and FT.parse_readme(None)["title"] is None


def test_parse_readme_feature_limit_and_no_feature_section():
    many = "# T\n\n## Features\n" + "\n".join(f"- feature number {i}" for i in range(30))
    assert len(FT.parse_readme(many, 5)["features"]) == 5
    assert FT.parse_readme("# T\n\nsome text only\n")["feature_heading"] is None


def test_cli_entries_from_manifests_and_sources():
    man = {"pyproject.toml": '[project.scripts]\nfoo = "foo.cli:main"\n', "package.json": '{"bin": {"foo-js": "a.js"}}', "Cargo.toml": '[[bin]]\nname = "foo-rs"\npath="x"\n',
           "setup.py": "entry_points={'console_scripts': ['foo-old = foo.cli:main']}"}
    src = {"cli.py": "sub.add_parser('init')\n@app.command('run')\ndef run(): pass\n", "cmd/root.go": 'var c = &cobra.Command{Use: "serve [flags]"}\n'}
    names = {(e["kind"], e["name"]) for e in FT.cli_entries(man, src)}
    assert {("console_script", "foo"), ("npm_bin", "foo-js"), ("cargo_bin", "foo-rs"), ("console_script", "foo-old"), ("subcommand", "init"), ("subcommand", "run"), ("subcommand", "serve")} <= names


def test_cmd_dirs_and_dep_counts():
    assert FT.cmd_dirs(["cmd/a/main.go", "cmd/b/main.go", "cmd/x.go", "src/a.go"]) == ["a", "b"]
    man = {"package.json": '{"dependencies": {"a": "1", "b": "2"}}', "requirements.txt": "# c\nrequests\n-e .\nflask\n", "go.mod": "module x\nrequire github.com/a/b v1.2.3\n",
           "Cargo.toml": "[dependencies]\nserde = 1\nanyhow = 1\n", "pyproject.toml": 'dependencies = ["a", "b", "c"]\n', "bad/package.json": "{not json"}
    got = {d["path"]: d["count"] for d in FT.dep_counts(man)}
    assert got["package.json"] == 2 and got["requirements.txt"] == 2 and got["go.mod"] == 1 and got["Cargo.toml"] == 2 and got["pyproject.toml"] == 3 and "bad/package.json" not in got


def _info(**kw):
    paths = ["README.md", "LICENSE", "src/a.py", "tests/test_a.py", "tests/test_b.py", "tests/test_c.py", ".github/workflows/ci.yml", "docs/a.md", "docs/b.md", "docs/c.md", "docs/d.md", "docs/e.md",
             "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "poetry.lock", "cmd/tool/main.go"]
    base = {"paths": paths, "readme": {"path": "README.md", "parsed": FT.parse_readme(README)}, "cli": [{"kind": "console_script", "name": "foo", "path": "pyproject.toml", "line": 2, "quote": "foo = x"}],
            "cmd_dirs": ["tool"], "deps": [{"path": "pyproject.toml", "count": 3}], "tree": {"lang_files": {"Python": 2}}, "meta": {"topics": ["parser"]},
            "license": {"state": "open", "primary_ids": ["MIT"], "files": ["LICENSE"]}, "binaries": {"n_exec_nonbenign": 0, "examples": []}, "activity": None, "scorecard": None}
    base.update(kw)
    return base


def ids(c, g):
    return {x["id"] for x in c[g]}


def test_build_claims_strengths():
    c = FT.build_claims(_info())
    assert {"S-tests", "S-ci", "S-docs", "S-changelog", "S-contrib", "S-security-policy", "S-lockfile", "S-license"} <= ids(c, "strengths")
    assert {"F-tagline", "F-1", "C-foo", "D-tool", "F-lang", "F-topics"} <= ids(c, "features")


def test_build_claims_weaknesses_and_undetermined():
    info = _info(paths=["src/a.py"], readme=None, license={"state": "none"}, binaries={"n_exec_nonbenign": 2, "examples": [{"path": "bin/x"}]})
    c = FT.build_claims(info)
    assert {"W-tests", "W-ci", "W-readme", "W-license", "W-binaries"} <= ids(c, "weaknesses")
    assert c["undetermined"][0]["id"] == "F-list"
    rust = FT.build_claims(_info(paths=["Cargo.toml", "src/lib.rs"], readme={"path": "README.md", "parsed": FT.parse_readme("# T\n\nshort\n")}))
    assert "W-tests" not in ids(rust, "weaknesses") and any(u["id"] == "W-tests" for u in rust["undetermined"]) and "W-docs" in ids(rust, "weaknesses")
    assert any(u["id"] == "F-list" for u in rust["undetermined"])
    for st in ("source_available", "proprietary"):
        assert "W-license-nonopen" in ids(FT.build_claims(_info(license={"state": st, "primary_ids": ["X"], "files": ["LICENSE"]})), "weaknesses")
    assert "W-license-custom" in ids(FT.build_claims(_info(license={"state": "custom", "primary_ids": [], "files": ["LICENSE"]})), "weaknesses")


def test_build_claims_activity_and_scorecard():
    act = {"inputs": {"bus_factor": 4, "authors_90d": 5, "commits_12m": 100, "age_days": 3, "archived": False}, "result": {"level": "active"},
           "response": {"sufficient": True, "unanswered_ratio": 0.1, "median_days": 1.0, "n": 20}, "release": {"n": 8, "latest_age_days": 30}}
    c = FT.build_claims(_info(activity=act, scorecard=8.0))
    assert {"S-maintainers", "S-active", "S-response", "S-releases", "S-scorecard"} <= ids(c, "strengths")
    bad = {"inputs": {"bus_factor": 1, "authors_90d": 1, "commits_12m": 50, "age_days": 900, "archived": False}, "result": {"level": "abandoned"},
           "response": {"sufficient": True, "unanswered_ratio": 0.8, "median_days": 40.0, "n": 20}, "release": {}}
    w = FT.build_claims(_info(activity=bad, scorecard=2.0))
    assert {"W-bus-factor", "W-stale", "W-response", "W-scorecard"} <= ids(w, "weaknesses")
    arch = dict(bad, inputs=dict(bad["inputs"], archived=True))
    assert "W-archived" in ids(FT.build_claims(_info(activity=arch)), "weaknesses")


@pytest.mark.parametrize("ev,ok", [
    ({"t": "file", "path": "a.py"}, True), ({"t": "file", "path": "zz"}, False),
    ({"t": "line", "path": "a.py", "l1": 1, "l2": 1, "quote": "hello  world"}, True),
    ({"t": "line", "path": "a.py", "l1": 1, "l2": 1, "quote": "nope"}, False),
    ({"t": "line", "path": "a.py", "l1": 9, "l2": 9, "quote": "x"}, False),
    ({"t": "line", "path": "zz", "l1": 1, "l2": 1, "quote": "x"}, False),
    ({"t": "line", "path": "b.py", "l1": 1, "l2": 1, "quote": "x"}, False),
    ({"t": "count", "patterns": [r"\.py$"], "n": 3, "examples": ["a.py"]}, True),
    ({"t": "count", "patterns": [r"\.py$"], "n": 2, "examples": ["a.py"]}, False),
    ({"t": "absent", "patterns": [r"\.rs$"]}, True), ({"t": "absent", "patterns": [r"\.py$"]}, False),
    ({"t": "metric", "key": "meta.stars", "value": 5}, True), ({"t": "metric", "key": "meta.stars", "value": 6}, False), ({"t": "metric", "key": "meta.zzz", "value": 6}, False),
    ({"t": "metric", "key": "profile.deps_by_path.pyproject.toml", "value": 3}, True),
    ({"t": "weird"}, False),
])
def test_verify_evidence(ev, ok):
    texts = {"a.py": "hello world\n", "b.py": None}
    ctx = {"meta": {"stars": 5}, "profile": {"deps_by_path": {"pyproject.toml": 3}}}
    assert FT.verify_evidence(ev, {"a.py", "b.py", "c.py"}, texts.get, ctx)[0] is ok


def test_test_pattern_matches_it_suffix_only_at_camelcase_boundary():
    rx = FT.TEST_RX
    assert rx.search("src/FooIT.java") and rx.search("src/BuildLogicTest.kt") and rx.search("src/FooTests.scala")
    for bad in ("akka/ActorTestKit.scala", "src/Commit.java", "src/BehaviorTestKit.scala", "src/Latest.java", "src/Kit.scala", "src/Unit.cs"):
        assert not rx.search(bad), bad


def test_evidence_pattern_keeps_case_flag_and_round_trips():
    import re
    paths = ["a/FooIT.java", "a/Kit.java"]
    assert FT._pat(FT.TEST_RX).startswith("(?i)") and re.compile(FT._pat(FT.TEST_RX)).search("Tests/a.py")
    assert not FT._pat(FT.CI_PATH_RX).startswith("(?i)")
    hits = [p for p in paths if FT.TEST_RX.search(p)]
    ev = {"t": "count", "patterns": [FT._pat(FT.TEST_RX)], "n": len(hits), "examples": hits}
    assert hits == ["a/FooIT.java"] and FT.verify_evidence(ev, set(paths), lambda p: None, {})[0]


def test_dep_counts_monorepo_root_wording():
    man = {"package.json": '{"private": true, "devDependencies": {"a": "1", "b": "2"}, "dependencies": {"x": "file:y"}}', "sub/package.json": '{"dependencies": {"z": "1"}}',
           "Cargo.toml": "[workspace]\nmembers=[]\n[dependencies]\nserde = 1\n"}
    d = {x["path"]: x for x in FT.dep_counts(man)}
    assert d["package.json"] == {"path": "package.json", "count": 1, "dev": 2, "monorepo": True}
    assert d["sub/package.json"]["monorepo"] is False and d["Cargo.toml"]["monorepo"] is True
    info = _info(deps=[d["package.json"], {"path": "Cargo.toml", "count": 4, "dev": None, "monorepo": False}])
    texts = [c["text"] for c in FT.build_claims(info)["features"] if c["id"].startswith("F-deps-")]
    assert "运行时依赖 1 个、开发依赖 2 个" in texts[0] and "不代表整体" in texts[0]
    assert texts[1] == "根清单 Cargo.toml 声明运行时依赖 4 个"
