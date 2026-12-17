import json
import os

import pytest
from test_profile import make_repo

from oss_repo_checkup import deps as DP
from oss_repo_checkup import vulndb as VD
from oss_repo_checkup.eval import vulns as EV


def names(text, fn):
    p, u = DP.parse_file(fn, text) if isinstance(fn, str) else fn(text, "f")
    return {(x["name"], x["version"]): x["dev"] for x in p}, u


def test_requirements_pins_ranges_and_options():
    s, u = names("Django==1.11.0\nrequests>=2\n# c\n-r other.txt\nflask[async]==2.0 ; python_version>'3'\n--hash=sha256:x\n", DP.parse_requirements)
    assert ("django", "1.11.0") in s or ("Django", "1.11.0") in s and not s[("Django", "1.11.0")]
    assert len(s) == 2 and u and "未固定" in u[0]["reason"]


def test_package_lock_v1_v2_v3_and_dev():
    v3 = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a/node_modules/b": {"version": "2.0.0", "dev": True}}})
    s, _ = names(v3, DP.parse_package_lock)
    assert ("a", "1.0.0") in s and not s[("a", "1.0.0")] and s.get(("b", "2.0.0")) is True
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {"x": {"version": "3.0.0", "dependencies": {"y": {"version": "4.0.0", "dev": True}}}}})
    s, _ = names(v1, DP.parse_package_lock)
    assert ("x", "3.0.0") in s and not s[("x", "3.0.0")] and s.get(("y", "4.0.0")) is True
    assert names("not json", "package-lock.json") == ({}, [{"path": "package-lock.json", "reason": "解析失败：JSONDecodeError"}])


def test_yarn_pnpm_poetry_pipfile_cargo_gem_composer_go_pom():
    y = '"@s/a@^1.0.0", "@s/a@^1.1.0":\n  version "1.2.3"\n\nb@~2:\n  version "2.0.1"\n'
    s, _ = names(y, DP.parse_yarn_lock)
    assert ("@s/a", "1.2.3") in s and not s[("@s/a", "1.2.3")] and ("b", "2.0.1") in s and not s[("b", "2.0.1")]
    p = "lockfileVersion: 5.4\npackages:\n  /left-pad/1.3.0:\n    x: 1\n  /@s/c/2.0.0_peer:\n    x: 1\n"
    s, _ = names(p, DP.parse_pnpm_lock)
    assert ("left-pad", "1.3.0") in s and not s[("left-pad", "1.3.0")]
    p9 = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\n  '@s/d@1.0.0':\n    resolution: {}\n"
    s, _ = names(p9, DP.parse_pnpm_lock)
    assert ("lodash", "4.17.21") in s and not s[("lodash", "4.17.21")] and ("@s/d", "1.0.0") in s and not s[("@s/d", "1.0.0")]
    s, _ = names('[[package]]\nname = "Foo_Bar"\nversion = "1.0"\ncategory = "dev"\n', DP.parse_poetry_lock)
    assert len(s) == 1
    s, _ = names(json.dumps({"default": {"a": {"version": "==1.0"}, "g": {"git": "x"}}, "develop": {"b": {"version": "==2.0"}}}), DP.parse_pipfile_lock)
    assert ("a", "1.0") in s and not s[("a", "1.0")] and s.get(("b", "2.0")) is True and len(s) == 2
    s, _ = names('[[package]]\nname = "regex"\nversion = "1.5.4"\nsource = "registry+x"\n\n[[package]]\nname = "local"\nversion = "0.1.0"\n', DP.parse_cargo_lock)
    assert ("regex", "1.5.4") in s and not s[("regex", "1.5.4")]
    s, _ = names("GEM\n  specs:\n    rack (2.0.6)\n      dep (>= 1)\n    nokogiri (1.10.0-x86_64-linux)\n", DP.parse_gemfile_lock)
    assert ("rack", "2.0.6") in s and not s[("rack", "2.0.6")] and len(s) == 2
    s, _ = names(json.dumps({"packages": [{"name": "a/b", "version": "v1.2.3"}], "packages-dev": [{"name": "c/d", "version": "2.0.0"}]}), DP.parse_composer_lock)
    assert ("a/b", "1.2.3") in s and not s[("a/b", "1.2.3")] and s.get(("c/d", "2.0.0")) is True
    s, _ = names("module m\nrequire golang.org/x/text v0.3.0\nrequire (\n\ta/b v1.0.0 // indirect\n)\nreplace a/b => ../b\n", DP.parse_go_mod)
    assert ("golang.org/x/text", "0.3.0") in s and not s[("golang.org/x/text", "0.3.0")] and ("a/b", "1.0.0") in s and not s[("a/b", "1.0.0")]
    pom = "<project><properties><v>1.2</v></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>2.0</version></dependency>" \
          "<dependency><groupId>g</groupId><artifactId>b</artifactId><version>" + DP._PROP + "v}</version></dependency><dependency><groupId>g</groupId><artifactId>c</artifactId></dependency></dependencies></project>"
    s, u = names(pom, DP.parse_pom)
    assert ("g:a", "2.0") in s and not s[("g:a", "2.0")] and u


def test_classify_and_scan_files_unscannable_reporting():
    paths = ["requirements.txt", "a/package-lock.json", "b/package.json", "Dockerfile", "vendor/x/go.mod", "c/pyproject.toml", ".gitmodules", "CMakeLists.txt", "node_modules/z/package-lock.json"]
    to_read, uns = DP.classify(paths)
    assert to_read == ["requirements.txt", "a/package-lock.json"]
    reasons = " ".join(u["path"] for u in uns)
    assert "b/package.json" in reasons and "Dockerfile" in reasons and "vendor/" in reasons and ".gitmodules" in reasons and "c/pyproject.toml" in reasons
    many = [f"d{i}/requirements.txt" for i in range(DP.MAX_FILES + 3)]
    tr, uns = DP.classify(many)
    assert len(tr) == DP.MAX_FILES and sum("上限" in u["reason"] for u in uns) == 3
    sc = DP.scan_files({"requirements.txt": "a==1\nb==2\n", "x/requirements.txt": "a==1\nc==3\n", "bad/package-lock.json": "{"})
    assert {x["name"] for x in sc["packages"]} == {"a", "b", "c"} and sc["unscannable"] and sc["files"] == 3
    assert DP.parse_file("README.md", "x")[0] == []


def test_scan_files_package_cap(monkeypatch):
    monkeypatch.setattr(DP, "MAX_PKGS", 2)
    sc = DP.scan_files({"requirements.txt": "a==1\nb==2\nc==3\n", "z/requirements.txt": "d==1\n"})
    assert len(sc["packages"]) == 2 and any("超过" in u["reason"] for u in sc["unscannable"])


# ---------------- vulndb ----------------
class FakeClient:
    def __init__(self, vulns=None, fail=False, dd=None, gh=None):
        self.vulns, self.fail, self.dd, self.gh, self.calls = vulns or {}, fail, dd, gh, []

    def get(self, url, params=None, post_json=None, ttl=None, **kw):
        self.calls.append((url, post_json))
        R = type("R", (), {})
        r = R()
        r.status, r.body = 200, None
        if "querybatch" in url:
            if self.fail:
                r.status, r.body = 500, None
                return r
            r.body = {"results": [{"vulns": [{"id": i} for i in self.vulns.get(q["package"]["name"], [])], **({"next_page_token": "t"} if q["package"]["name"] == "paged" else {})} for q in post_json["queries"]]}
        elif "/v1/vulns/" in url:
            vid = url.rsplit("/", 1)[1]
            r.body = {"id": vid, "aliases": ["CVE-1"], "summary": "s" * 300, "database_specific": {"severity": "high"}, "severity": [{"type": "CVSS_V3"}],
                      "affected": [{"package": {"name": "A", "ecosystem": "PyPI"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0"}]}]},
                                   {"package": {"name": "other", "ecosystem": "PyPI"}, "ranges": [{"events": [{"fixed": "9"}]}]}], "published": "2020-01-02T00:00:00Z"}
            if vid == "MISSING":
                r.status = 404
        elif "deps.dev" in url:
            r.status, r.body = (200, {"advisoryKeys": [{"id": "GHSA-a"}]}) if self.dd is None else self.dd
        else:
            r.status, r.body = (200, [{"ghsa_id": "GHSA-a"}]) if self.gh is None else self.gh
        return r


def pk(name, ver="1.0", eco="PyPI", dev=False):
    return {"eco": eco, "name": name, "version": ver, "dev": dev, "source": "x"}


def test_osv_query_batches_and_failures():
    c = FakeClient({"a": ["V1"]})
    hits, info = VD.osv_query(c, [pk("a"), pk("b"), pk("c")], {"batch_size": 2})
    assert hits[("PyPI", "a", "1.0")] == ["V1"] and hits[("PyPI", "b", "1.0")] == [] and len(c.calls) == 2 and info["failed_batches"] == 0
    assert VD.osv_query(FakeClient(fail=True), [pk("a")])[1]["failed_batches"] == 1
    assert VD.osv_query(FakeClient(), [pk("paged")])[1]["truncated_pages"] == 1
    assert len(VD.osv_query(FakeClient(), [pk("a"), pk("b"), pk("c")], {"max_packages": 2})[0]) == 2


def test_scan_normalizes_fixed_severity_and_missing_details():
    c = FakeClient({"A": ["V1", "MISSING"], "dev": ["V1"]})
    res = VD.scan(c, [pk("A"), pk("dev", dev=True)])
    v = res["vulns"][0]
    assert v["id"] == "V1" and v["severity"] == "HIGH" and v["fixed"] == ["2.0"] and len(v["summary"]) == 200 and v["has_cvss"]
    assert [p["name"] for p in v["pkgs"]] == ["A", "dev"] and res["details_missing"] == 1 and res["n_vulnerable_pkgs"] == 2
    s = VD.summarize(res["vulns"])
    assert s["n"] == 1 and s["with_fix"] == 1 and s["by_severity"] == {"HIGH": 1} and s["dev_only"] == 0
    assert VD.summarize([{"severity": None, "pkgs": [{"dev": True}], "fixed": []}])["dev_only"] == 1


def test_depsdev_and_ghsa_helpers():
    c = FakeClient()
    assert VD.depsdev_ids(c, "Go", "demo_org/demo_mod", "0.1.0") == ["GHSA-a"] and "/versions/v0.1.0" in c.calls[-1][0]
    assert VD.depsdev_ids(c, "RubyGems", "a", "1") is None and VD.ghsa_ids(c, "Nope", "a", "1") is None
    assert VD.ghsa_ids(c, "PyPI", "a", "1") == ["GHSA-a"]
    assert VD.depsdev_ids(FakeClient(dd=(404, None)), "PyPI", "a", "1") is None and VD.ghsa_ids(FakeClient(gh=(500, None)), "npm", "a", "1") is None


def test_analyze_repo_end_to_end_and_public_view(tmp_path):
    repo = make_repo(tmp_path, {"requirements.txt": "A==1.0\nzzz>=1\n", "pkg/package.json": "{}", "vendor/x.txt": "1", "big/requirements.txt": "q==1\n"})
    d = VD.analyze_repo(FakeClient({"a": ["V1"]}), repo)
    assert d["available"] and d["n_packages"] == 2 and d["by_eco"] == {"PyPI": 2} and d["summary"]["n"] == 1 and d["n_queried"] == 2
    assert any(u["path"].startswith("pkg/package.json") for u in d["unscannable"])
    pub = VD.public_view(d)
    assert pub["files"] == [] and pub["vulns"][0]["pkgs"] == [] and pub["vulns"][0]["fixed"] is True and all(u["path"] == "（公开版已省略）" for u in pub["unscannable"])
    assert "A==1.0" not in json.dumps(pub) and VD.public_view({"available": False})["available"] is False and VD.public_view(None) is None
    empty = VD.analyze_repo(FakeClient(), make_repo(tmp_path / "e", {"README.md": "x"}))
    assert empty["available"] and empty["n_packages"] == 0 and empty["vulns"] == []
    assert VD.analyze_repo(FakeClient(), str(tmp_path / "nope"))["available"] is False


def test_analyze_repo_skips_oversize_file(tmp_path, monkeypatch):
    monkeypatch.setattr(VD, "MAX_FILE_BYTES", 5)
    d = VD.analyze_repo(FakeClient(), make_repo(tmp_path, {"requirements.txt": "a==1\nb==2\n"}))
    assert d["n_packages"] == 0 and any("5MB" in u["reason"] for u in d["unscannable"])


# ---------------- 评估构建 ----------------
def test_templates_roundtrip_through_parsers():
    for eco, fmts in EV.FORMATS.items():
        for fmt in fmts:
            name = "g:a" if eco == "Maven" else "foo"
            sc = DP.scan_files({fmt: EV._tmpl(fmt, [(eco, name, "1.2.3")])})
            assert [(x["name"].lower(), x["version"]) for x in sc["packages"]] == [(name, "1.2.3")], fmt
    with pytest.raises(ValueError):
        EV._tmpl("nope", [])


def test_detectors_and_summary():
    from oss_repo_checkup.eval.dataset import Case
    ok = Case("a", True, "PyPI", {"parsed_ok": True, "expected": "CVE-1", "osv_ids_aliases": ["CVE-1"]}, "manual")
    bad = Case("b", True, "PyPI", {"parsed_ok": False, "expected": "CVE-1", "osv_ids_aliases": ["CVE-1"]}, "manual")
    assert EV.vuln_regression(ok, {})["flag"] and not EV.vuln_regression(bad, {})["flag"]
    cs = [Case("c1", True, "npm", {"osv_ghsa": ["G1"], "dd_any": True, "dd_ghsa": ["G1"], "gh_ghsa": ["G1", "G2"]}, "public-known"),
          Case("c2", False, "Go", {"osv_ghsa": [], "dd_any": None, "dd_ghsa": None, "gh_ghsa": []}, "public-known")]
    s = EV._consistency_summary(cs, {})
    assert s["pairs"]["osv_vs_depsdev"]["n"] == 1 and s["pairs"]["osv_vs_ghsa_api"] == {"n": 2, "any_agree": 2, "n_nonempty": 1, "set_equal": 0}
    assert EV.vuln_consistency(cs[0], {})["flag"] and not EV.vuln_consistency(cs[1], {})["flag"]


@pytest.fixture
def osv_net(net):
    def batch(url, params, headers):
        qs = params["_json"]["queries"]
        return 200, {"results": [{"vulns": [{"id": "GHSA-x"}] if q["package"]["name"] in ("lodash", "requests") else []} for q in qs]}
    net.add(r"api\.osv\.dev/v1/querybatch", batch)
    net.add(r"api\.osv\.dev/v1/vulns/", lambda u, p, h: (200, {"id": "GHSA-x", "aliases": ["CVE-2019-10744", "CVE-2018-18074"], "affected": []}))
    net.add(r"api\.deps\.dev/", (200, {"advisoryKeys": [{"id": "GHSA-x"}]}))
    net.add(r"api\.github\.com/advisories", (200, [{"ghsa_id": "GHSA-x"}]))
    return net


def test_build_regression_and_consistency_with_fake_net(tmp_path, monkeypatch, osv_net):
    monkeypatch.setenv("GITHUB_TOKEN", "t" * 20)
    spec = {"cases": [{"eco": "npm", "pkg": "lodash", "version": "4.17.11", "expected": "CVE-2019-10744"}, {"eco": "PyPI", "pkg": "requests", "version": "2.19.0", "expected": "CVE-2018-18074"},
                      {"eco": "PyPI", "pkg": "zzz", "version": "1.0", "expected": "CVE-0"}]}
    cp = tmp_path / "cases.json"
    cp.write_text(json.dumps(spec))
    out = tmp_path / "r.jsonl"
    res = EV.build_regression(str(cp), str(out), str(tmp_path / "cache"), log=lambda *a: None)
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    assert res["n"] == 3 and [r["data"]["parsed_ok"] for r in rows] == [True, True, True]
    assert [EV.vuln_regression(EV.DS.Case(r["id"], r["label"], r["category"], r["data"], r["source"]), {})["flag"] for r in rows] == [True, True, False]
    clones = tmp_path / "clones"
    os.makedirs(clones)
    import subprocess
    repo = make_repo(tmp_path / "w", {"package-lock.json": json.dumps({"lockfileVersion": 2, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.11"}, "node_modules/left-pad": {"version": "1.0.0"}}}), "requirements.txt": "requests==2.19.0\n"})
    subprocess.run(["git", "clone", "-q", "--bare", repo, str(clones / "a.d1.git")], check=True, capture_output=True)
    (clones / "junk.txt").write_text("x")
    (clones / "bad.d1.git").mkdir()
    out2 = tmp_path / "c.jsonl"
    res = EV.build_consistency(str(clones), str(out2), str(tmp_path / "cache"), n=10, log=lambda *a: None)
    rows = [json.loads(x) for x in out2.read_text().splitlines()]
    assert res["pool"] == 3 and len(rows) == 3 and sum(r["data"]["osv_any"] for r in rows) == 2 and all(r["data"]["dd_ghsa"] == ["GHSA-x"] for r in rows)


def test_eval_cli_build_vulns(tmp_path, monkeypatch, capsys):
    from oss_repo_checkup.eval import __main__ as EM
    monkeypatch.setattr(EM._vulns, "build_regression", lambda *a, **k: {"which": "r", "args": list(a)})
    monkeypatch.setattr(EM._vulns, "build_consistency", lambda *a, **k: {"which": "c"})
    assert EM.main(["build-vulns", "--which", "regression", "--out", "o.jsonl"]) == 0 and '"which": "r"' in capsys.readouterr().out
    assert EM.main(["build-vulns", "--which", "consistency"]) == 0 and '"which": "c"' in capsys.readouterr().out
