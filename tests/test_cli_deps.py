import json

import pytest
from conftest import install_repo, run_cli
from test_cli_profile import by_id, clones  # noqa: F401
from test_profile import OPEN_CORE

from oss_repo_checkup import card as C
from oss_repo_checkup import report as RP
from oss_repo_checkup.client import Client

LOCK = "requests==2.19.0\nsecretproj-internal-lib==9.9.9\n"


def add_osv(net, fail=False):
    def batch(url, params, headers):
        if fail:
            return 500, {"message": "x"}
        qs = params["_json"]["queries"]
        return 200, {"results": [{"vulns": [{"id": "GHSA-aaaa"}] if q["package"]["name"] == "requests" else []} for q in qs]}
    net.add(r"api\.osv\.dev/v1/querybatch", batch)
    net.add(r"api\.osv\.dev/v1/vulns/", (200, {"id": "GHSA-aaaa", "aliases": ["CVE-2018-18074"], "summary": "leak", "database_specific": {"severity": "HIGH"},
                                              "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"}, "ranges": [{"events": [{"fixed": "2.20.0"}]}]}]}))


def test_cli_c1_watch_with_vuln_and_no_token_to_osv(tmp_path, monkeypatch, net, clones):  # noqa: F811
    clones["files"] = {**OPEN_CORE, "requirements.txt": LOCK, "web/package.json": "{}"}
    install_repo(net, stars_status=403)
    add_osv(net)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    d, c1 = m["deps"], by_id(m)["C1"]
    assert d["available"] and d["n_packages"] == 2 and d["summary"]["n"] == 1 and d["vulns"][0]["fixed"] == ["2.20.0"]
    assert c1["state"] == "需关注" and c1["level"] == "E1" and "GHSA-aaaa" in c1["evidence"] and "滞后" in c1["evidence"] and "web/package.json" not in c1["evidence"]
    assert "## 1e. 依赖漏洞线索（C1）" in md and "requests@2.19.0" in md and "web/package.json" in md and "只查锁定版本" in md
    assert not net.auth_by_host.get("api.osv.dev")  # 令牌只发给 GitHub
    assert any("api.osv.dev" in u for u, _, _ in net.calls)


def test_cli_c1_public_view_has_no_package_names(tmp_path, monkeypatch, net, clones):  # noqa: F811
    clones["files"] = {**OPEN_CORE, "requirements.txt": LOCK}
    install_repo(net, stars_status=403)
    add_osv(net)
    code, md, m, out = run_cli(tmp_path, monkeypatch, net, no_clone=False, extra=["--public"])
    blob = md + json.dumps(m, ensure_ascii=False) + (out / "metrics.json").read_text(encoding="utf-8")
    assert "secretproj-internal-lib" not in blob and "requests@" not in blob and "requirements.txt" not in blob
    assert m["deps"]["vulns"][0]["id"] == "GHSA-aaaa" and by_id(m)["C1"]["state"] == "需关注"


@pytest.mark.parametrize("files,fail,expect", [
    ({**OPEN_CORE, "requirements.txt": "requests>=2\n"}, False, "无法判断"),
    ({**OPEN_CORE, "requirements.txt": "foo==1.0\n"}, True, "无法判断"),
])
def test_cli_c1_unknown_cases(tmp_path, monkeypatch, net, clones, files, fail, expect):  # noqa: F811
    clones["files"] = files
    install_repo(net, stars_status=403)
    add_osv(net, fail=fail)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    c1 = by_id(m)["C1"]
    assert c1["state"] == expect and c1["reason"] and c1["level"] == "E4"


def test_cli_c1_clone_failed_and_no_clone(tmp_path, monkeypatch, net, clones):  # noqa: F811
    install_repo(net, stars_status=403)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net)  # --no-clone
    assert by_id(m)["C1"]["state"] == "无法判断" and "--no-clone" in by_id(m)["C1"]["reason"] and "## 1e." in md
    clones["fail"] = True
    code, md, m, _ = run_cli(tmp_path / "b", monkeypatch, net, no_clone=False)
    assert by_id(m)["C1"]["state"] == "无法判断" and "未克隆" in by_id(m)["C1"]["reason"]


def deps(**kw):
    base = {"available": True, "files": ["r.txt"], "n_files": 1, "n_packages": 3, "n_dev": 1, "by_eco": {"PyPI": 3}, "unscannable": [{"path": "Dockerfile", "reason": "容器镜像"}],
            "queried_at": "t", "source": "OSV", "vulns": [], "summary": {"n": 0, "by_severity": {}, "dev_only": 0, "with_fix": 0}, "n_queried": 3, "n_vulnerable_pkgs": 0,
            "n_not_queried": 0, "failed_batches": 0, "details_missing": 0}
    base.update(kw)
    return base


def test_c1_card_states_wording_and_incomplete_flags():
    n = C._build_c1({"deps": deps()})
    assert n.state == C.NORMAL and "不等于没有漏洞" in n.evidence and "未覆盖 1 项" in n.evidence
    assert "未发现需单独列出" in C._build_c1({"deps": deps(unscannable=[])}).evidence
    w = C._build_c1({"deps": deps(vulns=[{"id": "V", "severity": None, "fixed": [], "pkgs": []}], n_vulnerable_pkgs=1, summary={"n": 1, "by_severity": {"未标注": 1}, "dev_only": 0, "with_fix": 0},
                                 n_not_queried=2, failed_batches=1, details_missing=1)})
    assert w.state == C.WATCH and "结果不完整" in w.evidence and "未标注" in w.evidence
    assert C._build_c1({"deps": deps(n_packages=0)}).state == C.UNKNOWN
    assert C._build_c1({"deps": {"available": False, "reason": "r"}}).reason == "r" and C._build_c1({}).state == C.UNKNOWN
    u = C._build_c1({"deps": deps(vulns=[], failed_batches=2)})
    assert u.state == C.UNKNOWN and "失败" in u.reason


def test_render_deps_variants():
    assert "无法判断" in "\n".join(RP.render_deps({"deps": {"available": False, "reason": "r"}}))
    t = "\n".join(RP.render_deps({"deps": deps(vulns=[{"id": f"V{i}", "severity": "HIGH", "fixed": ["1"], "pkgs": [{"name": f"p{k}", "version": "1", "dev": k == 0} for k in range(4)]} for i in range(27)],
                                              summary={"n": 27, "by_severity": {"HIGH": 27}, "dev_only": 0, "with_fix": 27}, n_vulnerable_pkgs=4)}))
    assert "另有 2 条未列出" in t and "（dev）" in t and "…" in t
    pub = "\n".join(RP.render_deps({"deps": {**deps(), "vulns": [{"id": "V", "severity": None, "fixed": False, "n_pkgs": 2, "pkgs": []}], "summary": {"n": 1, "by_severity": {"未标注": 1}, "dev_only": 0, "with_fix": 0}}}))
    assert "2 个包" in pub and "未给出" in pub
    assert "未对已解析的锁定版本返回公告" in "\n".join(RP.render_deps({"deps": deps()}))


def test_client_post_cache_and_github_guard(tmp_path, net):
    net.add(r"api\.osv\.dev/", lambda u, p, h: (200, {"echo": p["_json"]}))
    c = Client(str(tmp_path), token="t" * 20, log=lambda *a: None)
    a = c.get("https://api.osv.dev/v1/querybatch", post_json={"q": 1})
    b = c.get("https://api.osv.dev/v1/querybatch", post_json={"q": 2})
    a2 = c.get("https://api.osv.dev/v1/querybatch", post_json={"q": 1})
    assert a.body["echo"] == {"q": 1} and b.body["echo"] == {"q": 2} and a2.from_cache and len([x for x in net.calls if "osv" in x[0]]) == 2
    assert not net.auth_by_host.get("api.osv.dev")
    with pytest.raises(ValueError, match="POST"):
        c.get("/repos/a/b", post_json={"x": 1})
