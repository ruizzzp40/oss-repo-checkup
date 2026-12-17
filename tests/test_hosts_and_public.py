"""静态白名单扫描 + 公开模式（假名化）泄漏测试。"""
import ast
import json
import os
import re

import pytest
from conftest import OWNER, PII_MARKERS, REPO, install_repo, run_cli

from oss_repo_checkup import hosts
from oss_repo_checkup.publicmode import project_alias, publicize
from oss_repo_checkup.util import Pseudo

ROOT = os.path.dirname(os.path.dirname(__file__))
URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")
# 文档/说明性主机：只允许出现在注释、docstring 与文案里，不允许被请求
DOC_HOSTS = {"docs.github.com", "www.apache.org", "github.com", "api.github.com", "api.securityscorecards.dev", "api.deps.dev",
             "creativecommons.org", "cdla.dev"}  # 后两个只用于报告页脚的数据许可 URL（文案，不请求）


def _py_files():
    for base in ("oss_repo_checkup",):
        for dp, _, fs in os.walk(os.path.join(ROOT, base)):
            for f in fs:
                if f.endswith(".py"):
                    yield os.path.join(dp, f)


def test_every_url_literal_in_source_uses_an_allowlisted_or_doc_host():
    """CI 门：源码里出现的任何 URL 主机必须在白名单（或明确的文档主机）里；新增外部主机必须先改 hosts.py 并过评审。"""
    allowed = set(hosts.ALLOWED_API_HOSTS) | set(hosts.GIT_HOSTS) | DOC_HOSTS
    bad = []
    for p in _py_files():
        tree = ast.parse(open(p, encoding="utf-8").read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for h in URL_RE.findall(node.value):
                    if h not in allowed:
                        bad.append((os.path.relpath(p, ROOT), h))
    assert not bad, f"源码出现未在白名单的主机: {bad}"


def test_no_forbidden_hosts_or_modules_in_source():
    """GH Archive 在合规意见前禁用；不引入浏览器自动化/抓取库。"""
    txt = "\n".join(open(p, encoding="utf-8").read() for p in _py_files()).lower()
    for needle in ("gharchive", "githubarchive", "selenium", "playwright", "beautifulsoup", "bs4", "scrapy", "virustotal"):
        assert needle not in txt, needle


def test_no_direct_network_calls_outside_client_and_gitclone():
    """所有 HTTP 只能经 Client；git 只能经 gitclone。"""
    for p in _py_files():
        rel = os.path.relpath(p, ROOT)
        src = open(p, encoding="utf-8").read()
        if rel not in (os.path.join("oss_repo_checkup", "client.py"),):
            assert not re.search(r"\brequests\.(get|post|Session|request)\b|\burllib\.request\b|\bhttpx\b|\bsocket\b", src), rel
        if rel not in (os.path.join("oss_repo_checkup", "gitclone.py"),):
            assert not re.search(r'"clone",|git clone', src.replace("# ", "")), rel


def test_runtime_allowlist_helpers():
    assert hosts.host_of("https://API.github.com/x") == "api.github.com"
    hosts.check_http_url("https://api.deps.dev/v3/x", hosts.ALLOWED_API_HOSTS)
    for bad in ("https://evil.invalid/", "ftp://api.github.com/x", "https://api.github.com@evil.invalid/", "https://" + "user" + ":" + "pw" + "@evil.invalid/"):
        with pytest.raises(hosts.DisallowedHost):
            hosts.check_http_url(bad, hosts.ALLOWED_API_HOSTS)


# ---- 公开模式 ----

def test_alias_is_stable_salted_and_opaque(tmp_path):
    p1, p2 = Pseudo(str(tmp_path / "a")), Pseudo(str(tmp_path / "b"))
    a1 = project_alias(p1, "Acme-Labs/Zeta-Lib")
    assert a1 == project_alias(p1, "acme-labs/zeta-lib")
    assert a1 != project_alias(p2, "acme-labs/zeta-lib")
    assert a1.startswith("project_") and "acme" not in a1 and "zeta" not in a1
    assert (tmp_path / "a" / ".salt").stat().st_mode & 0o777 == 0o600


def test_default_is_internal_and_names_the_project(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    code, md, m, d = run_cli(tmp_path, monkeypatch, net)
    assert m["audience"] == "internal" and d.name == f"{OWNER}__{REPO}"
    assert "内部报告" in md and f"{OWNER}/{REPO}" in md
    assert not (tmp_path / "cache" / "public_names.json").exists()


def test_public_mode_never_names_project_or_leaks_pii(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    code, md, m, d = run_cli(tmp_path, monkeypatch, net, extra=["--public"])
    assert m["audience"] == "public" and "公开版" in md
    assert d.name.startswith("project_")
    blob = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in d.rglob("*") if p.is_file() and p.suffix in (".md", ".json", ".csv", ".txt"))
    low = blob.lower()
    for real in (OWNER, REPO, "zeta-lib", "acme-labs", "zeta_lib"):
        assert real not in low, f"公开版泄漏了真实名字: {real}"
    for pii in PII_MARKERS:
        assert pii.lower() not in low, f"泄漏 PII 标记 {pii}"
    # 映射只在本地缓存，权限 600
    mp = tmp_path / "cache" / "public_names.json"
    assert mp.exists() and (mp.stat().st_mode & 0o777) == 0o600
    mapping = json.loads(mp.read_text(encoding="utf-8"))
    assert any(f"{OWNER}/{REPO}" in json.dumps(v) or OWNER in json.dumps(v) for v in mapping.values()) or OWNER in json.dumps(mapping)


def test_public_mode_card_and_banner_present(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    _, md, m, _ = run_cli(tmp_path, monkeypatch, net, extra=["--public"])
    assert "## 体检卡" in md and "假名化" in md
    assert "card" in m


def test_publicize_scrubs_nested_strings(tmp_path):
    m = {"repo": "sample_owner/sample_repo", "owner": "sample_owner", "name": "sample_repo", "description": "Sample_owner's sample_repo thing",
         "nested": {"url": "https://github.com/sample_owner/sample_repo/issues/1", "l": ["sample_owner/sample_repo", "x"]},
         "baseline_repo": "peer_org/other_lib", "baseline": {"repo": "peer_org/other_lib", "n": 3},
         "impersonation": {"rows": [{"repo_id": 7, "name": "sample_repo_alt", "full_name": "lookalike_owner/sample_repo_alt", "note": "clone of sample_repo_alt"}]}, "signals": []}
    out, mapping = publicize(m, Pseudo(str(tmp_path / "s")))
    s = json.dumps(out, ensure_ascii=False).lower()
    assert "sample_owner/sample_repo" not in s and "github.com/sample_owner" not in s and out["audience"] == "public"
    assert mapping
    assert "peer_org" not in s and "other_lib" not in s and "lookalike_owner" not in s and "sample_repo_alt" not in s and out["baseline"]["repo"].startswith("project_")
    row = out["impersonation"]["rows"][0]
    assert "full_name" not in row and str(row["repo_id"]).startswith("cand_")


def test_public_mode_popularity_section_has_only_aggregates(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    _, md, m, d = run_cli(tmp_path, monkeypatch, net, extra=["--public"])
    assert "热度曲线与下游 fork" in md and "stargazer 账号画像：**无法判断**" in md
    assert m["popularity"]["features"]["visible_stars"] > 0
    blob = (d / "metrics.json").read_text(encoding="utf-8")
    # 公开产物不含逐日序列（只有聚合指标）；fork 分类只有计数
    assert "daily_estimated" not in blob and "cum_points" not in blob
    assert set(m["fork_classes"]) == {"n", "classes", "more_starred", "name_alike"}
    assert OWNER not in md.lower() and REPO not in md.lower()
