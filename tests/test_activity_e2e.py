import json
import os
import re
import subprocess
import time

import pytest
from conftest import NOW_TS, OWNER, PII_MARKERS, REPO, install_repo, make_history_repo, run_cli

from oss_repo_checkup import cli as cli_mod
from oss_repo_checkup import gitclone as G

GIT_EMPTY_TREE_OID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # git 的空树对象（SHA-1）

SPEC = ([(d, "a", False) for d in (2, 9, 20, 33, 47, 60, 90, 120, 150, 200, 260, 300)] + [(d, "b", False) for d in (5, 40, 100)]
        + [(1, "bot", True), (3, "bot", True)])


@pytest.fixture
def hist(tmp_path):
    return make_history_repo(tmp_path / "src.git", NOW_TS, SPEC)


@pytest.fixture
def patched_clone(monkeypatch, hist):
    calls = []

    def fake(owner, repo, cache, **kw):
        calls.append((owner, repo, kw))
        return G.CloneResult("ok", hist, 12345, 0.2)
    monkeypatch.setattr(cli_mod, "safe_clone", fake)
    return calls


def test_clone_backed_activity_in_report_and_card(tmp_path, monkeypatch, net, patched_clone):
    install_repo(net, stars_status=403)
    code, md, m, d = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    assert patched_clone and patched_clone[0][2]["filter"] == "tree:0" and patched_clone[0][2]["max_age_s"] == 86400
    act = m["activity"]
    assert act["clone"]["status"] == "ok" and act["git"]["n_human"] == 15 and act["git"]["n_bot"] == 2
    assert act["inputs"]["bus_factor"] == 1 and act["inputs"]["commits_12m"] == 15 and act["result"]["level"] == "active"
    assert act["crosscheck"]["total_commits"]["git"] == 17  # fixture 的 API 值是 321，故意不一致
    assert act["crosscheck"]["total_commits"]["within_tolerance"] is False
    by = {i["id"]: i for i in m["card"]["items"]}
    assert by["D3"]["state"] == "正常" and "bus factor=1" in by["D3"]["evidence"]  # 近 12 个月仅 15 次提交（<20），不触发“单人维护”提示
    assert "git log 与 API 交叉核对" in md and "健康评分" in md and "克隆状态 ok" in md


def test_no_personal_data_in_any_output_even_with_authors_in_history(tmp_path, monkeypatch, net, patched_clone):
    install_repo(net, stars_status=403)
    for extra in ([], ["--public"]):
        _, md, m, d = run_cli(tmp_path / ("pub" if extra else "int"), monkeypatch, net, no_clone=False, extra=extra)
        blob = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in d.rglob("*") if p.is_file() and p.suffix in (".md", ".json", ".jsonl"))
        for pii in [*PII_MARKERS, "pii-dev", "dependabot", "noreply", "@example.invalid"]:
            assert pii.lower() not in blob.lower(), (extra, pii)
        if extra:
            assert OWNER not in blob and REPO not in blob


def test_clone_failure_is_unknown_with_reason_and_partial(tmp_path, monkeypatch, net):
    monkeypatch.setattr(cli_mod, "safe_clone", lambda *a, **k: G.CloneResult("oversize", None, 600 * 2**20, 3.0, "克隆中占用超过上限 500 MB，已终止"))
    install_repo(net, stars_status=403)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    by = {i["id"]: i for i in m["card"]["items"]}
    assert code == 2 and by["D3"]["state"] == "无法判断" and m["activity"]["clone"]["status"] == "oversize"
    assert any("git 提交历史不可用" in n for n in m["notes"])
    assert by["D1"]["state"] in ("正常", "需关注")  # 仍可用 API 的 participation 回退，且标明来源


def test_no_clone_flag_means_no_git_call(tmp_path, monkeypatch, net):
    def boom(*a, **k):
        raise AssertionError("不应克隆")
    monkeypatch.setattr(cli_mod, "safe_clone", boom)
    install_repo(net, stars_status=403)
    _, md, m, _ = run_cli(tmp_path, monkeypatch, net)  # run_cli 默认带 --no-clone
    assert m["activity"]["clone"]["status"] == "skipped" and m["activity"]["git"] is None
    assert "participation" in m["activity"]["inputs"]["age_source"]


def test_response_sampling_calls_are_bounded_and_sanitized(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    _, _, m, _ = run_cli(tmp_path, monkeypatch, net)
    comment_calls = [c for c in net.calls if re.search(r"/issues/\d+/comments", c[0])]
    assert 0 < len(comment_calls) <= 24 and m["activity"]["response"]["n"] == 24
    assert m["activity"]["response"]["maint_share"] == 1.0
    s = json.dumps(m["activity"])
    assert "pii-" not in s and "user_id" not in s


def test_filtered_clone_gets_only_commits_and_log_is_readable(tmp_path):
    src = make_history_repo(tmp_path / "s.git", NOW_TS, SPEC)
    dest = str(tmp_path / "c.git")
    res = G._clone(f"file://{src}", dest, protocol="file", filter="tree:0")
    assert res.status == "ok", res.reason
    objs = [ln.split() for ln in G.git_read(dest, ["cat-file", "--batch-all-objects", "--batch-check"]).decode().splitlines() if ln.strip()]
    kinds = {kind: [o[0] for o in objs if len(o) >= 2 and o[1] == kind] for kind in ("commit", "tree", "blob")}
    assert len(kinds["commit"]) == len(SPEC)  # 沿用原校验：必须有且仅有 SPEC 数量的 commit 对象
    assert not kinds["blob"]  # 过滤克隆不得带入任何 blob
    assert all(len(o) >= 2 and o[1] in ("commit", "tree") for o in objs)  # 不允许其他非预期对象类型
    # git 2.47 不带 tree；git 2.56+ 会额外带入 git 空树对象，除此之外不允许任何 tree
    assert all(oid == GIT_EMPTY_TREE_OID for oid in kinds["tree"]), kinds["tree"]
    assert sum(len(v) for v in kinds.values()) == len(objs)  # 每个对象都必须归入上述三类之一
    assert G.commit_count(dest) == len(SPEC)
    from oss_repo_checkup import activity as A
    recs = A.parse_log(G.git_log_raw(dest), "s")
    assert len(recs) == len(SPEC) and sum(r["bot"] for r in recs) == 2


def test_filter_allowlist_and_cache_naming(tmp_path, monkeypatch):
    assert G.safe_clone("a", "b", str(tmp_path), filter="blob:limit=1m").status == "invalid"
    with pytest.raises(ValueError):
        G._clone("file:///x", str(tmp_path / "d"), protocol="file", filter="sparse:oid=abc")
    seen = []

    def fake_clone(url, dest, **kw):
        seen.append(kw)
        os.makedirs(dest)
        return G.CloneResult("ok", dest, 10, 0.0)
    monkeypatch.setattr(G, "_clone", fake_clone)
    monkeypatch.setattr(G, "head_of", lambda p, git_bin=None: "deadbeef")
    r1 = G.safe_clone("demo_org", "r", str(tmp_path), filter="tree:0", api_size_kb=10 * 2**20)  # 过滤克隆不受整库 size 预检影响
    assert r1.status == "ok" and r1.path.endswith("demo_org__r.tree0.git") and seen[0]["filter"] == "tree:0"
    assert G.safe_clone("demo_org", "r", str(tmp_path), filter="tree:0").status == "cached"
    old = time.time() - 10 * 86400
    os.utime(r1.path, (old, old))
    assert G.safe_clone("demo_org", "r", str(tmp_path), filter="tree:0", max_age_s=86400).status == "ok" and len(seen) == 2  # 过期 → 重新克隆
    assert G.safe_clone("demo_org", "r", str(tmp_path), api_size_kb=10 * 2**20).status == "skipped_oversize"  # 不过滤时预检仍然生效


def test_git_env_never_lazy_fetches():
    assert G.safe_env("/tmp/x")["GIT_NO_LAZY_FETCH"] == "1"
    out = subprocess.run(["git", "--version"], capture_output=True, text=True, check=True).stdout
    assert out.startswith("git version")


def _bare_with_bad_timezone(path):
    env = {"PATH": os.environ["PATH"], "HOME": str(path), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(path)], env=env, check=True, capture_output=True)
    subprocess.run(["git", f"--git-dir={path}", "config", "uploadpack.allowFilter", "true"], env=env, check=True)
    body = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Old Timer <old@example.invalid> 1000000000 +051800\ncommitter Old Timer <old@example.invalid> 1000000000 +051800\n\nmsg\n"
    sha = subprocess.run(["git", f"--git-dir={path}", "hash-object", "-t", "commit", "--literally", "-w", "--stdin"], input=body.encode(), env=env, check=True, capture_output=True).stdout.decode().strip()
    subprocess.run(["git", f"--git-dir={path}", "update-ref", "refs/heads/main", sha], env=env, check=True)
    return str(path)


def test_old_commits_with_malformed_headers_are_accepted(tmp_path):
    """回归：psf/requests 等老仓库有畸形时区的历史提交；严格 fsck 会让克隆失败，并曾被误报为“超限”。"""
    src = _bare_with_bad_timezone(tmp_path / "old.git")
    r1 = G._clone(f"file://{src}", str(tmp_path / "c1.git"), protocol="file", filter="tree:0")
    assert r1.status == "ok", r1.reason
    r2 = G._clone(f"file://{src}", str(tmp_path / "c2.git"), protocol="file")  # 不过滤：靠 fetch.fsck.* 放宽头格式检查
    assert r2.status == "ok", r2.reason
    assert "transfer.fsckObjects=true" in G.HARDENING and "fetch.fsck.badTimezone=ignore" in G.HARDENING
    assert not any("gitmodules" in h.lower() or "dotgit" in h.lower() or "symlink" in h.lower() for h in G.HARDENING if h.startswith("fetch.fsck."))  # 安全相关检查不放宽
    assert len([x for x in G.git_log_raw(str(tmp_path / "c1.git")).split(b"\x1e") if x.strip()]) == 1


def test_fsck_failures_are_reported_as_failed_not_oversize(tmp_path):
    """畸形对象在开启 fsck 的模式下应报“校验失败”，不能被误读成超限。"""
    src = _bare_with_bad_timezone(tmp_path / "old.git")
    import oss_repo_checkup.gitclone as g
    orig = list(g.HARDENING)
    try:
        g.HARDENING[:] = [h for h in g.HARDENING if not h.startswith("fetch.fsck.")]
        r = G._clone(f"file://{src}", str(tmp_path / "c.git"), protocol="file")
    finally:
        g.HARDENING[:] = orig
    assert r.status == "failed" and "fsck" in r.reason


def test_relative_cache_dir_is_made_absolute(tmp_path, monkeypatch):
    """回归：git 在临时目录里运行，相对的缓存路径会让克隆落到临时目录并被当成“未产生克隆目录”。"""
    monkeypatch.chdir(tmp_path)
    seen = {}

    def fake(url, dest, **kw):
        seen["dest"] = dest
        os.makedirs(dest)
        return G.CloneResult("ok", dest, 1, 0.0)
    monkeypatch.setattr(G, "_clone", fake)
    monkeypatch.setattr(G, "head_of", lambda p, git_bin=None: "x")
    G.safe_clone("demo_org", "r", "rel-cache", filter="tree:0")
    assert os.path.isabs(seen["dest"]) and seen["dest"].startswith(str(tmp_path))
