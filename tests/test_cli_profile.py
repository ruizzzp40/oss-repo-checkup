import subprocess

import pytest
from conftest import NOW_TS, OWNER, REPO, install_repo, make_history_repo, run_cli
from test_profile import META, OPEN_CORE, TEXTS, make_repo

from oss_repo_checkup import cli as cli_mod
from oss_repo_checkup import gitclone as G
from oss_repo_checkup import openness as OP

SPEC = [(d, "a", False) for d in (2, 9, 20, 33)]
CLOSED_README = "# Foo\n\nThis repository is only for feedback and issue tracking. Foo is not open source.\n"


@pytest.fixture
def clones(monkeypatch, tmp_path):
    hist = make_history_repo(tmp_path / "hist.git", NOW_TS, SPEC)
    state = {"files": OPEN_CORE, "calls": []}

    def fake(owner, repo, cache, **kw):
        state["calls"].append(kw)
        if kw.get("depth") == 1:
            if state.get("fail"):
                return G.CloneResult("oversize", None, 600 * 2**20, 3.0, "克隆中占用超过上限 500 MB，已终止")
            d = tmp_path / f"prof{len(state['calls'])}"
            d.mkdir()
            return G.CloneResult("ok", make_repo(d, state["files"]), 1000, 0.1)
        return G.CloneResult("ok", hist, 12345, 0.2)
    monkeypatch.setattr(cli_mod, "safe_clone", fake)
    return state


def by_id(m):
    return {i["id"]: i for i in m["card"]["items"]}


def test_profile_in_report_card_and_metrics(tmp_path, monkeypatch, net, clones):
    install_repo(net, stars_status=403)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    assert [c.get("depth") for c in clones["calls"]] == [None, 1, 1, 1, 1]  # 第二次是 --depth 1（含文件内容）；A1、C1、C2–C4 复用同一份缓存各再取一次
    assert m["profile"]["available"] and m["profile"]["classification"]["class"] == "open_core_cloud"
    b = by_id(m)
    assert b["B1"]["state"] == "正常" and b["B1"]["level"] == "E2" and "MIT" in b["B1"]["evidence"]
    assert b["B1.2"]["state"] == "需关注" and "open-core" in b["B1.2"]["evidence"]
    assert b["B1.3"]["state"] == "正常" and b["B2"]["state"] in ("正常", "需关注")
    assert "## 1b. 项目画像" in md and "证据指针有效" in md and "ee/LICENSE" not in "".join(i["evidence"] for i in [b["B1"]])


def test_closed_product_hint_is_flagged_for_attention(tmp_path, monkeypatch, net, clones):
    clones["files"] = {"README.md": CLOSED_README, "notes.txt": "x"}
    install_repo(net, stars_status=403)
    _, md, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    b = by_id(m)
    assert b["B1.2"]["state"] == "需关注" and "自述为闭源产品" in b["B1.2"]["evidence"] and "only for feedback" in b["B1.2"]["evidence"]
    assert "仓库里几乎没有源码文件" in b["B1.2"]["evidence"]
    assert "**需关注**：README/描述里有" in md


def test_public_mode_has_no_names_paths_or_readme_text(tmp_path, monkeypatch, net, clones):
    install_repo(net, stars_status=403)
    _, md, m, d = run_cli(tmp_path, monkeypatch, net, no_clone=False, extra=["--public"])
    blob = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in d.rglob("*") if p.is_file() and p.suffix in (".md", ".json"))
    for w in (OWNER, REPO, "ee/LICENSE", "Fast parsing", "FOO_API_KEY", "foo/cli.py"):
        assert w not in blob, w
    assert m["profile"]["public"] is True and "## 1b. 项目画像" in md


def test_profile_unavailable_paths(tmp_path, monkeypatch, net, clones):
    clones["fail"] = True
    install_repo(net, stars_status=403)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    b = by_id(m)
    assert code == 2 and not m["profile"]["available"] and b["B1.2"]["state"] == "无法判断" and "500 MB" in b["B1.2"]["reason"]
    assert any("块 B 仓库文件不可用" in n for n in m["notes"]) and "块 B 只有 API 许可字段可用" in md


def test_profile_read_error_is_reported_not_raised(tmp_path, monkeypatch, net, clones):
    def boom(*a, **k):
        raise subprocess.SubprocessError("git 崩了")
    monkeypatch.setattr(cli_mod.PF, "collect_profile", boom)
    install_repo(net, stars_status=403)
    _, _, m, _ = run_cli(tmp_path, monkeypatch, net, no_clone=False)
    assert m["profile"]["reason"].startswith("读取失败") and by_id(m)["B2"]["state"] == "无法判断"


def test_no_clone_marks_block_b_unknown(tmp_path, monkeypatch, net):
    monkeypatch.setattr(cli_mod, "safe_clone", lambda *a, **k: pytest.fail("不应克隆"))
    install_repo(net, stars_status=403)
    _, _, m, _ = run_cli(tmp_path, monkeypatch, net)
    b = by_id(m)
    assert b["B1"]["level"] == "E1" and all(b[i]["state"] == "无法判断" and "--no-clone" in b[i]["reason"] for i in ("B1.2", "B1.3", "B2"))


def test_card_b1_license_states():
    from oss_repo_checkup import card as C
    base = {"license": {"state": "open", "primary_ids": ["MIT"], "kinds": {"MIT": "osi"}, "signals": [], "api_agrees": True},
            "binaries": {"n_exec_nonbenign": 0}, "open_core": {"dirs": []}, "cloud": {"hits": [], "selfhost": []}, "closed_hint": {"hits": [], "few_source": False},
            "claims": {"features": [], "strengths": [], "weaknesses": []}, "verification": {"n": 0, "supported": 0, "unsupported": []}, "release_assets": {},
            "classification": {"class": "open", "reasons": []}, "available": True}

    def b(**lic):
        p = {**base, "license": {**base["license"], **lic}}
        return {i.id: i for i in C._build_b({"meta": {"license": "MIT"}, "profile": p})}
    assert b()["B1"].state == "正常" and b()["B2"].state == "无法判断"
    assert b(state="source_available", primary_ids=["BUSL-1.1"])["B1"].state == "需关注"
    assert b(state="none", primary_ids=[])["B1"].state == "需关注"
    assert b(state="proprietary", primary_ids=[])["B1"].state == "需关注"
    assert b(state="custom", primary_ids=[])["B1"].state == "无法判断"
    assert b(signals=[{"kind": "conflict", "text": "API 与文件不一致", "paths": []}])["B1"].state == "需关注"
    assert b(api_agrees=None)["B1"].state == "正常"


def test_closed_hint_regex_and_few_source():
    h = OP.closed_product_hint("A closed-source desktop app", "# X\nThis repo is used for issue tracking only.\nsource code is not available\n" + "x\n" * 5, 2)
    assert {x["src"] for x in h["hits"]} == {"description", "readme"} and h["few_source"] is True
    assert OP.closed_product_hint("A CLI tool", "# X\nOpen source MIT.\n", 100) == {"hits": [], "few_source": False}
    assert OP.closed_product_hint(None, None, None)["few_source"] is False
    assert TEXTS and META
