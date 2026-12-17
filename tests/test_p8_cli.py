"""P8：inspect --blocks、compare、离线重渲染、错误提示与退出码、--sandbox 加固（root/bwrap/警告/不可信输出清洗）。全部离线（FakeNet + 合成示例）。"""
import json
import os
import shutil

import pytest
from conftest import TOKEN, FixedDT, install_repo, run_cli

from oss_repo_checkup import cli
from oss_repo_checkup import compare as CMP
from oss_repo_checkup import sandbox as SB
from oss_repo_checkup.card import SKIPPED, UNKNOWN, build_card, render_card
from oss_repo_checkup.report import render_sandbox

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples", "metrics")
ALPHA, BETA = os.path.join(EX, "alpha-kit.json"), os.path.join(EX, "beta-tool.json")


def _ids(m):
    return {i["id"]: i for i in m["card"]["items"]}


# ---------- 参数解析 ----------
def test_parse_blocks():
    assert cli.parse_blocks(None) == ("A", "B", "C", "D")
    assert cli.parse_blocks(" d , a ") == ("A", "D")
    assert cli.parse_blocks("c,C") == ("C",)
    for bad in ("", " , ", "A,X", "E"):
        with pytest.raises(cli.UsageError) as e:
            cli.parse_blocks(bad)
        assert "可选 A" in str(e.value) and e.value.code == cli.EXIT_USAGE


def test_parse_repo():
    assert cli.parse_repo("https://github.com/o-1/r.x.git") == ("o-1", "r.x")
    assert cli.parse_repo("demo_org/r/") == ("demo_org", "r")
    for bad in ("nope", "https://gitlab.com/a/b", "a/b/c", "../x", ""):
        with pytest.raises(cli.UsageError):
            cli.parse_repo(bad)


def test_help_and_version(capsys):
    for argv, needles in ((["--help"], ["inspect", "compare", "退出码", "信号"]),
                          (["inspect", "--help"], ["--blocks", "--sandbox", "不是恶意软件分析沙箱", "专用虚拟机", "--from-metrics", "--dry-run"]),
                          (["compare", "--help"], ["INPUT", "--public", "Repo 1"])):
        with pytest.raises(SystemExit) as e:
            cli.main(argv)
        assert e.value.code == 0
        out = capsys.readouterr().out
        for n in needles:
            assert n in out, (argv, n)
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and "oss-repo-checkup" in capsys.readouterr().out


def test_usage_errors_exit_4(capsys, net):
    assert cli.main([]) == cli.EXIT_USAGE
    assert cli.main(["inspect"]) == cli.EXIT_USAGE and "缺少仓库地址" in capsys.readouterr().err
    assert cli.main(["not-a-repo"]) == cli.EXIT_USAGE and "OWNER/REPO" in capsys.readouterr().err
    assert cli.main(["inspect", "a/b", "--blocks", "A,Z"]) == cli.EXIT_USAGE and "无效的块「Z」" in capsys.readouterr().err
    assert cli.main(["inspect", "a/b", "--baseline", "/nonexistent/m.json"]) == cli.EXIT_USAGE
    with pytest.raises(SystemExit) as e:
        cli.main(["inspect", "a/b", "--bogus"])
    assert e.value.code == cli.EXIT_USAGE and "参数错误" in capsys.readouterr().err
    assert net.calls == []  # 参数错误在任何网络请求之前


def test_standard_plan_without_token_is_actionable(tmp_path, monkeypatch, net, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert cli.main(["inspect", "a/b", "--plan", "standard", "--out", str(tmp_path), "--cache", str(tmp_path / "c")]) == cli.EXIT_USAGE
    assert "GITHUB_TOKEN" in capsys.readouterr().err and net.calls == []


def test_missing_token_hint(tmp_path, monkeypatch, net, capsys):
    install_repo(net)
    run_cli(tmp_path, monkeypatch, net, token=False, extra=("--blocks", "D"))
    assert "未检测到 GITHUB_TOKEN" in capsys.readouterr().err


def test_dry_run_makes_no_requests(tmp_path, monkeypatch, net, capsys):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    out = tmp_path / "o"
    assert cli.main(["inspect", "acme-labs/zeta-lib", "--blocks", "a,d", "--public", "--dry-run", "--out", str(out)]) == 0
    s = capsys.readouterr().out
    assert "块 A,D" in s and "公开版" in s and TOKEN not in s and not out.exists() and net.calls == []
    assert cli.main(["compare", ALPHA, "acme-labs/zeta-lib", "--dry-run"]) == 0
    assert "在线体检 acme-labs/zeta-lib" in capsys.readouterr().out and net.calls == []
    assert cli.main(["inspect", "--from-metrics", ALPHA, "--dry-run"]) == 0


# ---------- inspect --blocks ----------
def test_blocks_subset_marks_skipped_and_skips_collection(tmp_path, monkeypatch, net):
    install_repo(net)
    for name in ("_collect_deps", "_collect_security", "_collect_sandbox", "_collect_profile"):
        monkeypatch.setattr(cli, name, lambda *a, **k: (_ for _ in ()).throw(AssertionError("未选择的块不应采集")))
    code, md, m, d = run_cli(tmp_path, monkeypatch, net, extra=("--blocks", "d,A"))
    assert m["blocks"] == ["A", "D"] and m["card"]["skipped_blocks"] == ["B", "C"]
    assert not any(i["block"] in "BC" for i in m["card"]["items"])
    assert m["card"]["blocks"]["B"]["state"] == SKIPPED and m["card"]["blocks"]["A"]["state"] != SKIPPED
    assert "deps" not in m and "security" not in m and "profile" not in m
    assert "⏭ 已跳过（未选择）" in md and "检查范围（--blocks）" in md and "块 B（项目画像）的全部问题" in md
    assert "## 1g. 动态沙箱" not in md and "## 1b. 项目画像" not in md and "## 5. 维护健康度（块 D）" in md


def test_blocks_without_a_skips_a_requests(tmp_path, monkeypatch, net):
    install_repo(net)
    code, md, m, d = run_cli(tmp_path, monkeypatch, net, extra=("--blocks", "C"))
    urls = [c[0] for c in net.calls]
    assert not any("/forks" in u or "/stargazers" in u or "/search/repositories" in u for u in urls)
    assert m["signals"] == [] and set(m["card"]["skipped_blocks"]) == {"A", "B", "D"}
    assert {i["id"] for i in m["card"]["items"]} == {"C1", "C2", "C3", "C4", "C5"}
    assert "## 2. star" not in md and "## 1d. " not in md and "块 A,B,D 已跳过" in md and "## 7. 免责声明" in md
    assert "activity" not in m and "stars" not in m and not (d / "charts").exists()
    assert code == 0


def test_blocks_d_only_public_has_no_names(tmp_path, monkeypatch, net):
    install_repo(net)
    _, md, m, d = run_cli(tmp_path, monkeypatch, net, extra=("--blocks", "D", "--public"))
    blob = md + json.dumps(m, ensure_ascii=False)
    assert "zeta-lib" not in blob and "acme-labs" not in blob and m["audience"] == "public"


def test_render_card_skipped_block_text():
    m = {"blocks": ["D"], "health": {}, "activity": None}
    card = build_card(m, [])
    assert card.skipped == ("A", "B", "C")
    txt = render_card(card)
    assert txt.count("已跳过：本次 --blocks 未选择块") == 3 and "无法判断清单" in txt


# ---------- --sandbox 守门 ----------
def test_sandbox_requires_block_c(tmp_path, net, capsys):
    assert cli.main(["inspect", "a/b", "--blocks", "A,D", "--sandbox"]) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "--sandbox 只作用于块 C" in err and "A,D,C" in err and net.calls == []


def test_sandbox_missing_bwrap_non_linux_and_root_fail_closed(monkeypatch, net, capsys):
    monkeypatch.setattr(SB, "_find_bwrap", lambda bwrap=None: None)
    assert cli.main(["inspect", "a/b", "--sandbox"]) == cli.EXIT_ENV
    assert "bubblewrap" in capsys.readouterr().err
    monkeypatch.setattr(SB, "_find_bwrap", lambda bwrap=None: "/usr/bin/bwrap")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["inspect", "a/b", "--sandbox"]) == cli.EXIT_ENV and "root" in capsys.readouterr().err
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    assert cli.main(["inspect", "a/b", "--sandbox"]) == cli.EXIT_ENV and "只支持 Linux" in capsys.readouterr().err
    assert net.calls == []


def test_preflight_refuses_root_without_starting_processes(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(SB, "_run_host", lambda *a, **k: (_ for _ in ()).throw(AssertionError("不应启动进程")))
    cap = SB.check_sandbox_capability()
    assert cap["supported"] is False and "root" in cap["reason"]
    r = SB.run_sandbox("/nonexistent", enabled=True)
    assert r["executed"] is False and any("root" in n for n in r["notes"])


@pytest.mark.parametrize("has_bwrap", [True, False], ids=["with-bwrap", "without-bwrap"])
def test_sandbox_run_prints_risk_warning(tmp_path, monkeypatch, net, capsys, has_bwrap):
    """与本机是否装了 bwrap 无关：有 bwrap 时打印风险警告；没有时在任何网络请求前以退出码 5 拒绝（fail closed）。"""
    install_repo(net)
    monkeypatch.setattr(SB, "running_as_root", lambda: False)
    monkeypatch.setattr(SB, "_find_bwrap", (lambda bwrap=None: "/usr/bin/bwrap") if has_bwrap else (lambda bwrap=None: None))
    if has_bwrap:
        run_cli(tmp_path, monkeypatch, net, extra=("--sandbox", "--blocks", "C"))
        err = capsys.readouterr().err
        assert "[警告] --sandbox" in err and "不是恶意软件分析沙箱" in err and "专用虚拟机" in err
    else:
        code = cli.main(["inspect", "a/b", "--sandbox", "--blocks", "C", "--out", str(tmp_path / "out"), "--cache", str(tmp_path / "cache"), "--no-wait", "--no-clone"])
        err = capsys.readouterr().err
        assert code == cli.EXIT_ENV == 5 and "bubblewrap" in err and "fail closed" in err
        assert net.calls == [] and not (tmp_path / "out").exists()


# ---------- 不可信沙箱输出 ----------
def test_sanitize_text_strips_ansi_and_controls():
    s = "ok\x1b[31mRED\x1b[0m\x1b]0;title\x07\x07\x00\u202ex\tz\n"
    out = SB.sanitize_text(s)
    assert out == "okREDx z " and "\x1b" not in out
    assert SB.sanitize_text("a" * 5000, 10) == "a" * 10 + "…"


def _wrap(*lines):
    return "@@OSS_REPO_CHECKUP_AUDIT_BEGIN\n" + "\n".join(lines) + "\n@@OSS_REPO_CHECKUP_AUDIT_END\n@@OSS_REPO_CHECKUP_RC 0\n"


def test_parse_output_limits_depth_size_and_ansi():
    deep = "[" * 100_000 + "]" * 100_000
    deep_obj = '{"k":"dns","x":' + "[" * (SB.MAX_JSON_DEPTH + 2) + "1" + "]" * (SB.MAX_JSON_DEPTH + 2) + "}"
    big = json.dumps({"k": "dns", "host": "a" * (SB.MAX_AUDIT_LINE + 10)})
    ansi = json.dumps({"k": "dns", "host": "evil\x1b[2J\x1b]52;c;cGF5bG9hZA==\x07.invalid", "rt": "py"})
    tricky = json.dumps({"k": "env", "key": "A[{]}\"\\", "rt": "py"})
    rc, evs = SB.parse_output(_wrap(deep, deep_obj, big, "not json", "[1,2]", ansi, tricky))
    assert rc == 0 and len(evs) == 2
    assert evs[0]["host"] == "evil.invalid" and evs[1]["key"] == "A[{]}\"\\"
    many = _wrap(*([json.dumps({"k": "env", "key": "K"})] * (SB.MAX_AUDIT_EVENTS + 50)))
    assert len(SB.parse_output(many)[1]) == SB.MAX_AUDIT_EVENTS
    att, cats = SB.classify([{"k": "exec", "rt": "shim", "tool": "curl", "args_b64": "LXMgaHR0cHM6Ly94LmludmFsaWQbWzMxbQ=="}])
    assert "\x1b" not in att["exec"][0]["cmd"] and "exec_suspicious" in cats


def test_render_sandbox_and_card_escape_untrusted_text():
    sb = {"enabled": True, "supported": True, "executed": True, "signal_level": "需关注", "rules_version": "p6-v2", "runtime": ["python"], "seconds": 1,
          "actions": [{"name": "py:import evil\x1b[31m|x", "timed_out": False}], "evidence": ["尝试解析外部域名：a\x1b]0;t\x07.invalid|b"],
          "outbound_attempts": [], "dns_attempts": [], "exec_attempts": [], "sensitive_fs_attempts": [], "env_probe_attempts": []}
    md = "\n".join(render_sandbox({"sandbox": sb, "audience": "internal"}))
    assert "\x1b" not in md and "\x07" not in md and "evil\\|x" in md
    card = build_card({"blocks": ["C"], "sandbox": sb, "security": None, "target_exec": {}}, [])
    c5 = [i for i in card.items if i.id == "C5"][0]
    assert "\x1b" not in c5.evidence and c5.state == "需关注"


# ---------- 离线重渲染 ----------
def test_from_metrics_offline_blocks_and_public(tmp_path, monkeypatch, net, capsys):
    out = tmp_path / "o"
    code = cli.main(["inspect", "--from-metrics", ALPHA, "--blocks", "c,D", "--public", "--out", str(out), "--cache", str(tmp_path / "c")])
    assert code == 0 and net.calls == []
    d = [p for p in out.iterdir() if p.is_dir()][0]
    md, m = (d / "report.md").read_text(encoding="utf-8"), json.loads((d / "metrics.json").read_text(encoding="utf-8"))
    assert m["blocks"] == ["C", "D"] and m["card"]["skipped_blocks"] == ["A", "B"] and m["audience"] == "public"
    blob = md + json.dumps(m, ensure_ascii=False)
    for leak in ("example-org", "alpha-kit", "requests@", "requirements.txt"):
        assert leak not in blob, leak
    assert "离线重渲染" in capsys.readouterr().err


def test_from_metrics_full_internal_and_partial_source(tmp_path, capsys):
    assert cli.main(["inspect", "--from-metrics", ALPHA, "--out", str(tmp_path / "a")]) == 0
    md = (tmp_path / "a" / "example-org__alpha-kit" / "report.md").read_text(encoding="utf-8")
    assert "example-org/alpha-kit" in md and "## 2. star" in md
    src = tmp_path / "a" / "example-org__alpha-kit"
    m = json.loads((src / "metrics.json").read_text(encoding="utf-8"))
    m["blocks"] = ["D"]
    (src / "metrics.json").write_text(json.dumps(m), encoding="utf-8")
    assert cli.main(["inspect", "--from-metrics", str(src), "--blocks", "A", "--out", str(tmp_path / "b")]) == cli.EXIT_USAGE
    assert "只含块 D" in capsys.readouterr().err
    assert cli.main(["inspect", "--from-metrics", str(src), "--blocks", "A,D", "--out", str(tmp_path / "b")]) == 0
    assert "只渲染块 D" in capsys.readouterr().err


def test_from_metrics_errors(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    other = tmp_path / "other.json"
    other.write_text("[1]", encoding="utf-8")
    for argv in (["--from-metrics", str(tmp_path / "missing.json")], ["--from-metrics", str(bad)], ["--from-metrics", str(other)],
                 ["a/b", "--from-metrics", ALPHA], ["--from-metrics", ALPHA, "--sandbox"], ["--from-metrics", ALPHA, "--baseline", ALPHA]):
        assert cli.main(["inspect", *argv]) == cli.EXIT_USAGE, argv
    capsys.readouterr()


# ---------- compare ----------
def test_compare_internal_files(tmp_path, capsys):
    out = tmp_path / "cmp"
    assert cli.main(["compare", ALPHA, BETA, "--out", str(out)]) == 0
    md = (out / "compare.md").read_text(encoding="utf-8")
    res = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert md == capsys.readouterr().out.rstrip("\n") + "\n"
    assert [r["label"] for r in res["repos"]] == ["example-org/alpha-kit", "example-org/beta-tool"]
    assert "## 4. 差异亮点" in md and "C1 依赖漏洞：example-org/alpha-kit 需关注" in md and "A2 相似与竞品项目：所有仓库都是「无法判断」" in md
    assert "## 6. 依据摘要（内部版）" in md and res["repos"][0]["source"] == ALPHA
    assert set(res["rows"]) >= {"A1", "A3", "A4.4", "B1", "C1", "C2", "C3", "C4", "C5", "D1", "D4", "D5"}
    assert "不是排名，也不是定论" in md


def test_compare_blocks_filter_and_dir_input(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    shutil.copy(BETA, d / "metrics.json")
    res = CMP.build_comparison([CMP.load_metrics(ALPHA), CMP.load_metrics(str(d))], blocks=("D", "C"))
    assert res["blocks"] == ["C", "D"] and all(r[0] in "CD" for r in res["rows"])


def test_compare_shows_skipped_blocks(tmp_path):
    a = CMP.load_metrics(ALPHA)
    b = CMP.load_metrics(BETA)
    b["card"]["skipped_blocks"] = ["C"]
    b["card"]["items"] = [i for i in b["card"]["items"] if i["block"] != "C"]
    res = CMP.build_comparison([a, b])
    assert res["repos"][1]["items"]["C1"] == {"skipped": True} and res["repos"][1]["block_states"]["C"]["state"] == SKIPPED
    md = CMP.render_markdown(res)
    assert "⏭ 已跳过" in md and "块 C 在原体检中未选择" in md


SNEAKY = ("secretco", "hush-project", "secretco/hush-project", "hush.secretco.example", "https://hush.secretco.example/x", "dev@secretco.example",
          "/home/alice/secret-work", "internal.corp.invalid", "C:\\Users\\bob\\hush")


def _sneaky_metrics(src, owner, name):
    m = json.loads(open(src, encoding="utf-8").read())
    m["repo"] = f"{owner}/{name}"
    m["meta"].update(full_name=f"{owner}/{name}", name=name, homepage=f"https://{name}.{owner}.example/x", description=f"{name} by {owner}, see dev@{owner}.example",
                     html_url=f"https://github.com/{owner}/{name}", owner={"login": owner})
    for i in m["card"]["items"]:
        extra = f" {owner}/{name} at https://{name}.{owner}.example/x /home/alice/secret-work internal.corp.invalid C:\\Users\\bob\\hush"
        if i.get("evidence"):
            i["evidence"] += extra
        if i.get("reason"):
            i["reason"] += extra
    return m


def test_compare_public_leak_prevention(tmp_path, capsys):
    srcs = []
    for owner, name, src in (("secretco", "hush-project", ALPHA), ("othercorp", "quiet-lib", BETA)):
        d = tmp_path / f"{owner}__{name}"
        d.mkdir()
        (d / "metrics.json").write_text(json.dumps(_sneaky_metrics(src, owner, name)), encoding="utf-8")
        srcs.append(str(d))
    out = tmp_path / "pub"
    assert cli.main(["compare", *srcs, "--public", "--out", str(out)]) == 0
    stdout = capsys.readouterr().out
    blob = (out / "compare.md").read_text(encoding="utf-8") + (out / "compare.json").read_text(encoding="utf-8") + stdout
    for leak in (*SNEAKY, "othercorp", "quiet-lib", "example-org", "alpha-kit", "beta-tool", str(tmp_path), "github.com", ".example", "Users"):
        assert leak not in blob, leak
    res = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert [r["label"] for r in res["repos"]] == ["Repo 1", "Repo 2"] and res["audience"] == "public"
    assert all("text" not in (c or {}) for r in res["repos"] for c in r["items"].values()) and all("source" not in r for r in res["repos"])
    assert "假名化 ≠ 匿名化" in blob


def test_scrub_public_patterns():
    t = CMP.scrub_public("see https://a.b/c, x@y.example, /home/u/p, /tmp/zz, foo.io and Proj-X here; Proj-Xtra stays", {"Proj-X"})
    for leak in ("https://", "x@y", "/home/u", "/tmp/zz", "foo.io"):
        assert leak not in t
    assert "［已去除］ here" in t and "Proj-Xtra" in t


def test_compare_errors(tmp_path, capsys):
    assert cli.main(["compare", ALPHA]) == cli.EXIT_USAGE and "至少需要 2 个" in capsys.readouterr().err
    assert cli.main(["compare", ALPHA, "no-such-thing"]) == cli.EXIT_USAGE and "既不是存在的文件" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    bad.write_text('{"repo": "demo_org/y"}', encoding="utf-8")
    assert cli.main(["compare", ALPHA, str(bad), "--out", str(tmp_path / "o")]) == cli.EXIT_USAGE and "缺少 repo 或 card" in capsys.readouterr().err
    empty = tmp_path / "emptydir"
    empty.mkdir()
    assert cli.main(["compare", ALPHA, str(empty), "--out", str(tmp_path / "o")]) == cli.EXIT_USAGE
    assert cli.main(["compare", ALPHA, BETA, "--blocks", "Q"]) == cli.EXIT_USAGE
    with pytest.raises(ValueError):
        CMP.load_metrics(str(tmp_path / "nope.json"))
    nj = tmp_path / "nj.json"
    nj.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        CMP.load_metrics(str(nj))


def test_compare_live_and_file_mixed(tmp_path, monkeypatch, net, capsys):
    install_repo(net)
    monkeypatch.setattr(cli, "datetime", FixedDT)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    out = tmp_path / "cmp"
    code = cli.main(["compare", "acme-labs/zeta-lib", ALPHA, "--no-clone", "--no-wait", "--blocks", "A,D", "--public", "--out", str(out), "--cache", str(tmp_path / "c")])
    assert code in (0, 2)
    res = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert res["blocks"] == ["A", "D"] and len(res["repos"]) == 2
    assert res["repos"][1]["block_states"]["A"]["skipped"] is False
    blob = (out / "compare.md").read_text(encoding="utf-8") + json.dumps(res, ensure_ascii=False)
    assert "zeta-lib" not in blob and "acme-labs" not in blob and TOKEN not in blob
    runs = out / "runs"
    assert runs.exists() and not any("zeta" in p.name for p in runs.iterdir())  # 公开版的单仓库输出目录也用假名


def test_entry_keyboard_interrupt(monkeypatch):
    monkeypatch.setattr(cli, "main", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(SystemExit) as e:
        cli._entry()
    assert e.value.code == 130


def test_unknown_items_are_reported_with_reason():
    res = CMP.build_comparison([CMP.load_metrics(ALPHA), CMP.load_metrics(BETA)])
    unk = res["repos"][1]["unknown"]
    assert unk and all(u["reason"] for u in unk) and all(res["repos"][1]["items"][u["id"]]["state"] == UNKNOWN for u in unk)
