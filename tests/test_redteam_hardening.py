"""红队审计加固的回归测试（B.1 ReDoS、B.2 不可信输出转义、B.3 沙箱抗伪造与隔离、A.5 --public 脱敏、C.1 卡片评估数字防漂移、
C.3 A4 上限「需关注」、C.6 冻结数据集哈希与 unmaintained 主语）。全部离线；真实 bwrap 用例只在本机隔离预检通过时运行。"""
import inspect
import json
import os
import tempfile
import time

import pytest

from oss_repo_checkup import card as C
from oss_repo_checkup import cli, client, compare, deps, features, publicmode, sanitize, security
from oss_repo_checkup import gitclone as G
from oss_repo_checkup import sandbox as SB
from oss_repo_checkup.activity import maintainer_notice
from oss_repo_checkup.eval import runner as R

ROOT = os.path.dirname(os.path.dirname(__file__))
RECORDS = os.path.join(ROOT, "eval", "records")
LIMIT_S = 1.0  # 线性实现在这些输入上都是毫秒级；旧的回溯正则要数秒到数分钟
POM_PROP = "<version>$" + "{v}</version>"


def _fast(fn, *a):
    t = time.perf_counter()
    out = fn(*a)
    assert time.perf_counter() - t < LIMIT_S, f"{fn.__name__} 超时（疑似 ReDoS）"
    return out


# ---------------- B.1 ReDoS ----------------
def test_node_script_refs_linear_on_adversarial_input():
    assert _fast(security.node_script_refs, "node " + "--a " * 50_000 + "!") == []
    assert _fast(security.node_script_refs, "node " + "-" * 100_000) == []
    assert security.node_script_refs("node --inspect ./bin/x.js && node y.mjs; nodex z.js") == ["./bin/x.js", "y.mjs"]
    assert security.node_script_refs("node " + " " * 3000 + "a.js") == ["a.js"]
    assert len(_fast(security.node_script_refs, "node a.js;" * 10_000)) <= security.MAX_SCRIPT_CHARS // 10 + 1


def test_parse_pom_linear_and_still_correct():
    pk, sk = _fast(deps.parse_pom, "<dependency>" + "<groupId>a" * 200_000, "pom.xml")
    assert pk == [] and sk == []
    pk, _ = _fast(deps.parse_pom, ("<dependency><groupId>g" * 50_000) + "</dependency>", "pom.xml")
    assert pk == []
    ok = ("<project><dependencies><dependency>\n <groupId> org.x </groupId><artifactId>lib</artifactId><version>1.2</version>\n</dependency>"
          "<dependency><groupId>g</groupId><artifactId>a</artifactId>" + POM_PROP + "</dependency></dependencies></project>")
    pk, skipped = deps.parse_pom(ok, "pom.xml")
    assert [(p["name"], p["version"]) for p in pk] == [("org.x:lib", "1.2")] and skipped
    tail = "<dependency><groupId>g</groupId><artifactId>a</artifactId><version>1</version></dependency>"
    assert deps.parse_pom("x" * (deps.MAX_POM_CHARS + 10) + tail, "pom.xml")[0] == []


@pytest.mark.parametrize("name,text", [
    ("go.mod", "require " + "a" * 200_000 + " " + "v" * 100_000),
    ("go.mod", ("\t" + "a." * 50_000 + "\n") * 3),
    ("Cargo.toml", "[dependencies]\n" + ("x" * 3000 + "\n") * 300),
    ("pyproject.toml", "dependencies = [" + "'" * 100_000),
])
def test_manifest_counts_linear(name, text):
    _fast(features.dep_counts, {name: text})


def test_manifest_counts_still_correct():
    out = features.dep_counts({
        "go.mod": "module m\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgolang.org/x/y v0.1.0\n)\nrequire c.io/d v2.0.0\n",
        "Cargo.toml": "[workspace]\n[dependencies]\nserde = \"1\"\nrand = \"0.8\"\n[dev-dependencies]\nx = \"1\"\n",
        "pyproject.toml": "[project]\ndependencies = [\n 'a>=1',\n \"b\",\n]\n",
    })
    by = {o["path"]: o for o in out}
    assert by["go.mod"]["count"] == 3 and by["Cargo.toml"]["count"] == 2 and by["Cargo.toml"]["monorepo"] and by["pyproject.toml"]["count"] == 2


# ---------------- B.2 不可信输出转义 ----------------
EVIL = "a\x1b[31mRED\x1b[0m\r\x07b\u202etxt.exe\u200b|<img src=x onerror=1>[c](javascript:1)\x9b2J"


def test_render_untrusted_strips_controls_and_escapes_markdown():
    md = sanitize.render_untrusted(EVIL)
    for bad in ("\x1b", "\r", "\x07", "\u202e", "\u200b", "\x9b", "<img", "[c]"):
        assert bad not in md
    assert "\\[c\\](javascript" in md  # 链接语法的方括号已转义，不会渲染成链接
    assert "&lt;img" in md and "\\|" in md and "RED" in md
    term = sanitize.render_untrusted(EVIL, md=False)
    assert "\x1b" not in term and "\r" not in term and "<img" in term  # 终端只清洗不转义
    assert sanitize.render_terminal("l1\x1b]0;title\x07\nl2\r") == "l1\nl2 "
    assert len(sanitize.render_untrusted("x" * 5000, limit=10)) <= 11


def test_deep_strip_cleans_keys_and_values():
    assert sanitize.deep_strip({"k\x1b[2J": ["v\u202e", {"n\r": "\x00x"}]}) == {"k": ["v", {"n ": "x"}]}


@pytest.mark.parametrize("h,ok", [("example.org", True), ("1.2.3.4", True), ("[::1]", True), ("a-b.c", True),
                                  ("evil.com\n|x", False), ("a b", False), ("<b>", False), ("x.com:80", False), ("", False),
                                  ("-bad.com", False), ("a" * 300, False), (None, False)])
def test_valid_host(h, ok):
    assert sanitize.valid_host(h) is ok


def test_sandbox_host_field_is_validated():
    assert SB._checked_host("evil.com\n| x")[0] == SB.INVALID_HOST
    assert SB._checked_host("example.org")[0] == "example.org"


def test_card_render_escapes_untrusted_evidence():
    it = C.Item("B2", "B", C._CAT["B2"][2], C.WATCH, "E3", evidence=EVIL)
    md = C.render_card(C.Card([it]))
    for bad in ("\x1b", "\r", "\u202e", "<img", "[c](javascript"):
        assert bad not in md


# ---------------- B.3 沙箱抗伪造与隔离收紧 ----------------
def _wrap_out(events):
    return SB.BEGIN_MARK + "\n".join(json.dumps(e) for e in events) + SB.END_MARK


def test_parse_rc_rejects_forged_marker():
    good = f"log\n{SB.RC_MARK}3\n"
    assert SB.parse_rc("x") is None
    assert SB.parse_rc(f"{SB.RC_MARK}0\n" + good) is None  # 目标伪造了一行标记 → 不唯一 → 无法判断
    src = inspect.getsource(SB.parse_rc) + inspect.getsource(SB._trailer)
    assert "rfind" in src and "count(RC_MARK) != 1" in src


def test_output_integrity_requires_heartbeats():
    assert SB.output_integrity("", [])  # 什么都没有：不完整
    events = [{"rt": "py", "pid": 5, "k": "_probe_start"}, {"rt": "py", "pid": 5, "k": "net", "host": "x"}]
    assert any("结束心跳缺失" in p for p in SB.output_integrity(_wrap_out(events), events))
    forged = [{"rt": "node", "pid": 9, "k": "_probe_end", "n": 0}]
    assert any("开始心跳" in p for p in SB.output_integrity(_wrap_out(forged), forged))


def test_c5_quiet_run_is_neutral_e3_not_green_e1():
    quiet = {"enabled": True, "supported": True, "executed": 1, "signal_level": "已运行，未观察到（无法排除篡改）", "entries": [], "evidence": []}
    it = C._build_c5({"sandbox": quiet})
    assert it.level == "E3" and "不代表安全" in it.evidence and "无法排除篡改" in it.evidence
    broken = {**quiet, "signal_level": "无法判断", "integrity": [{"problems": ["探针结束心跳缺失"]}]}
    assert C._build_c5({"sandbox": broken}).state == C.UNKNOWN


def test_bwrap_mounts_minimal_usr_and_masks_etc():
    a = SB.bwrap_argv("/usr/bin/bwrap", chdir="/work")
    pairs = [(a[i], a[i + 2]) for i in range(len(a) - 2) if a[i] in ("--ro-bind", "--ro-bind-try", "--bind", "--bind-try", "--dev-bind")]
    assert all(dst != "/usr" for _, dst in pairs)
    assert not any(op in ("--bind", "--bind-try", "--dev-bind") for op, _ in pairs)
    for m in SB.USR_MASKS:
        assert a[a.index(m) - 1] == "--tmpfs"
    assert "--nproc=32" in a
    SB.assert_mount_allowlist(a)
    cut = a.index("--")
    for extra in (["--ro-bind", "/home", "/home"], ["--bind", "/tmp/x", "/work/x"], ["--ro-bind", "/usr", "/usr"]):
        with pytest.raises(ValueError):
            SB.assert_mount_allowlist(a[:cut] + extra + a[cut:])


def test_safe_tmp_base_never_raises_with_tmpdir_under_home(monkeypatch):
    home = os.path.expanduser("~")
    monkeypatch.setattr(tempfile, "gettempdir", lambda: os.path.join(home, "tmp"))
    b = SB.safe_tmp_base()
    assert b is None or not b.startswith(home + os.sep)


def test_secret_env_rule_p6v2_exact_list():
    assert SB.RULES_VERSION == "p6-v2"
    for k in ("GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "MY_API_KEY"):
        assert SB.is_secret_env(k)
    for k in ("npm_config_cache", "npm_lifecycle_event", "npm_package_name", "GITHUB_ACTIONS", "CI", "TOKENIZERS_PARALLELISM", "HOME", "PATH"):
        assert not SB.is_secret_env(k)


def test_export_tree_does_not_use_git_archive():
    src = inspect.getsource(SB.export_tree)
    assert "ls-tree" in src and "cat-file" in src and '"archive"' not in src



def test_git_read_over_cap_fails_fast_not_after_timeout(tmp_path):
    """大仓库 ls-tree 输出超过上限时要立即报错（旧实现读到上限后 wait，git 写满管道阻塞到超时，单仓库白等 300 秒）。"""
    import subprocess
    w = tmp_path / "w"
    w.mkdir()
    for i in range(3000):
        (w / f"file_with_a_reasonably_long_name_{i:05d}.txt").write_text(str(i), encoding="utf-8")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-qm", "x"]):
        subprocess.run(cmd, cwd=w, env=env, check=True, capture_output=True)
    gd = str(w / ".git")
    t = time.perf_counter()
    with pytest.raises(ValueError):
        G.git_read(gd, ["ls-tree", "-r", "-l", "-z", "HEAD"], max_output=4096, timeout_s=30)
    assert time.perf_counter() - t < 10
    assert len(G.list_tree(gd)) == 3000  # list_tree 的输出上限按条目上限放宽

@pytest.mark.parametrize("name,ok", [("a/b", True), ("project_abcdef", True), ("../x", False), ("a/..", False), ("/etc/passwd", False),
                                     ("..", False), ("a\\b", False), ("a/b/c", False), (None, False)])
def test_from_metrics_repo_field_validated(name, ok):
    assert cli.valid_metrics_repo(name) is ok


def test_from_metrics_rejects_path_traversal(tmp_path, capsys):
    src = tmp_path / "metrics.json"
    src.write_text(json.dumps({"repo": "../../escape", "meta": {}, "api": {}}), encoding="utf-8")
    assert cli.main(["inspect", "--from-metrics", str(src), "--out", str(tmp_path / "o"), "--cache", str(tmp_path / "c")]) == cli.EXIT_USAGE
    assert "合法的 OWNER/REPO" in capsys.readouterr().err
    assert not (tmp_path.parent / "escape").exists()


class _R:
    def __init__(self, code, loc=None):
        self.status_code, self.headers = code, ({"location": loc} if loc else {})


def test_http_redirect_to_disallowed_host_refused(tmp_path):
    c = client.Client(str(tmp_path), token="t0k", log=lambda *a: None)
    seen = []

    def fake_get(url, params=None, headers=None, timeout=None, allow_redirects=True):
        assert allow_redirects is False
        seen.append(url)
        return _R(302, "https://evil.invalid/steal")
    c.s.get = fake_get
    with pytest.raises(client.RedirectRefused):
        c._send(client.API + "/repos/a/b", None, {"Authorization": "Bearer t0k"}, None)
    assert seen == [client.API + "/repos/a/b"]


def test_http_redirect_hop_limit(tmp_path):
    c = client.Client(str(tmp_path), log=lambda *a: None)
    c.s.get = lambda url, **k: _R(302, client.API + "/loop")
    with pytest.raises(client.RedirectRefused):
        c._send(client.API + "/loop", None, {}, None)


# ---------------- A.5 --public 脱敏补强 ----------------
def test_public_facts_coarsened():
    f = compare._public_facts({"stargazers_count": 12345, "forks_count": 7, "created": "2019-05-06T01:02:03Z"})
    assert f["stargazers_count"] == compare.coarse_count(12345) and "12345" not in str(f["stargazers_count"])
    assert f["created"] == "2019"


def test_scrub_short_names_and_all_tlds():
    out = compare.scrub_public("see jq and fd at foo.de bar.jp baz.co.uk q.dev", ["jq", "fd"])
    for leak in ("jq", "fd", "foo.de", "bar.jp", "baz.co.uk", "q.dev"):
        assert leak not in out
    assert "config.json" in compare.scrub_public("config.json", [])  # 文件名不当域名


def test_public_scrub_cleans_dict_keys():
    out = json.dumps(publicmode._scrub({"jq": "jq rocks", "k": ["fd"]}, ["jq", "fd"], {}), ensure_ascii=False)
    assert "jq" not in out and "fd" not in out


# ---------------- C.1 卡片评估数字防漂移 ----------------
def _rec(key):
    with open(os.path.join(RECORDS, C.EVAL_RECORDS[key]), encoding="utf-8") as f:
        return json.load(f)


def test_card_eval_numbers_match_frozen_records():
    E = C.EVAL_NUMBERS
    s = _rec("c2_synth")["confusion"]
    assert (E["c2_synth_tp"], E["c2_synth_pos"], E["c2_synth_fp"], E["c2_synth_neg"]) == (s["tp"], s["tp"] + s["fn"], s["fp"], s["fp"] + s["tn"])
    r = _rec("c2_repos")
    x = r["extra"]
    assert E["c2_repos_n"] == x["n_repos"] == r["n_cases"] and E["c2_repos_high"] == x["high_alert_repos"]
    assert max(x["high_alert_repos"], x["repos_with_medium"]) <= E["c2_repos_watch"] <= x["high_alert_repos"] + x["repos_with_medium"]
    t = _rec("c3_absent")
    assert (E["c3_absent_fp"], E["c3_absent_n"]) == (t["confusion"]["fp"], t["n_cases"])
    p = _rec("c4")["confusion"]
    assert (E["c4_tp"], E["c4_pos"], E["c4_fp"], E["c4_neg"]) == (p["tp"], p["tp"] + p["fn"], p["fp"], p["fp"] + p["tn"])
    assert "6.7%" in C.C2_EVAL_NOTE and "9/30（30.0%）" in C.C2_EVAL_NOTE


def test_card_has_no_stale_unsourced_claims():
    src = inspect.getsource(C)
    assert ("自 2026" + "-07 起") not in src and ("换令牌都" + "补不齐") not in src


# ---------------- C.3 A4 最高只标「需关注」 ----------------
def test_a4_capped_at_watch():
    assert C.A4_MAX_STATE == C.WATCH
    for iid in ("A4.1", "A4.3", "A4.4"):
        it = C._a4_watch(iid, "证据", "方法", "高")
        assert it.state == C.WATCH and "最高只标「需关注」" in it.evidence
    src = inspect.getsource(C._build_a_items)
    a4 = src[src.index("# ---- A4.1"):src.index("# ---- A3")]
    assert "SUSPICIOUS" not in a4  # A4.1–A4.4 的代码路径里不再出现红灯


# ---------------- C.6 冻结数据集哈希 / unmaintained 主语 ----------------
def test_eval_check_includes_dataset_hashes(tmp_path):
    ev = tmp_path / "eval"
    (ev / "datasets").mkdir(parents=True)
    (ev / "datasets" / "d.jsonl").write_text('{"a": 1}\n', encoding="utf-8")
    fz = ev / "frozen.json"
    fz.write_text("{}", encoding="utf-8")
    R.freeze_dataset_files(str(fz))
    frozen = json.loads(fz.read_text(encoding="utf-8"))
    assert R.check_dataset_files(frozen, str(fz)) == []
    (ev / "datasets" / "d.jsonl").write_text('{"a": 2}\n', encoding="utf-8")
    assert any("内容已变更" in p for p in R.check_dataset_files(frozen, str(fz)))
    (ev / "datasets" / "new.jsonl").write_text("{}\n", encoding="utf-8")
    assert any("未登记哈希" in p for p in R.check_dataset_files(frozen, str(fz)))
    assert any("尚未登记" in p for p in R.check_dataset_files({}, str(fz)))



def test_eval_check_accepts_byte_hash_datasets(tmp_path):
    """profile_class 这类自带加载器的标注集用原始字节哈希登记；check 要认这种口径，内容被改也要报出来。"""
    ev = tmp_path / "eval"
    (ev / "datasets").mkdir(parents=True)
    (ev / "records").mkdir()
    ds = ev / "datasets" / "prof.jsonl"
    ds.write_text('{"id": "p1", "repo": "a/b", "label": "open"}\n', encoding="utf-8")
    (ev / "records" / "r.json").write_text(json.dumps({"dataset": {"name": "prof"}}), encoding="utf-8")
    fz = ev / "frozen.json"
    fz.write_text(json.dumps({"profile_class": {"dataset_hash": R.file_sha256(str(ds)), "record": "records/r.json"}}), encoding="utf-8")
    R.freeze_dataset_files(str(fz))
    frozen = json.loads(fz.read_text(encoding="utf-8"))
    assert R.check_dataset_files(frozen, str(fz)) == []
    ds.write_text('{"id": "p1", "repo": "a/b", "label": "closed"}\n', encoding="utf-8")
    probs = R.check_dataset_files(frozen, str(fz))
    assert any("内容已变更" in x for x in probs) and any("profile_class" in x for x in probs)

@pytest.mark.parametrize("readme,kind", [
    ("# foo\n\n**Unmaintained**: use bar instead.\n", "deprecated"),
    ("# foo\n\nStatus: unmaintained\n", "deprecated"),
    ("# foo\n\nThis project is no longer maintained.\n", "deprecated"),
    ("# foo\n\nfoo replaces the unmaintained old-lib with a modern API.\n", None),
    ("# foo\n\nA fork of unmaintained upstream xyz.\n", None),
])
def test_unmaintained_requires_project_subject(readme, kind):
    assert (maintainer_notice(readme, name="foo") or {}).get("kind") == kind


# ---------------- 真实 bwrap：TMPDIR 在 $HOME 下不崩溃、不落盘到 $HOME ----------------
CAP = SB.check_sandbox_capability()


@pytest.mark.skipif(not CAP.get("supported"), reason="本机没有可用的 bwrap 隔离")
def test_real_bwrap_with_tmpdir_under_home(tmp_path, monkeypatch):
    from oss_repo_checkup.eval import sandbox as ESB
    d = tmp_path / "repo"
    ESB.materialize({"setup.py": "x = 1\n"}, str(d))
    home_tmp = os.path.join(os.path.expanduser("~"), ".orc-test-tmpdir")
    os.makedirs(home_tmp, exist_ok=True)
    try:
        monkeypatch.setenv("TMPDIR", home_tmp)
        monkeypatch.setattr(tempfile, "tempdir", None)
        r = SB.run_sandbox(str(d), enabled=True, params={"action_timeout_s": 4, "wall_timeout_s": 10})
        assert isinstance(r, dict) and r.get("enabled")
        assert not os.listdir(home_tmp)  # 一次性目录没有落在 $HOME 下
    finally:
        try:
            os.rmdir(home_tmp)
        except OSError:
            pass


# ---------------- D.3 报告页脚附数据许可完整 URL ----------------
def test_report_header_has_full_data_license_urls():
    import oss_repo_checkup.report as RP
    src = inspect.getsource(RP)
    assert src.count("https://cdla.dev/permissive-2-0/") >= 2
    assert src.count("https://creativecommons.org/licenses/by/4.0/") >= 2


# ---------------- 复审补修：4 处平方级正则（re.M + ^\s*） ----------------
_ADV_LIMIT_S = 0.2  # 修复后 100 KB 对抗输入为毫秒级；修复前同样输入要数秒到数十秒
_ADV_INPUTS = {
    "blank_lines": "\n" * 100_000,
    "space_blank_lines": " \n" * 50_000,
    "tab_blank_lines": "\t\n" * 50_000,
    "crlf_blank_lines": "\r\n" * 50_000,
}
_ADV_SCANNERS = {
    "uses_rx": lambda t: security.scan_workflow(".github/workflows/ci.yml", t),
    "dockerfile_run": lambda t: security.scan_c2_file("Dockerfile", t),
    "setup_py": lambda t: security.dep_entries("setup.py", t),
    "go_mod": lambda t: security.dep_entries("go.mod", t),
}


@pytest.mark.parametrize("scanner", sorted(_ADV_SCANNERS))
@pytest.mark.parametrize("inp", sorted(_ADV_INPUTS))
def test_multiline_indent_regexes_linear_on_blank_lines(scanner, inp):
    text = _ADV_INPUTS[inp]
    fn = _ADV_SCANNERS[scanner]
    t = time.perf_counter()
    fn(text)
    dt = time.perf_counter() - t
    assert dt < _ADV_LIMIT_S, f"{scanner}/{inp}: {dt:.3f}s（疑似平方级回溯）"


def test_multiline_indent_regexes_still_match_indented_lines():
    wf = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      -  uses:  'foo/bar@v1'  # c\n        uses: x/y@v2\n"
    notes = [f["note"] for f in security.scan_workflow("w.yml", wf)]
    assert any(n.startswith("3 个") for n in notes), notes
    rules = [f["rule"] for f in security.scan_c2_file("Dockerfile", "FROM x\n  RUN apt-get update && curl -sL https://example.invalid/y -o y\n")]
    assert "dockerfile_run_download" in rules
    assert ("pypi", "requests", "runtime") in security.dep_entries("setup.py", "setup(install_requires=['requests>=2', 'flask'])\n")
    assert ("pypi", "flask", "runtime") in security.dep_entries("setup.cfg", "[options]\ninstall_requires =\n    flask\n")
    go = security.dep_entries("go.mod", "module x\n\nrequire (\n\tgithub.com/a/b v1.2.3\n)\nrequire golang.org/x/sys v0.1.0\n")
    assert ("go", "github.com/a/b", "runtime") in go and ("go", "golang.org/x/sys", "runtime") in go


# ---------------- 复审补修：compare 时间戳默认 UTC（Z） ----------------
def test_compare_generated_at_default_utc(tmp_path, monkeypatch):
    from oss_repo_checkup import util
    monkeypatch.delenv(util.TZ_ENV, raising=False)
    monkeypatch.setenv("TZ", "Asia/Shanghai")
    time.tzset()
    util.set_report_tz(None)
    ex = os.path.join(ROOT, "examples", "metrics")
    try:
        for extra in ([], ["--public"]):
            out = tmp_path / ("pub" if extra else "int")
            assert cli.main(["compare", os.path.join(ex, "alpha-kit.json"), os.path.join(ex, "beta-tool.json"), "--out", str(out), *extra]) == 0
            res = json.loads((out / "compare.json").read_text(encoding="utf-8"))
            assert res["generated_at"].endswith("Z"), res["generated_at"]
            assert "+08:00" not in res["generated_at"]
    finally:
        time.tzset()


# ---------------- 复审补修：画像分类依据中的目录名转义 ----------------
def _mk_git_repo(tmp_path, files):
    import subprocess
    d = str(tmp_path / "repo")
    os.makedirs(d)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@x.invalid", "GIT_CONFIG_GLOBAL": "/dev/null"}
    for p, t in files.items():
        fp = os.path.join(d, p)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w", encoding="utf-8") as f:
            f.write(t)
    for a in (["git", "init", "-q", "-b", "main"], ["git", "add", "-A"], ["git", "commit", "-qm", "i"]):
        subprocess.run(a, cwd=d, check=True, capture_output=True, env=env)
    return d + "/.git"


def test_profile_classification_reasons_escape_directory_names(tmp_path):
    from oss_repo_checkup import profile as PF
    from oss_repo_checkup import report as RP
    texts = json.load(open(os.path.join(ROOT, "tests", "fixtures", "license_texts.json"), encoding="utf-8"))
    bad = ["<script>alert(1)</script>", "[clk](javascript:alert(1))"]
    files = {"LICENSE": texts["MIT"], "README.md": "# Foo\n", "foo/cli.py": "def main():\n    pass\n"}
    for b in bad:
        files[f"{b}/ee/LICENSE"] = "Foo Enterprise License. All rights reserved. Proprietary."
        for i in range(6):
            files[f"{b}/ee/f{i}.py"] = "x = 1\n"
    repo = _mk_git_repo(tmp_path, files)
    prof = PF.collect_profile(repo, "foo", "foo", {"license": {"spdx_id": "MIT", "name": "MIT"}}, {"releases": []})
    prof["available"] = True
    assert prof["classification"]["class"] == "open_core_cloud"
    reasons = "；".join(prof["classification"]["reasons"])
    assert all(b in reasons for b in bad), reasons  # 确认恶意目录名确实进入了分类依据
    md = "\n".join(RP.render_profile({"profile": prof}))
    line = next(x for x in md.splitlines() if "画像分类" in x)
    assert "<script>" not in md and "</script>" not in md
    assert "[clk](javascript:" not in md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in line
    assert "\\[clk\\](javascript:alert(1))" in line


def test_license_signal_and_scorecard_text_escaped(tmp_path):
    from oss_repo_checkup import profile as PF
    from oss_repo_checkup import report as RP
    evil = "<script>alert(1)</script> [clk](javascript:alert(1))"
    repo = _mk_git_repo(tmp_path, {"LICENSE": "MIT License\n\nPermission is hereby granted, free of charge.", "README.md": "# Foo\n"})
    prof = PF.collect_profile(repo, "foo", "foo", {"license": {"spdx_id": "MIT", "name": "MIT"}}, {"releases": []})
    prof["available"] = True
    prof["classification"] = {"class": "open", "reasons": [evil]}
    prof["license"]["signals"] = list(prof["license"]["signals"]) + [{"kind": "x", "text": evil, "paths": []}]
    md = "\n".join(RP.render_profile({"profile": prof}))
    assert "<script>" not in md and "[clk](javascript:" not in md and md.count("&lt;script&gt;") >= 2
    src = inspect.getsource(RP._render_block_d)
    assert "_u(n, 100)" in src and "_u(sc, 20)" in src


# ---------------- A8/A7：公开版清洗、仓库地址与标注集邮箱正则的长输入上限 ----------------
def test_scrub_public_caps_long_strings_before_url_email_regexes():
    for evil in ("a" * 200_000, "a." * 100_000, "x@" + "a" * 200_000, "ab-" * 70_000, "/home/" + "b" * 200_000):
        out = _fast(compare.scrub_public, evil, {"demo_org/r": "Repo 1"})
        assert len(out) <= compare.MAX_SCRUB_CHARS + len(compare.SCRUB_TRUNCATED)
    long = "word " * 900 + "see https://example.invalid/x and dev@mail.example.invalid " + "tail " * 900
    out = compare.scrub_public(long, {})
    assert out.endswith(compare.SCRUB_TRUNCATED) and "example.invalid" not in out and "@" not in out
    short = "see https://example.invalid/x mail dev@mail.example.invalid demo_org/r"
    out = compare.scrub_public(short, {"demo_org/r": "Repo 1"})
    assert "［链接已去除］" in out and "［邮箱已去除］" in out and "demo_org" not in out
    assert compare.cap_for_scrub("a" * 5000 + " https://example.invalid/" + "z" * 10).endswith(compare.SCRUB_TRUNCATED)


def test_compare_scrub_tree_long_values_and_keys_fast():
    tree = {"k" * 50_000: ["a" * 100_000, {"v": "1." * 50_000}]}
    out = _fast(publicmode.scrub_tree, tree, lambda t: compare.scrub_public(t, {}))
    assert all(len(k) <= compare.MAX_SCRUB_CHARS + len(compare.SCRUB_TRUNCATED) for k in out)


def test_repo_rx_bounded_and_rejects_overlong_input():
    assert cli.parse_repo("https://github.com/demo_org/r.git") == ("demo_org", "r")
    for evil in ("a" * 100_000, "a/" + "b" * 100_000 + "!", "a" * 101 + "/b", "a/" + "." * 50_000 + "x\n"):
        with pytest.raises(cli.UsageError):
            _fast(cli.parse_repo, evil)
    assert _fast(cli.REPO_RX.match, "a/" + "b." * 50_000 + "!") is None


def test_eval_dataset_email_regex_bounded():
    from oss_repo_checkup.eval import dataset as DS
    assert DS._EMAIL.search("contact dev@mail.example.invalid now")
    for evil in ("a" * 200_000, "a@" * 100_000, "x" * 100 + "@" + "y" * 100_000):
        _fast(DS._EMAIL.search, evil)
