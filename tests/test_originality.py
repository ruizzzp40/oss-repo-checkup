import random

from test_profile import make_repo

from oss_repo_checkup import card as C
from oss_repo_checkup import originality as O


def _gen(seed, n=80):
    """生成结构各异的伪代码（token 序列不重复），名字带 seed 以便改名。"""
    rng = random.Random(seed)  # noqa: S311
    ops = ["+", "-", "*", "%"]
    out = []
    for i in range(n):
        body = []
        for _ in range(rng.randrange(3, 9)):
            kind = rng.randrange(4)
            a, b = rng.randrange(50), rng.randrange(50)
            if kind == 0:
                body.append(f"    v{a} = v{b} {rng.choice(ops)} {rng.randrange(99)}")
            elif kind == 1:
                body.append(f"    if v{a} > {b}:\n        return [v{a}, v{b}, {rng.randrange(9)}]")
            elif kind == 2:
                body.append(f"    for k in range({a}):\n        total = total {rng.choice(ops)} k * {b}")
            else:
                body.append(f"    # note {a}\n    result = helper_{a}(v{b}, {rng.randrange(9)})")
        out.append(f"def func_{seed}_{i}(x, y):\n" + "\n".join(body) + "\n    return None\n")
    return "\n".join(out)


CODE_A = _gen(1)


def _gen_other(seed, n=80):
    """另一套语法（类/while/字典），与 _gen 的 token 模板不同。"""
    rng = random.Random(seed)  # noqa: S311
    out = []
    for i in range(n):
        lines = [f"class Thing{i}(Base{rng.randrange(9)}):", f"    def run(self, a, b={rng.randrange(99)}):"]
        for _ in range(rng.randrange(3, 8)):
            k = rng.randrange(3)
            lines.append([f"        while self.q[{rng.randrange(9)}] < a:\n            self.q.append({{'k': a, 'z': b}})", f"        with open(self.path) as fh:\n            data = fh.read({rng.randrange(99)})",
                          f"        raise ValueError('bad {rng.randrange(99)}', a, b)"][k])
        out.append("\n".join(lines) + "\n")
    return "\n".join(out)


CODE_B = _gen_other(2)


def test_tokens_normalize_identifiers_strings_numbers_comments():
    t = O.tokens('def foo(a):\n    # c\n    s = "hi"\n    return a + 12  # tail\n', ".py")
    assert t[:3] == ["def", "v", "("] and "s" in t and "n" in t and "c" not in t and "tail" not in t
    c = O.tokens("int x = 1; // c\n/* blk */ char *p = 'a';", ".c")
    assert "blk" not in c and c.count("s") == 1
    assert O.tokens('"""doc"""\nx = 1', ".py") == ["v", "=", "n"]


def test_winnow_deterministic_and_short_input():
    toks = O.tokens(CODE_A, ".py")
    a, b = O.winnow(toks, 16, 10), O.winnow(toks, 16, 10)
    assert a == b and len(a) > 50
    assert O.winnow(["a"] * 5, 16, 10) == set()
    assert len(O.winnow(["a", "b", "c"] * 7, 16, 10)) >= 1  # 短于窗口也给 1 个
    assert len(O.winnow(toks[:20], 16, 10)) == 1


def test_compare_and_similar_for_rename_copy_vs_unrelated():
    fa = O.fingerprint([("a.py", CODE_A)])
    renamed = CODE_A.replace("func_", "zzz_").replace("total", "acc").replace("# note", "# changed")
    fb = O.fingerprint([("moved/b.py", renamed)])
    fc = O.fingerprint([("c.py", CODE_B)])
    same, other = O.compare(fa, fb), O.compare(fa, fc)
    assert O.similar(same) and same["contain_ab"] > 0.95
    assert not O.similar(other)
    assert O.compare({"fp": set()}, fa)["contain_ab"] == 0.0 and not O.similar({"shared": 0, "contain_ab": 0, "contain_ba": 0})
    # 子集拷贝：被包含度高的方向触发
    sub = O.fingerprint([("a.py", CODE_A + "\n" + CODE_B)])
    assert O.similar(O.compare(fa, sub))


def test_select_files_rules():
    tree = [{"path": "src/a.py", "size": 500, "sha": "1"}, {"path": "node_modules/x.js", "size": 500, "sha": "2"}, {"path": "docs/readme.md", "size": 500, "sha": "3"},
            {"path": "tiny.py", "size": 10, "sha": "4"}, {"path": "huge.py", "size": 10**7, "sha": "5"}, {"path": "nosize.py", "size": None, "sha": "6"}, {"path": "lib/b.go", "size": 500, "sha": "7"}]
    assert [f["path"] for f in O.select_files(tree)] == ["lib/b.go", "src/a.py"]
    assert len(O.select_files(tree, {"max_files": 1})) == 1
    assert len(O.select_files(tree, {"max_total_bytes": 700})) == 1
    assert O.ext_of("Makefile") == ""


def test_history_features_and_flags():
    day = 86400
    created = 1_700_000_000
    normal = [{"at": created - 2 * day + i * day, "ct": created - 2 * day + i * day, "merge": False} for i in range(30)]
    f = O.history_features(normal, created)
    assert not (f["squashed"] or f["imported"] or f["mass_same_ts"]) and O.history_flags(f) == []
    sq = O.history_features([{"at": created, "ct": created, "merge": False}], created)
    assert sq["squashed"] and "压缩" in O.history_flags(sq)[0]
    imp = O.history_features([{"at": created - 400 * day + i, "ct": created - 400 * day + i, "merge": False} for i in range(20)], created)
    assert imp["imported"] and any("导入式" in x for x in O.history_flags(imp))
    mass = O.history_features([{"at": created - i, "ct": created, "merge": False} for i in range(20)], created)
    assert mass["mass_same_ts"] and any("同一时间戳" in x for x in O.history_flags(mass))
    assert O.history_features([], created)["n_commits"] == 0
    big = [{"at": created + i, "ct": created + (i % 3), "merge": False} for i in range(6000)]
    assert O.history_features(big, created)["same_ts_share"] > 0.3


def test_load_files_from_bare_repo_and_analyze(tmp_path):
    d1, d2 = tmp_path / "t", tmp_path / "c"
    d1.mkdir(); d2.mkdir()
    big = CODE_A * 1  # >200 bytes
    target = O.load_files(make_repo(d1, {"src/app.py": big, "README.md": "x"}))
    cand_files = O.load_files(make_repo(d2, {"lib/other.py": big.replace("func_", "g_"), "README.md": "y"}))
    assert [p for p, _ in target] == ["src/app.py"]
    meta = {"created_at": "2024-01-01T00:00:00Z", "parent": None}
    cands = [{"id": 1, "owner_id": 9, "full_name": "demo_org/older", "created_at": "2020-01-01T00:00:00Z", "stargazers_count": 5, "license": "MIT"},
             {"id": 2, "owner_id": 8, "full_name": "demo_org/newer", "created_at": "2025-01-01T00:00:00Z"},
             {"id": 3, "owner_id": 7, "full_name": "demo_org/big", "created_at": "2019-01-01T00:00:00Z"}]
    out = O.analyze(meta, [], target, cands, lambda c: cand_files if c["id"] == 1 else None, lambda k, v: f"{k}_{v}")
    assert out["n_compared"] == 1 and out["n_unavailable"] == 1 and out["rows"][0]["similar"] and out["rows"][0]["days_earlier"] > 1000
    assert O.analyze(meta, [], [], cands, lambda c: None, lambda k, v: "p")["available"] is False


def _m(o, lic="MIT"):
    return {"originality": o, "meta": {"license": lic}}


def _row(similar=True, parent=False, mx=0.9):
    return {"similar": similar, "is_parent": parent, "contain_ab": mx, "contain_ba": 0.1, "shared": 500, "days_earlier": 400, "license": "GPL-3.0", "name": "demo_org/x", "repo_id": 1, "created_at": "2020-01-01", "stars": 3}


def test_card_a1_states():
    base = {"available": True, "history": {"squashed": False}, "history_flags": [], "rows": [], "n_compared": 0, "n_unavailable": 0, "cands_older": 0}
    assert C._build_a1({}).state == C.UNKNOWN and C._build_a1(_m({"available": False, "reason": "x"})).state == C.UNKNOWN
    it = C._build_a1(_m(dict(base, rows=[_row()], n_compared=1)))
    assert it.state == C.SUSPICIOUS and it.confidence == "中" and "许可证" in it.evidence
    assert C._build_a1(_m(dict(base, rows=[_row(mx=0.55)], n_compared=1))).confidence == "低"
    assert C._build_a1(_m(dict(base, rows=[_row(parent=True)], n_compared=1))).state == C.NORMAL
    assert "合法 fork" in C._build_a1(_m(dict(base, rows=[_row(parent=True)], n_compared=1))).evidence
    w = C._build_a1(_m(dict(base, history_flags=["导入式历史"], history={"squashed": False})))
    assert w.state == C.WATCH
    assert C._build_a1(_m(dict(base, history_flags=["x"], history={"squashed": True}))).state == C.UNKNOWN
    n = C._build_a1(_m(dict(base, rows=[_row(similar=False)], n_compared=1)))
    assert n.state == C.NORMAL and "未发现更早来源" in n.evidence and "覆盖范围" in n.evidence


def test_cli_collect_originality_paths(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from oss_repo_checkup import cli as cli_mod
    from oss_repo_checkup import gitclone as G
    meta = {"created_at": "2024-01-01T00:00:00Z", "parent": None}
    a = SimpleNamespace(no_clone=False, cache=str(tmp_path))
    assert cli_mod._collect_originality(SimpleNamespace(no_clone=True, cache="x"), "demo_org", "r", meta, [], [], None, lambda k, v: "p")["reason"] == "用户指定 --no-clone"
    monkeypatch.setattr(cli_mod, "safe_clone", lambda *x, **k: G.CloneResult("oversize", None, 1, 0.1, "太大"))
    assert cli_mod._collect_originality(a, "demo_org", "r", meta, [], [], None, lambda k, v: "p")["available"] is False
    d1, d2 = tmp_path / "t", tmp_path / "c"
    d1.mkdir(); d2.mkdir()
    paths = {"demo_org/r": make_repo(d1, {"src/app.py": CODE_A}), "demo_org/old": make_repo(d2, {"lib/x.py": CODE_A.replace("func_", "q_")})}

    def fake(owner, repo, cache, **k):
        if repo == "gone":
            return G.CloneResult("oversize", None, 1, 0.1, "太大")
        return G.CloneResult("ok", paths[f"{owner}/{repo}"], 1, 0.1)
    monkeypatch.setattr(cli_mod, "safe_clone", fake)
    cands = [{"id": 1, "owner_id": 2, "full_name": "demo_org/old", "created_at": "2020-01-01T00:00:00Z", "size": 10},
             {"id": 2, "owner_id": 3, "full_name": "demo_org/gone", "created_at": "2020-01-01T00:00:00Z", "size": 10},
             {"id": 3, "owner_id": 4, "full_name": "demo_org/huge", "created_at": "2020-01-01T00:00:00Z", "size": 10**9},
             {"id": 4, "owner_id": 5, "full_name": "demo_org/new", "created_at": "2025-01-01T00:00:00Z", "size": 1}]
    out = cli_mod._collect_originality(a, "demo_org", "r", meta, [], cands, None, lambda k, v: f"{k}{v}")
    assert out["available"] and out["cands_older"] == 2 and out["n_compared"] == 1 and out["n_unavailable"] == 1 and out["rows"][0]["similar"]
    monkeypatch.setattr(cli_mod.OR, "load_files", lambda p, *a: (_ for _ in ()).throw(RuntimeError("boom")))
    assert "读取失败" in cli_mod._collect_originality(a, "demo_org", "r", meta, [], cands, None, lambda k, v: "p")["reason"]


def test_report_originality_section_and_public_scrub():
    from oss_repo_checkup import report as RP
    from oss_repo_checkup.publicmode import publicize
    from oss_repo_checkup.util import Pseudo
    o = {"available": True, "history": {"n_commits": 30, "first_commit_days_before_created": 1.0, "same_ts_share": 0.1}, "history_flags": ["导入式历史"], "parent": "real-owner/real-parent",
         "rows": [dict(_row(), name="real-owner/real-parent", repo_id=7, owner_pid="owner_x")], "n_compared": 1, "cands_older": 1}
    md = "\n".join(RP.render_originality({"originality": o}))
    assert "real-owner/real-parent" in md and "历史指示项：导入式历史" in md and "暂不输出" in md and "不等于抄袭" in md
    assert "无法判断" in "\n".join(RP.render_originality({"originality": {"available": False, "reason": "无克隆"}}))
    assert "没有创建时间更早" in "\n".join(RP.render_originality({"originality": dict(o, rows=[])}))
    m = {"repo": "real-owner/real-repo", "meta": {"name": "real-repo", "full_name": "real-owner/real-repo", "parent": "real-owner/real-parent"}, "originality": o, "impersonation": {"rows": []}}
    pub, _ = publicize(m, Pseudo(str(__import__("tempfile").mkdtemp())))
    blob = __import__("json").dumps(pub, ensure_ascii=False)
    assert "real-parent" not in blob and "real-owner" not in blob and pub["meta"]["parent"] is None
