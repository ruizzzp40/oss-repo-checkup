"""生成离线示例（examples/）：两个**完全合成**的仓库（example-org/alpha-kit、example-org/beta-tool）的 metrics.json。

数据来自测试用的假 GitHub 响应（tests/fixtures/github，全部合成），不访问网络、不克隆真实仓库。
README 与 CI 里的文档命令用它们演示 inspect --from-metrics / --blocks / --public 与 compare。
用法：.venv/bin/python scripts/make_examples.py   （会覆盖 examples/metrics/*.json；"现在"固定为 2026-12-13，结果可复现）
"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

import pytest  # noqa: E402
from conftest import NOW_TS, FakeNet, install_repo, make_history_repo, run_cli  # noqa: E402
from test_profile import OPEN_CORE, make_repo  # noqa: E402

import oss_repo_checkup.client as client_mod  # noqa: E402
from oss_repo_checkup import cli as cli_mod  # noqa: E402
from oss_repo_checkup import gitclone as G  # noqa: E402

OUT = os.path.join(ROOT, "examples", "metrics")
SPEC = [(d, "a", False) for d in (2, 9, 20, 33, 60, 95)] + [(d, "b", False) for d in (5, 40)]


def _strip(m):
    """示例文件里不需要的大字段（API 端点明细、记账序列），减小体积；不影响渲染。"""
    m["api"]["usage"] = {k: v for k, v in (m["api"].get("usage") or {}).items() if k in ("rate_limit_endpoint", "core_unaccounted", "core_non304_requests")}
    return m


def one(tmp, owner, repo, clone, **inst):
    from pathlib import Path
    tmp = Path(tmp)
    mp = pytest.MonkeyPatch()
    try:
        net = FakeNet()
        mp.setattr(client_mod.requests, "Session", net.session)
        mp.setattr(client_mod.time, "sleep", lambda s: None)
        if clone:
            hist = make_history_repo(tmp / "hist.git", NOW_TS, SPEC)
            n = [0]

            def fake(o, r, cache, **kw):
                if kw.get("depth") == 1:
                    n[0] += 1
                    d = tmp / f"prof{n[0]}"
                    d.mkdir()
                    return G.CloneResult("ok", make_repo(d, {**OPEN_CORE, "requirements.txt": "requests==2.19.0\n"}), 1000, 0.1)
                return G.CloneResult("ok", hist, 12345, 0.2)
            mp.setattr(cli_mod, "safe_clone", fake)
            net.add(r"api\.osv\.dev/v1/querybatch", lambda u, p, h: (200, {"results": [{"vulns": [{"id": "GHSA-0000-example"}]} for _ in p["_json"]["queries"]]}))
            net.add(r"api\.osv\.dev/v1/vulns/", (200, {"id": "GHSA-0000-example", "summary": "synthetic advisory", "database_specific": {"severity": "MODERATE"},
                                                      "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"}, "ranges": [{"events": [{"fixed": "2.20.0"}]}]}]}))
        install_repo(net, owner=owner, repo=repo, **inst)
        _, _, m, _ = run_cli(tmp, mp, net, owner=owner, repo=repo, no_clone=not clone)
        return _strip(m)
    finally:
        mp.undo()


def main():
    os.makedirs(OUT, exist_ok=True)
    for fn, owner, repo, clone, inst in (("alpha-kit.json", "example-org", "alpha-kit", True, {"stars_status": 403}),
                                         ("beta-tool.json", "example-org", "beta-tool", False, {"stars_status": 403, "history": False, "candidates": False})):
        tmp = tempfile.mkdtemp(prefix="oss-repo-checkup-example-")
        try:
            m = one(tmp, owner, repo, clone, **inst)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        with open(os.path.join(OUT, fn), "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=False, indent=1, sort_keys=True)
            f.write("\n")
        print("写入", os.path.relpath(os.path.join(OUT, fn), ROOT))


if __name__ == "__main__":
    main()
