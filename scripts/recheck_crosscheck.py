#!/usr/bin/env python3
"""离线复算 P2 标注集的 git↔API 周序列交叉核对：对比旧对齐（末位=当前周）与新对齐（末位=上一个完整周）。
只读本地缓存（cache-p2/http 里的 participation 响应）与本地部分克隆，不发任何网络请求。
用法：.venv/bin/python scripts/recheck_crosscheck.py [--cache cache-p2] [--dataset eval/datasets/activity-v1.jsonl]"""
import argparse
import json
import os
import statistics as st
import sys
from datetime import UTC, datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from oss_repo_checkup import activity as A  # noqa: E402
from oss_repo_checkup.client import API, Client  # noqa: E402
from oss_repo_checkup.gitclone import git_log_raw  # noqa: E402
from oss_repo_checkup.util import Pseudo  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default="cache-p2")
    ap.add_argument("--dataset", default="eval/datasets/activity-v1.jsonl")
    a = ap.parse_args()
    c = Client(a.cache, token=None, log=lambda *x: None)
    salt = Pseudo(a.cache).salt
    rows = []
    for ln in open(a.dataset, encoding="utf-8"):
        repo = json.loads(ln)["data"]["repo"]
        ow, rp = repo.split("/")
        cr = c._cread(c._key(API + f"/repos/{ow}/{rp}/stats/participation", None, None))
        path = os.path.abspath(os.path.join(a.cache, "clones", f"{ow}__{rp}.tree0.git"))
        if not cr or not isinstance(cr["body"], dict) or not os.path.isdir(path):
            continue
        allw, now = cr["body"].get("all"), cr["ts"]
        recs = A.parse_log(git_log_raw(path, max_count=100000), salt)
        # 旧算法：末位=当前周，作者/提交者时间二选一（总数差更小者），报告其相关系数
        cand = [(abs(sum(g) - sum(allw)), A._pearson(g, allw)) for g in (A.weekly_counts(recs, now, k) for k in ("at", "ct"))]
        old = (min(cand, key=lambda x: x[0])[1],) if sum(allw) else None
        new = A.crosscheck(recs, {"all": allw}, None, None, now)["weekly_52"] if sum(allw) else None
        rows.append((repo, sum(allw), old[0] if old else None, new["corr"] if new else None, new["weeks_exact_equal"] if new else None, new["window"] if new else None))
    print("| 仓库 | API 52 周合计 | 旧对齐相关系数 | 新对齐相关系数 | 逐周完全一致周数 | 采用的窗口 |\n|---|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join("—" if x is None else str(x) for x in r) + " |")
    nz = [r for r in rows if r[1]]
    o = [r[2] for r in nz if r[2] is not None]
    n = [r[3] for r in nz if r[3] is not None]
    print(f"\nAPI 52 周合计>0 的仓库 {len(nz)} 个（其余 {len(rows) - len(nz)} 个全为 0，相关系数无定义）；旧对齐下 {len(nz) - len(o)} 个因 git 侧整列为 0 而无定义")
    print(f"相关系数中位：旧 {st.median(o):.3f}（{len(o)} 个有定义）→ 新 {st.median(n):.3f}（{len(n)} 个）；最小：旧 {min(o):.3f} → 新 {min(n):.3f}")
    print(f"逐周完全一致（52/52 周）：新对齐下 {sum(1 for r in nz if r[4] == 52)}/{len(nz)} 个仓库；复算时间 {datetime.now(UTC).isoformat(timespec='seconds')}")


if __name__ == "__main__":
    main()
