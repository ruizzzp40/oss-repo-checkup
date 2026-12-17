"""分析器：输出聚合指标与「可疑信号」（证据 + 方法 + 置信度），不输出个人账号。"""
import difflib
import re
import statistics as st
from collections import Counter
from datetime import UTC, datetime, timedelta

import numpy as np

from .collect import EXEC_EXT
from .util import iso, parse_ts, report_tz, to_tz

NOW = datetime.now(UTC)


def conf_cap(n):
    """样本量决定置信度上限。"""
    return "低" if n < 20 else ("中" if n < 100 else "高")


LEVEL = {"低": 0, "中": 1, "高": 2}


def min_conf(a, b):
    return a if LEVEL[a] <= LEVEL[b] else b


def robust_spikes(series, window=14, thr=3.5, min_count=20):
    """series: list[(date, value)]；滚动中位数 + MAD 的稳健 z 分数。"""
    vals = np.array([v for _, v in series], dtype=float)
    out = []
    for i in range(len(vals)):
        lo = max(0, i - window)
        hist = vals[lo:i] if i - lo >= 5 else vals[max(0, i - window):i + window + 1]
        if len(hist) < 5:
            continue
        med = float(np.median(hist))
        mad = max(float(np.median(np.abs(hist - med))) * 1.4826, 1.0, 0.1 * abs(med))
        z = (vals[i] - med) / mad
        if z >= thr and vals[i] >= max(min_count, 3 * med):
            out.append({"date": series[i][0], "value": round(float(vals[i]), 1), "median": round(med, 1), "z": round(z, 1)})
    return out


# ---------------- stars ----------------
def analyze_stars(sg, total_stars, created_at):
    pages = sg["pages"]
    pts = []  # (time, cumulative index)
    page_stats = []
    for p in sorted(pages):
        items = [x for x in pages[p] if x.get("starred_at")]
        for j, x in enumerate(items):
            pts.append((parse_ts(x["starred_at"]), (p - 1) * 100 + j + 1))
        if len(items) >= 2:
            ts = sorted(parse_ts(x["starred_at"]) for x in items)
            span_h = max((ts[-1] - ts[0]).total_seconds() / 3600, 1 / 3600)
            gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:], strict=False)]
            mg = st.mean(gaps) if gaps else 0
            cv = (st.pstdev(gaps) / mg) if mg > 0 else 0
            same_sec = sum(1 for g in gaps if g == 0) / max(1, len(gaps))
            page_stats.append({"page": p, "start": iso(to_tz(ts[0]), "minutes"),
                               "end": iso(to_tz(ts[-1]), "minutes"),
                               "stars_per_hour": round(len(items) / span_h, 2), "gap_cv": round(cv, 2),
                               "same_second_ratio": round(same_sec, 3), "n": len(items),
                               "spike_window_sample": p in sg.get("spike_pages", [])})
    pts.sort()
    covered = len(pts)
    acc_items = min(total_stars, sg["accessible_pages"] * 100)
    full_coverage = sg["accessible_pages"] >= sg["total_pages"]
    # 日序列（报告时区，默认 UTC）：在已采样点之间线性插值累计数
    daily = []
    if len(pts) >= 2:
        t0 = to_tz(pts[0][0]).date()
        t1 = to_tz(pts[-1][0]).date()
        xs = np.array([p[0].timestamp() for p in pts])
        ys = np.array([p[1] for p in pts], dtype=float)
        d = t0
        prev = None
        while d <= t1 + timedelta(days=1):
            edge = datetime(d.year, d.month, d.day, tzinfo=report_tz()).timestamp()
            cum = float(np.interp(edge, xs, ys))
            if prev is not None:
                daily.append((str(d - timedelta(days=1)), cum - prev))
            prev = cum
            d += timedelta(days=1)
    # 只在“实测日”（落在某个已抓取页的时间跨度内）上做突增检测，插值日不参与
    spans = []
    for p in sorted(pages):
        its = [parse_ts(x["starred_at"]) for x in pages[p] if x.get("starred_at")]
        if its:
            spans.append((to_tz(min(its)).date(), to_tz(max(its)).date()))
    from datetime import date as _d
    observed = [(d_, v) for d_, v in daily if any(a <= _d.fromisoformat(d_) <= b for a, b in spans)]
    spikes = robust_spikes(observed) if len(observed) >= 10 else []
    # 相邻采样点之间的分段平均速率（事件/天），速率跳变 ≥5 倍记为增速跳变
    segs = []
    keys = sorted(pages)
    for a, b in zip(keys, keys[1:], strict=False):
        if not pages[a] or not pages[b]:
            continue
        ta, tb = parse_ts(pages[a][-1]["starred_at"]), parse_ts(pages[b][0]["starred_at"])
        n_between = (b - 1) * 100 - ((a - 1) * 100 + len(pages[a]))
        days = max((tb - ta).total_seconds() / 86400, 1 / 24)
        segs.append({"from": iso(to_tz(ta), "minutes"), "to": iso(to_tz(tb), "minutes"),
                     "events": int(round(n_between)), "per_day": round(n_between / days, 1)})
    jumps = []
    for x, y in zip(segs, segs[1:], strict=False):
        if x["per_day"] > 0 and y["per_day"] >= 5 * x["per_day"] and y["events"] >= 200:
            jumps.append({"from_seg": x, "to_seg": y, "ratio": round(y["per_day"] / x["per_day"], 1)})
    rates = [s["stars_per_hour"] for s in page_stats]
    med_rate = st.median(rates) if rates else None
    burst_pages = [s for s in page_stats if med_rate and s["stars_per_hour"] >= 5 * med_rate and s["n"] >= 50]
    first_ts = pts[0][0] if pts else None
    last_ts = pts[-1][0] if pts else None
    out = {
        "total_stars": total_stars, "sampled_star_events": covered,
        "accessible_star_events": acc_items, "full_list_accessible": full_coverage,
        "pages_fetched": sorted(pages), "accessible_pages": sg["accessible_pages"], "total_pages": sg["total_pages"],
        "first_star": iso(to_tz(first_ts), "minutes") if first_ts else None,
        "last_sampled_star": iso(to_tz(last_ts), "minutes") if last_ts else None,
        "cum_points": [(iso(to_tz(t)), c) for t, c in pts[:: max(1, len(pts) // 400)]],
        "daily_estimated": daily, "observed_days": len(observed), "spikes": spikes, "segments": segs, "rate_jumps": jumps, "page_stats": page_stats,
        "median_page_rate": med_rate, "burst_pages": burst_pages,
    }
    ca = parse_ts(created_at)
    if not full_coverage and last_ts:
        span_vis = (last_ts - ca).total_seconds() / 86400
        span_rest = (NOW - last_ts).total_seconds() / 86400
        out["visible_avg_per_day"] = round(acc_items / max(span_vis, 1e-3), 1)
        out["invisible_avg_per_day"] = round((total_stars - acc_items) / max(span_rest, 1e-3), 1)
    out["lifetime_avg_per_day"] = round(total_stars / max((NOW - ca).total_seconds() / 86400, 1e-3), 1)
    return out


def forks_as_timeline(fk, total_forks):
    """把 fork 采样页转成与 stargazer 相同的结构（时间=created_at，id=fork 所有者 id），复用时间序列分析。"""
    pages = {}
    for p, items in fk["oldest"].items():
        pages[float(p)] = [{"id": x["owner_id"], "starred_at": x["created_at"]} for x in items]
    for p, items in fk["newest"].items():
        asc = list(reversed(items))
        list_total = (fk.get("list_last_page") or 0) * 100 or total_forks  # 以列表实际页数估算（fork 计数与列表可能不一致）
        start = list_total - (p - 1) * 100 - len(asc) + 1
        vp = (start - 1) / 100 + 1
        if any(abs(vp - q) < 0.5 for q in pages):
            continue
        pages[round(vp, 2)] = [{"id": x["owner_id"], "starred_at": x["created_at"]} for x in asc]
    tp = fk.get("total_pages") or 1
    return {"pages": pages, "accessible_pages": tp if fk["newest"] else (fk.get("accessible_pages") or 0),
            "total_pages": tp, "spike_pages": []}


# ---------------- forks ----------------
def analyze_forks(fk, total_forks, total_stars, created_at):
    allf = []
    for sort in ("oldest", "newest"):
        for items in fk[sort].values():
            allf.extend(items)
    seen = {}
    for f in allf:
        seen[f["id"]] = f
    allf = list(seen.values())
    never_pushed = [f for f in allf if f.get("pushed_at") and f.get("created_at") and
                    parse_ts(f["pushed_at"]) <= parse_ts(f["created_at"]) + timedelta(minutes=1)]
    newest = sorted([parse_ts(f["created_at"]) for f in fk["newest"].get(1, [])])
    rate_recent = None
    if len(newest) >= 2:
        h = max((newest[-1] - newest[0]).total_seconds() / 3600, 1 / 60)
        rate_recent = round(len(newest) / h, 2)
    return {"total_forks": total_forks, "sampled_forks": len(allf), "accessible_pages_oldest": fk.get("accessible_pages"),
            "fork_star_ratio": round(total_forks / total_stars, 4) if total_stars else None,
            "never_pushed_ratio": round(len(never_pushed) / len(allf), 3) if allf else None,
            "recent_forks_per_hour": rate_recent,
            "recent_window": [iso(to_tz(newest[0]), "minutes"), iso(to_tz(newest[-1]), "minutes")] if newest else None,
            "owner_types": dict(Counter(f.get("owner_type") for f in allf)),
            "created": sorted(iso(to_tz(parse_ts(f["created_at"]))) for f in allf)}


# ---------------- accounts ----------------
def id_calibration(users):
    """GitHub 用户 id 随注册时间单调递增；用抽样到的 (id, created_at) 做单调插值。"""
    pairs = sorted((u["id"], parse_ts(u["created_at"]).timestamp()) for u in users if u.get("created_at"))
    xs, ys, mx = [], [], 0
    for i, t in pairs:
        mx = max(mx, t)
        xs.append(i)
        ys.append(mx)
    return xs, ys


def est_created(uid, cal):
    xs, ys = cal
    if len(xs) < 3 or uid < xs[0] or uid > xs[-1]:
        return None
    return float(np.interp(uid, xs, ys))


def profile_flags(u):
    zero = (u.get("public_repos", 1) == 0 and u.get("followers", 1) == 0 and u.get("following", 1) == 0
            and u.get("public_gists", 1) == 0)
    empty = not any(u.get(k) for k in ("has_bio", "has_blog", "has_company", "has_location", "has_name", "has_twitter"))
    return zero, empty


def analyze_accounts(events, users, cal, pseudo):
    """events: list[{id, at(iso)}]（star 或 fork 事件）；users: id->profile。"""
    sampled = []
    for e in events:
        u = users.get(e["id"])
        if not u or u.get("missing"):
            continue
        age_d = (parse_ts(e["at"]) - parse_ts(u["created_at"])).total_seconds() / 86400
        zero, empty = profile_flags(u)
        sampled.append({"pid": pseudo("user", e["id"]), "age_days": age_d, "zero": zero, "empty": empty,
                        "type": u.get("type")})
    n = len(sampled)
    missing = sum(1 for e in events if users.get(e["id"], {}).get("missing"))

    def share(f):
        return round(sum(1 for s in sampled if f(s)) / n, 3) if n else None
    # 全部已采样事件（无需额外调用）：用 id 校准估算账号年龄
    ages_est = []
    for e in events:
        t = est_created(e["id"], cal)
        if t is not None:
            ages_est.append((parse_ts(e["at"]).timestamp() - t) / 86400)
    return {
        "n_profiles": n, "n_missing_or_deleted": missing,
        "share_age_lt_7d": share(lambda s: s["age_days"] < 7),
        "share_age_lt_30d": share(lambda s: s["age_days"] < 30),
        "share_zero_activity": share(lambda s: s["zero"]),
        "share_empty_profile": share(lambda s: s["empty"]),
        "share_new_and_zero": share(lambda s: s["age_days"] < 30 and s["zero"]),
        "median_age_days": round(st.median([s["age_days"] for s in sampled]), 1) if n else None,
        "age_hist": [s["age_days"] for s in sampled],
        "est_n": len(ages_est),
        "est_share_age_lt_30d": round(sum(1 for a in ages_est if a < 30) / len(ages_est), 3) if ages_est else None,
        "est_share_age_lt_7d": round(sum(1 for a in ages_est if a < 7) / len(ages_est), 3) if ages_est else None,
        "examples_pseudonymized": [s["pid"] for s in sampled if s["age_days"] < 30 and s["zero"]][:5],
    }


def batch_clusters(sg, cal, day_window=1.0, min_size=5):
    """同一页（约 100 个连续 star）内，估算注册时间相差 ≤ day_window 天、规模 ≥ min_size 的账号簇占比。"""
    in_cluster = total = 0
    worst = 0
    for _p, items in sg["pages"].items():
        ts = sorted(t for t in (est_created(x["id"], cal) for x in items if x.get("id")) if t is not None)
        total += len(ts)
        i = 0
        flagged = set()
        for j in range(len(ts)):
            while ts[j] - ts[i] > day_window * 86400:
                i += 1
            if j - i + 1 >= min_size:
                flagged.update(range(i, j + 1))
        in_cluster += len(flagged)
        worst = max(worst, len(flagged))
    return {"n_est": total, "share_in_clusters": round(in_cluster / total, 3) if total else None,
            "max_cluster_accounts_in_page": worst, "params": {"day_window": day_window, "min_size": min_size}}


# ---------------- impersonation ----------------
def shingles(text, k=5):
    toks = re.findall(r"\w+", (text or "").lower())
    return {" ".join(toks[i:i + k]) for i in range(max(0, len(toks) - k + 1))}


def jaccard(a, b):
    return round(len(a & b) / len(a | b), 3) if a and b else 0.0


def name_sim(a, b):
    na, nb = re.sub(r"[^a-z0-9]", "", a.lower()), re.sub(r"[^a-z0-9]", "", b.lower())
    return round(difflib.SequenceMatcher(None, na, nb).ratio(), 3)


def pick_candidates(meta, searches, limit):
    seen = {}
    tname = meta["name"]
    tdesc = set(re.findall(r"\w+", (meta.get("description") or "").lower()))
    for k, res in (searches or {}).items():
        for it in (res or {}).get("items", []):
            if it["id"] == meta["id"]:
                continue
            ns = name_sim(tname, it["name"])
            ds = jaccard(tdesc, set(re.findall(r"\w+", (it.get("description") or "").lower())))
            score = ns + ds
            if ns >= 0.6 or ds >= 0.3:
                seen[it["id"]] = dict(it, name_sim=ns, desc_sim=ds, score=round(score, 3), via=k)
    c = sorted(seen.values(), key=lambda x: (-x["score"], -(x["stargazers_count"] or 0)))
    return c[:limit], len(seen)


def analyze_impersonation(meta, target_readme, cands, details, pseudo, n_matched, now=None):
    from .forks import classify_candidate
    ts = shingles(target_readme)
    rows = []
    tgt = {"name": meta["name"], "stars": meta["stargazers_count"], "created_at": meta["created_at"], "pushed_at": meta.get("pushed_at")}
    for cd in cands:
        d = details.get(cd["id"])
        if d is None:
            rows.append(dict(cd, checked=False))
            continue
        rj = jaccard(ts, shingles(d.get("readme"))) if d.get("readme") else None
        exe_assets = [a["name"] for r in (d.get("releases") or []) for a in r["assets"] if a["name"].lower().endswith(EXEC_EXT)]
        exe_root = [f["name"] for f in (d.get("root") or []) if f["type"] == "file" and f["name"].lower().endswith(EXEC_EXT)]
        mentions = bool(d.get("readme") and meta["name"].lower() in d["readme"].lower())
        newer = parse_ts(cd["created_at"]) > parse_ts(meta["created_at"])
        score = 0
        ev = []
        if cd["name_sim"] >= 0.9:
            score += 1; ev.append(f"名称相似度 {cd['name_sim']}")
        if rj is not None and rj >= 0.3:
            score += 1; ev.append(f"README 5-gram Jaccard {rj}")
        if exe_assets or exe_root:
            score += 2; ev.append(f"含可执行/压缩包 {len(exe_assets)} 个 release 资产、{len(exe_root)} 个根目录文件")
        if newer and score:
            ev.append("创建时间晚于目标仓库")
        cls = classify_candidate(tgt, {"name": cd["name"], "stars": cd["stargazers_count"] or 0, "created_at": cd["created_at"], "pushed_at": cd.get("pushed_at"),
                                       "fork": bool(cd.get("fork")), "exe_assets": len(exe_assets) + len(exe_root)}, now)
        conf = None
        if score >= 4:
            conf = "高"
        elif score >= 3:
            conf = "中"
        elif score >= 2:
            conf = "低"
        rows.append({"repo_id": cd["id"], "owner_pid": pseudo("owner", cd["owner_id"]), "owner_type": cd["owner_type"],
                     "name": cd["name"], "stars": cd["stargazers_count"], "created_at": cd["created_at"][:10],
                     "name_sim": cd["name_sim"], "desc_sim": cd["desc_sim"], "readme_jaccard": rj,
                     "exe_release_assets": len(exe_assets), "exe_root_files": len(exe_root),
                     "exe_ext_seen": sorted({x.rsplit('.', 1)[-1].lower() for x in exe_assets + exe_root}),
                     "readme_mentions_target": mentions, "checked": True, "signal_conf": conf, "evidence": ev,
                     "alike_class": cls["class"], "alike_kind": cls["kind"], "alike_indicators": cls["indicators"]})
    return {"n_search_matches": n_matched, "n_checked": sum(1 for r in rows if r.get("checked")), "rows": rows}


def target_exec_check(releases):
    ex = [a["name"] for r in (releases or []) for a in r["assets"] if a["name"].lower().endswith(EXEC_EXT)]
    return {"n_releases_seen": len(releases or []), "exec_like_assets": len(ex),
            "exts": dict(Counter(x.rsplit('.', 1)[-1].lower() for x in ex))}


# ---------------- health ----------------
def analyze_health(meta, h):
    out = {}
    part = h.get("participation") or {}
    allw = part.get("all") if isinstance(part, dict) else None
    if allw:
        out["commits_last_4w"] = sum(allw[-4:]); out["commits_last_12w"] = sum(allw[-12:]); out["commits_last_52w"] = sum(allw)
        out["active_weeks_52"] = sum(1 for x in allw if x)
    out["contributors_count"] = h.get("contributors_count")
    out["contributors_status"] = h.get("contributors_status")
    out["commits_count_default_branch"] = h.get("commits_count")
    iss = h.get("recent_issues") or []
    issues = [x for x in iss if not x["is_pr"]]
    if issues:
        closed = [x for x in issues if x["closed_at"]]
        ttc = [(parse_ts(x["closed_at"]) - parse_ts(x["created_at"])).total_seconds() / 86400 for x in closed]
        out["recent_issues_n"] = len(issues)
        out["recent_issues_window"] = [issues[-1]["created_at"][:10], issues[0]["created_at"][:10]]
        out["recent_issues_closed_ratio"] = round(len(closed) / len(issues), 3)
        out["recent_issues_median_days_to_close"] = round(st.median(ttc), 2) if ttc else None
        out["recent_issues_with_comments_ratio"] = round(sum(1 for x in issues if x["comments"]) / len(issues), 3)
        out["recent_issues_by_maintainer_assoc"] = dict(Counter(x["assoc"] for x in issues))
    prs = h.get("recent_closed_pulls") or []
    if prs:
        merged = [x for x in prs if x["merged_at"]]
        out["recent_closed_prs_n"] = len(prs)
        out["recent_closed_prs_merged_ratio"] = round(len(merged) / len(prs), 3)
        mt = [(parse_ts(x["merged_at"]) - parse_ts(x["created_at"])).total_seconds() / 86400 for x in merged]
        out["recent_merged_median_days"] = round(st.median(mt), 2) if mt else None
    rel = h.get("releases") or []
    out["releases_seen"] = len(rel)
    if rel:
        out["latest_release"] = (rel[0].get("published_at") or "")[:10]
        out["latest_release_tag"] = rel[0].get("tag")
    out["search_open_issues"] = h.get("search_open_issues")
    out["search_open_prs"] = h.get("search_open_prs")
    sc = h.get("scorecard") or {}
    if "score" in sc:
        out["scorecard_score"] = sc["score"]
        out["scorecard_date"] = sc.get("date")
        out["scorecard_checks"] = [(c["name"], c["score"]) for c in sc.get("checks", [])]
    else:
        out["scorecard_status"] = sc.get("_status")
    dp = h.get("depsdev_project") or {}
    if "projectKey" in dp:
        out["depsdev"] = {k: dp.get(k) for k in ("starsCount", "forksCount", "openIssuesCount", "license")}
        if dp.get("scorecard") and "score" not in sc:
            out["scorecard_score"] = dp["scorecard"].get("overallScore")
            out["scorecard_date"] = dp["scorecard"].get("date")
            out["scorecard_checks"] = [(c["name"], c["score"]) for c in dp["scorecard"].get("checks", [])]
            out["scorecard_source"] = "deps.dev"
    pv = h.get("depsdev_packageversions") or {}
    vers = pv.get("versions") if isinstance(pv, dict) else None
    if vers:
        out["depsdev_linked_packages"] = dict(Counter(v["versionKey"]["system"] for v in vers))
    out["archived"] = meta.get("archived")
    out["license"] = meta.get("license")
    out["pushed_at"] = meta.get("pushed_at")
    out["subscribers_count"] = meta.get("subscribers_count")
    out["open_issues_count_meta"] = meta.get("open_issues_count")
    return out


# ---------------- star history（/stargazers/history 周聚合） ----------------
def analyze_star_history(h, meta_total, created_at):
    """h: Collector.star_history() 的输出。日界线以 API 为准（近似 UTC），不做插值，是精确的计数序列。"""
    if not h or not h.get("available") or not h.get("weeks"):
        return {"available": False, "status": (h or {}).get("status"), "message": (h or {}).get("message")}
    ca = parse_ts(created_at).date()
    daily = []
    for w in h["weeks"]:
        t0 = datetime.fromtimestamp(w["week"], UTC).date()
        days = w.get("days") or [0] * 7
        for i, v in enumerate(days[:7]):
            daily.append(((t0 + timedelta(days=i)).isoformat(), int(v or 0)))
    today = datetime.now(UTC).date().isoformat()
    daily = [(d, v) for d, v in daily if d <= today]
    nz = [d for d, v in daily if v > 0]
    first_nz = nz[0] if nz else None
    while daily and daily[0][1] == 0 and daily[0][0] < created_at[:10]:
        daily.pop(0)  # 创建日之前的 0 值（周起点早于创建日）
    total = sum(v for _, v in daily)
    cnt = h.get("count")
    anchor = cnt if cnt is not None else meta_total
    base = max(0, (anchor or total) - total) if h.get("truncated") else 0
    cum, run = [], base
    for d, v in daily:
        run += v
        cum.append((d, run))
    step = max(1, len(cum) // 400)
    spikes = robust_spikes(daily) if len(daily) >= 10 else []
    top = sorted(daily, key=lambda x: -x[1])[:5]
    wk = [sum(w.get("days") or []) for w in h["weeks"]]
    oldest_week = datetime.fromtimestamp(h["weeks"][0]["week"], UTC).date()
    reaches = oldest_week <= ca and not h.get("truncated")  # 读到的最早一周不晚于创建日
    diff = (anchor - total) if anchor is not None else None
    ndays = max(1, len(daily))
    return {
        "available": True, "source": "stargazers/history", "exact_daily": True,
        "weeks": len(h["weeks"]), "pages_fetched": h.get("pages_fetched"), "truncated": bool(h.get("truncated")),
        "first_nonzero_day": first_nz, "oldest_week_start": str(oldest_week), "last_day": daily[-1][0] if daily else None, "created_day": str(ca),
        "reaches_creation": bool(reaches), "sum_history": total, "count_endpoint": cnt, "meta_stars": meta_total,
        "diff_vs_count": diff, "diff_ratio": round(diff / anchor, 5) if anchor else None,
        "daily_estimated": daily, "cum_points": [(d + "T00:00:00", c) for d, c in (cum[::step] + ([cum[-1]] if cum and (len(cum) - 1) % step else []))],
        "observed_days": len(daily), "spikes": spikes,
        "top_days": [{"date": d, "stars": v, "share": round(v / total, 4) if total else None} for d, v in top],
        "max_week": max(wk) if wk else None, "median_week": st.median(wk) if wk else None,
        "lifetime_avg_per_day": round(total / ndays, 1),
    }
