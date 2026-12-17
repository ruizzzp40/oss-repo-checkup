"""A3 下游 fork 与仿冒：名称近似/仿冒式命名 + fork/候选的元数据分类。只用官方 API 返回的元数据（搜索 API、forks 列表），不克隆、不执行任何代码。

分类（信号不是定论）：活跃改版 / 休眠 / 可疑 / 无法判断。「可疑」= 名称近似 + 至少 2 个其他独立指示项（star 更高 / 目标久未更新而候选近期推送 / 仓库很新 / release 含可执行资产）；
名称近似加 0~1 个其他指示项 → 无法判断（名称相近的合法项目很多，例如 react/preact）。
"""
import re
from collections import Counter
from datetime import UTC, datetime

DEFAULT_PARAMS = {
    "edit1_min_len": 4, "edit2_min_len": 9,
    "recent_push_days": 90, "dormant_days": 365, "active_min_days_after_create": 30, "new_candidate_days": 180,
}
LURE_TOKENS = ("official", "crack", "cracked", "keygen", "nulled", "unlocked", "activator", "loader", "hack", "hacks", "free-download", "download-free", "premium-free", "mod-apk")
_GLYPH = {"0": "o", "1": "l", "5": "s", "3": "e", "4": "a", "7": "t", "$": "s", "@": "a"}


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def glyph_norm(s):
    s = (s or "").lower()
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return norm("".join(_GLYPH.get(ch, ch) for ch in s))


def damerau(a, b):
    """Damerau–Levenshtein（相邻换位算 1 步）。"""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def name_alike(target, cand, params=None):
    """返回 {"kind": None|"separator"|"homoglyph"|"edit1"|"edit2"|"lure", "dist": int}。kind 按强弱：
    separator（仅分隔符/大小写不同）> homoglyph（0/o、1/l、rn/m 等）> edit1 > edit2 > lure（带「official/crack」等诱导词）。完全同名不算（同名由 owner 区分）。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    t, c = norm(target), norm(cand)
    if not t or not c:
        return {"kind": None, "dist": None}
    if (target or "").lower() == (cand or "").lower():
        return {"kind": "same", "dist": 0}
    if t == c:
        return {"kind": "separator", "dist": 0}
    if len(t) >= p["edit1_min_len"] and glyph_norm(target) == glyph_norm(cand):
        return {"kind": "homoglyph", "dist": 0}
    d = damerau(t, c)
    if d == 1 and len(t) >= p["edit1_min_len"]:
        return {"kind": "edit1", "dist": 1}
    if d == 2 and len(t) >= p["edit2_min_len"]:
        return {"kind": "edit2", "dist": 2}
    toks = set(re.split(r"[^a-z0-9]+", (cand or "").lower()))
    if t and (t in c or glyph_norm(target) in glyph_norm(cand)) and (toks & set(LURE_TOKENS) or any(x in (cand or "").lower() for x in LURE_TOKENS if "-" in x)):
        return {"kind": "lure", "dist": None}
    return {"kind": None, "dist": d}


def _days(a, now):
    return (now - datetime.fromisoformat(a.replace("Z", "+00:00"))).total_seconds() / 86400 if a else None


def classify_candidate(target, cand, now=None, params=None):
    """target: {name, stars, created_at, pushed_at}；cand: {name, owner_id, stars, created_at, pushed_at, fork(bool), exe_assets(int|None)}。
    返回 {"class", "kind", "indicators":[文本], "reasons":[...] }。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    now = now or datetime.now(UTC)
    alike = name_alike(target["name"], cand["name"], p)
    ind = []
    kind = alike["kind"] if alike["kind"] not in (None, "same") else None
    if kind:
        ind.append(f"名称近似（{kind}）")
    if kind and (cand.get("stars") or 0) > (target.get("stars") or 0):
        ind.append("star 数高于目标仓库")
    d_push, d_create = _days(cand.get("pushed_at"), now), _days(cand.get("created_at"), now)
    t_push = _days(target.get("pushed_at"), now)
    if kind and d_push is not None and d_push <= p["recent_push_days"] and (t_push is None or t_push > p["dormant_days"]):
        ind.append("近期有推送而目标仓库已久未更新")
    if kind and d_create is not None and d_create <= p["new_candidate_days"]:
        ind.append("仓库很新")
    if kind and (cand.get("exe_assets") or 0) > 0:
        ind.append("release 含可执行/压缩包资产")
    if cand.get("fork"):
        pushed_after = d_push is not None and d_create is not None and (d_create - d_push) >= p["active_min_days_after_create"]
        if kind and len(ind) - 1 >= 2:
            return {"class": "可疑", "kind": kind, "indicators": ind, "reasons": ind}
        if pushed_after and d_push <= p["dormant_days"]:
            return {"class": "活跃改版", "kind": kind, "indicators": ind, "reasons": ["fork 创建后持续推送（元数据判断，未比对提交内容）"]}
        if d_push is None or d_create is None or d_push >= p["dormant_days"] or (d_create - d_push) < 1:
            return {"class": "休眠", "kind": kind, "indicators": ind, "reasons": ["fork 从未推送或久未推送"]}
        return {"class": "无法判断", "kind": kind, "indicators": ind, "reasons": ["元数据不足以区分活跃改版与休眠"]}
    if kind and len(ind) - 1 >= 2:
        return {"class": "可疑", "kind": kind, "indicators": ind, "reasons": ind}
    return {"class": "无法判断", "kind": kind, "indicators": ind, "reasons": ["仅有名称近似或没有指示项，元数据不足以判断" if kind else "未发现名称近似"]}


def classify_forks(target, fork_records, now=None, params=None):
    """对 forks 列表样本（API 元数据，无账号信息）做聚合分类。只输出计数，不输出任何个体。"""
    fork_records = fork_records or {}
    seen, classes, more, alike = set(), Counter(), 0, 0
    for side in ("oldest", "newest"):
        for items in (fork_records.get(side) or {}).values():
            for x in items or []:
                if x.get("id") in seen or not x.get("created_at"):
                    continue
                seen.add(x.get("id"))
                cand = {"name": x.get("name") or target["name"], "stars": x.get("stargazers_count") or 0, "created_at": x["created_at"],
                        "pushed_at": x.get("pushed_at"), "fork": True, "exe_assets": 0}
                r = classify_candidate(target, cand, now, params)
                classes[r["class"]] += 1
                more += 1 if cand["stars"] > (target.get("stars") or 0) else 0
                alike += 1 if r["kind"] else 0
    return {"n": len(seen), "classes": dict(classes), "more_starred": more, "name_alike": alike}
