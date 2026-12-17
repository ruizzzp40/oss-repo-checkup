"""A4 热度真实性（只用 star 时间线与计数，不看 stargazer 账号）。

第三方仓库的 stargazer 账号列表在 2026-12-13 用 fine-grained PAT 实测返回 403：账号画像为「无法判断」，本模块不做。
输入：/stargazers/history 的逐日计数 + 元数据计数（star/fork/watcher）。输出：指标、触发的指示项、状态（信号不是定论）。

指示项（阈值在采集评估数据前冻结，见 eval/frozen_thresholds.json 的 star_authenticity）：
- R1 突增集中：滚动中位数 + MAD 稳健 z 检出的突增日合计占可见 star 的比例 >= spike_share_min
- R2 周窗集中：任意连续 7 天的 star 占可见总量 >= top7_share_min（且可见天数、总量达到下限）
- R3 低 fork 比：fork/star < fork_per_star_max（star >= min_stars_ratio）
- R4 低 watcher 比：watcher/star < watch_per_star_max（star >= min_stars_ratio）
状态：0 项 → 正常；1 项 → 需关注；>= 2 项 → 可疑信号（置信度最高「中」；时间线被截断或可见天数不足时最高「低」）。
自然爆款（真实病毒式传播）会触发 R1/R2：这是已知的误报来源，报告里必须写明。
"""
import numpy as np

from .analyze import robust_spikes

DEFAULT_PARAMS = {
    "spike_window": 14, "spike_thr": 3.5, "spike_min_count": 20,
    "min_visible_stars": 500, "min_visible_days": 90,
    "spike_share_min": 0.25, "top7_share_min": 0.40,
    "min_stars_ratio": 1000, "fork_per_star_max": 0.02, "watch_per_star_max": 0.002,
}


def top_window_share(vals, w=7):
    if len(vals) < w or not sum(vals):
        return None
    c = np.convolve(np.array(vals, dtype=float), np.ones(w), mode="valid")
    return float(c.max() / sum(vals))


def features(daily, counts, truncated, params=None):
    """daily: [(日期, 当日 star 数)]；counts: {stars, forks, subscribers}。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    vals = [int(v) for _, v in daily]
    total = sum(vals)
    sp = robust_spikes(daily, window=int(p["spike_window"]), thr=float(p["spike_thr"]), min_count=float(p["spike_min_count"])) if len(daily) >= 10 else []
    spike_stars = sum(s["value"] for s in sp)
    stars = counts.get("stars")
    return {"visible_days": len(vals), "visible_stars": total, "truncated": bool(truncated), "n_spike_days": len(sp), "spike_share": round(spike_stars / total, 4) if total else None,
            "top7_share": round(top_window_share(vals) or 0.0, 4) if total else None,
            "fork_per_star": round(counts["forks"] / stars, 5) if stars and counts.get("forks") is not None else None,
            "watch_per_star": round(counts["subscribers"] / stars, 5) if stars and counts.get("subscribers") is not None else None, "stars": stars}


def indicators(f, params=None):
    p = {**DEFAULT_PARAMS, **(params or {})}
    out = []
    enough = f["visible_stars"] >= p["min_visible_stars"] and f["visible_days"] >= p["min_visible_days"]
    if enough and f["spike_share"] is not None and f["spike_share"] >= p["spike_share_min"] and f["n_spike_days"] >= 1:
        out.append({"id": "R1", "text": f"突增日合计占可见 star 的 {f['spike_share']:.0%}（{f['n_spike_days']} 个突增日；阈值 {p['spike_share_min']:.0%}）"})
    if enough and f["top7_share"] is not None and f["top7_share"] >= p["top7_share_min"]:
        out.append({"id": "R2", "text": f"最集中的连续 7 天占可见 star 的 {f['top7_share']:.0%}（阈值 {p['top7_share_min']:.0%}）"})
    big = (f["stars"] or 0) >= p["min_stars_ratio"]
    if big and f["fork_per_star"] is not None and f["fork_per_star"] < p["fork_per_star_max"]:
        out.append({"id": "R3", "text": f"fork/star = {f['fork_per_star']:.4f}（每 {1 / max(f['fork_per_star'], 1e-9):.0f} 个 star 不到 1 个 fork；阈值 {p['fork_per_star_max']}）"})
    if big and f["watch_per_star"] is not None and f["watch_per_star"] < p["watch_per_star_max"]:
        out.append({"id": "R4", "text": f"watcher/star = {f['watch_per_star']:.4f}（阈值 {p['watch_per_star_max']}）"})
    return out


def assess(daily, counts, truncated, params=None):
    f = features(daily, counts, truncated, params)
    inds = indicators(f, params)
    n = len(inds)
    state = "suspicious" if n >= 2 else ("watch" if n == 1 else "normal")
    p = {**DEFAULT_PARAMS, **(params or {})}
    conf = None
    if n >= 2:
        capped = f["truncated"] or f["visible_days"] < 2 * p["min_visible_days"] or (f["stars"] or 0) < p["min_stars_ratio"]
        conf = "低" if (capped or n == 2) else "中"
    return {"features": f, "indicators": inds, "n_indicators": n, "state": state, "confidence": conf}


def from_history(sh, meta, params=None):
    """sh: analyze_star_history 的输出；meta: 仓库元数据。不可用时返回 None（卡片上为「无法判断」）。"""
    if not sh or not sh.get("available") or not sh.get("daily_estimated"):
        return None
    counts = {"stars": meta.get("stargazers_count"), "forks": meta.get("forks_count"), "subscribers": meta.get("subscribers_count")}
    return assess(sh["daily_estimated"], counts, bool(sh.get("truncated")), params)
