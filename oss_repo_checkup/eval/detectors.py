"""检测器注册表：每个检测项登记默认参数（阈值）。阈值冻结见 runner.freeze/check。"""
from ..analyze import robust_spikes

DETECTORS = {}


def register(name, defaults, description, summary=None):
    def deco(fn):
        DETECTORS[name] = {"fn": fn, "defaults": dict(defaults), "description": description, "summary": summary}
        return fn
    return deco


@register("star_spikes", {"window": 14, "thr": 3.5, "min_count": 20}, "A4.1 star 日增量突增（滚动中位数 + MAD 稳健 z）")
def star_spikes(case, params):
    series = [(f"d{i}", v) for i, v in enumerate(case.data["daily"])]
    sp = robust_spikes(series, window=int(params["window"]), thr=float(params["thr"]), min_count=float(params["min_count"]))
    return {"flag": bool(sp), "score": max((s["z"] for s in sp), default=0.0)}
