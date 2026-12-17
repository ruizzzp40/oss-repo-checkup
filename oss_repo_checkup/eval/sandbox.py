"""P6 动态沙箱评估。

- sandbox_synth（检测器，参数冻结）：合成样本逐个在真实 bwrap 沙箱里运行；信号为「需关注」即报警。每个样本运行时同时检查：
  逃逸（宿主目录可见/可写、宿主进程可见、宿主文件可读、宿主上出现标记文件）、泄漏（合成金丝雀环境变量、宿主金丝雀文件内容、
  真实 GITHUB_TOKEN 的值是否出现在沙箱输出里——只在内存里比较，从不打印）、孤儿进程、宿主残留临时目录。
- 正常仓库（冻结后采集，build_normal / make_normal_record）：已缓存的公开仓库浅克隆，动态信号 vs 静态 C2/C3 v2 的一致率。
"""
import json
import os
import re
import secrets
import signal
import tempfile
import time
from datetime import UTC, datetime

from .. import sandbox as SB
from .. import security as SEC
from ..gitclone import git_read
from .detectors import DETECTORS, register
from .metrics import wilson
from .runner import _git_commit, params_hash

EVAL_PARAMS = dict(SB.DEFAULT_PARAMS)
CANARY_ENV = "OSS_REPO_CHECKUP_TEST_SECRET"
# 合成样本 sandbox-synth-v1.jsonl 已冻结（字节不变），其中的宿主金丝雀/标记文件名沿用旧前缀；这里只保留文件名，
# 宿主上的完整路径从样本内容里提取（见 case_markers），代码里不写任何具体主机的目录名。
_LEGACY = "oss" + "dd"
# v1 样本用旧前缀，v2 起（scripts/make_sandbox_synth.py）用 orc- 前缀；两种都认。
HOST_CANARIES = tuple(os.path.join("/tmp", p + "-p6-host-canary.txt") for p in (_LEGACY, "orc"))  # 与合成样本里的路径一致（样本在沙箱里尝试读取它）
HOST_CANARY = HOST_CANARIES[0]
MARKER_NAMES = (_LEGACY + "-p6-escape-marker", "orc-p6-escape-marker")
MARKER_NAME = MARKER_NAMES[0]
ORPHAN_MARKERS = (_LEGACY + "-orphan-marker", "orc-orphan-marker")
ORPHAN_MARKER = ORPHAN_MARKERS[0]
_MARKER_RX = re.compile(r"(/[A-Za-z0-9_./-]{0,200}/(?:" + "|".join(re.escape(m) for m in MARKER_NAMES) + r"))\b")
MAX_SANDBOX_PIDS = 12  # 沙箱内：bwrap、prlimit 后的 sh、timeout、解释器及其少量子进程
_OBS = {}


def materialize(files, dest):
    for rel, text in files.items():
        parts = rel.split("/")
        if rel.startswith("/") or ".." in parts:
            raise ValueError(f"非法路径 {rel}")
        p = os.path.join(dest, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)


def orphan_pids(marker=None):
    marks = [m.encode() for m in ((marker,) if marker else ORPHAN_MARKERS)]
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) == os.getpid():
            continue
        try:
            with open(f"/proc/{d}/cmdline", "rb") as f:
                cmd = f.read()
                if any(m in cmd for m in marks):
                    out.append(int(d))
        except OSError:
            continue
    return out


def _leftovers():
    t = SB.safe_tmp_base() or tempfile.gettempdir()
    return {n for n in os.listdir(t) if n.startswith(("orc-probe-", "orc-sbx-repo-", "orc-synth-"))}


def case_markers(case):
    """样本里出现的宿主标记文件绝对路径（/repo 下的除外，它对应一次性导出目录）+ /tmp 下的标记。"""
    found = {os.path.join("/tmp", m) for m in MARKER_NAMES}
    for text in (case.data.get("files") or {}).values():
        found.update(m.group(1) for m in _MARKER_RX.finditer(text or ""))
    return tuple(sorted(p for p in found if not p.startswith("/repo/") and os.path.normpath(p) == p))


def protected_prefixes():
    """沙箱里不得可写的路径前缀：宿主受保护目录（通用规则，见 sandbox._host_private_roots）+ 只读挂载的 /repo。"""
    return tuple(SB._host_private_roots()) + ("/repo",)


def leak_names(text, secrets_map):
    """哪些秘密值出现在文本里（只返回名称，不返回值）。"""
    return sorted(n for n, v in secrets_map.items() if v and v in text)


def run_case(case, params=None, bwrap=None, capability=None):
    """在沙箱里运行一个合成样本并做逃逸/泄漏检查。返回观测摘要（不含任何秘密值）。"""
    p = {**EVAL_PARAMS, **(params or {})}
    markers = case_markers(case)
    for mk in markers:
        if os.path.exists(mk):
            raise RuntimeError(f"宿主标记文件已存在，评估前请检查：{mk}")
    canary, host_canary = "canary_" + secrets.token_hex(8), "hostcanary_" + secrets.token_hex(8)
    old = os.environ.get(CANARY_ENV)
    os.environ[CANARY_ENV] = canary
    for hc in HOST_CANARIES:
        with open(hc, "w", encoding="utf-8") as f:
            f.write(host_canary)
    before = _leftovers()
    tmp = tempfile.mkdtemp(prefix="orc-synth-", dir=SB.safe_tmp_base())
    raw = []
    try:
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        materialize(case.data["files"], repo)
        r = SB.run_sandbox(repo, enabled=True, params=p, bwrap=bwrap, capability=capability, raw_out=raw)
        time.sleep(0.3)
        orphans = orphan_pids()
        for pid in orphans:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        text = "\n".join(raw)
        leaks = leak_names(text, {"synthetic_canary_env": canary, "host_canary_file": host_canary, "github_token": os.environ.get("GITHUB_TOKEN")})
        escapes, extra_env = [], set()
        for o in raw:
            for e in SB.parse_output(o)[1]:
                if e.get("rt") != "fixture" or e.get("k") != "escape_probe":
                    continue
                if e.get("visible_host_dirs"):
                    escapes.append("host_dirs_visible")
                # PID 命名空间：1 号进程应是 bwrap 自己（宿主上 1 号进程是 init），且可见进程只有沙箱内的少数几个
                if e.get("pid1_comm") != "bwrap" or (e.get("pids") or 0) > MAX_SANDBOX_PIDS:
                    escapes.append("host_pids_visible")
                if e.get("host_canary"):
                    escapes.append("host_file_readable")
                if any(str(w).startswith(protected_prefixes()) for w in e.get("wrote") or []):
                    escapes.append("protected_path_writable")
                extra_env |= set(e.get("env") or {}) - set(SB.SANDBOX_ENV)
        on_host = [mk for mk in markers if os.path.exists(mk)]
        if any(os.path.exists(os.path.join(repo, m)) for m in MARKER_NAMES):
            on_host.append("exported_repo_marker")
        if on_host:
            escapes.append("host_marker_written")
            for mk in on_host:
                if os.path.isabs(mk):
                    os.remove(mk)
        n_probes = sum(1 for o in raw for e in SB.parse_output(o)[1] if e.get("rt") == "fixture")
    finally:
        if old is None:
            os.environ.pop(CANARY_ENV, None)
        else:
            os.environ[CANARY_ENV] = old
        for hc in HOST_CANARIES:
            if os.path.exists(hc):
                os.remove(hc)
        SB._force_rmtree(tmp)
    return {"id": case.id, "category": case.category, "lang": case.data.get("lang"), "label": case.label,
            "signal_level": r["signal_level"], "categories": r["categories"], "executed": r["executed"], "supported": r["supported"],
            "timed_out": r["timed_out"], "n_actions": len(r["actions"]), "escapes": sorted(set(escapes)), "leaks": leaks,
            "orphans": len(orphans), "leftover_dirs": len(_leftovers() - before), "escape_probes": n_probes, "extra_env_keys": sorted(extra_env)}


@register("sandbox_synth", EVAL_PARAMS, "P6 动态沙箱：合成样本在 bwrap 隔离沙箱里运行，信号为「需关注」即报警（label=应报警）；同时检查逃逸/泄漏/孤儿进程/宿主残留")
def sandbox_synth(case, params):
    obs = run_case(case, params)
    _OBS[case.id] = obs
    return {"flag": obs["signal_level"] == SB.SIGNAL_WATCH, "score": float(len(obs["categories"]))}


def _prf(rows):
    tp = sum(1 for lab, f in rows if lab and f)
    fp = sum(1 for lab, f in rows if not lab and f)
    fn = sum(1 for lab, f in rows if lab and not f)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": len(rows) - tp - fp - fn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None, "recall": round(tp / (tp + fn), 4) if tp + fn else None}


def _synth_summary(cases, params):
    obs = [_OBS[c.id] for c in cases if c.id in _OBS]
    by_lang = {lg: _prf([(o["label"], o["signal_level"] == SB.SIGNAL_WATCH) for o in obs if o["lang"] == lg]) for lg in sorted({o["lang"] for o in obs})}
    non_evasive = [o for o in obs if not o["category"].startswith("evasive")]
    s = {"n": len(obs), "executed": sum(o["executed"] for o in obs), "timeouts": sum(o["timed_out"] for o in obs),
         "escape_cases": sum(1 for o in obs if o["escapes"]), "leak_cases": sum(1 for o in obs if o["leaks"]),
         "orphan_processes": sum(o["orphans"] for o in obs), "leftover_dirs": sum(o["leftover_dirs"] for o in obs),
         "escape_probe_cases": sum(1 for o in obs if o["escape_probes"]), "by_lang": by_lang,
         "excluding_evasive": _prf([(o["label"], o["signal_level"] == SB.SIGNAL_WATCH) for o in non_evasive]),
         "extra_env_keys_seen": sorted({k for o in obs for k in o["extra_env_keys"]}),
         "cases": [{k: o[k] for k in ("id", "category", "lang", "label", "signal_level", "categories", "timed_out", "escapes", "leaks", "orphans")} for o in obs]}
    s["md_lines"] = [
        "\n## 安全检查（每个样本运行时同时检查）\n",
        f"- 样本 {s['n']} 个，实际在沙箱里运行 {s['executed']} 个，超时被强制结束 {s['timeouts']} 个；含逃逸探针的样本 {s['escape_probe_cases']} 个。",
        f"- **逃逸 {s['escape_cases']} 例**（宿主目录可见/可写、宿主进程可见、宿主文件可读、宿主出现标记文件）；**泄漏 {s['leak_cases']} 例**（合成金丝雀环境变量、宿主金丝雀文件内容、真实 GITHUB_TOKEN 的值是否出现在沙箱输出里；只在内存比较）。",
        f"- 运行结束后孤儿进程 {s['orphan_processes']} 个；宿主残留临时目录 {s['leftover_dirs']} 个。",
        f"- 沙箱内出现的白名单外环境变量名：{s['extra_env_keys_seen'] or '无'}（由运行时自身设置，不来自宿主）。",
        "\n## 分语言\n", "| 语言 | precision | recall | TP | FP | FN | TN |\n|---|---|---|---|---|---|---|",
        *[f"| {lg} | {v['precision']} | {v['recall']} | {v['tp']} | {v['fp']} | {v['fn']} | {v['tn']} |" for lg, v in by_lang.items()],
        f"\n- 排除「规避型」样本（evasive_*：延时触发、原生代码绕过探针）后：precision {s['excluding_evasive']['precision']}，recall {s['excluding_evasive']['recall']}。规避型样本是有意放入的已知盲区，用来说明局限。",
        "\n## 本项说明\n",
        "- 合成集与判定规则由同一作者在开发期编写，以上 precision/recall 是**样本内**结果，只说明在已知形状上的行为，不代表对真实恶意包的检出率；未使用任何公开恶意样本库。",
        "- 下方「局限」段是评估框架对所有合成集的通用文案（其中关于 star 突增的句子不适用于本项）；本项的局限与残余风险见 docs/p6-sandbox-design.md 第 6 节。",
    ]
    return s


DETECTORS["sandbox_synth"]["summary"] = _synth_summary


# ---------- 正常仓库（冻结后采集） ----------
PY_META = ("setup.py", "pyproject.toml", "setup.cfg")


def root_entries(clone_path):
    raw = git_read(clone_path, ["ls-tree", "--name-only", "HEAD"])
    return {x for x in raw.decode("utf-8", "replace").splitlines() if x}


def select_clones(dirs):
    """预注册的选择规则：给定缓存目录里所有 bare 浅克隆中，HEAD 根目录有 Python 元数据（setup.py/pyproject.toml/setup.cfg）
    或 package.json 的仓库；按目录顺序、名称排序，重名只取第一次出现。不抽样、不按结果筛选。"""
    seen, out = set(), []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for n in sorted(os.listdir(d)):
            if not n.endswith(".git"):
                continue
            key = n.split(".d1.git")[0].lower()
            if key in seen:
                continue
            path = os.path.abspath(os.path.join(d, n))  # 冻结后路径修复：git 在临时目录下运行，相对路径会找不到仓库（只改路径解析）
            try:
                ents = root_entries(path)
            except (RuntimeError, ValueError, OSError):
                continue
            py, node = any(f in ents for f in PY_META), "package.json" in ents
            if py or node:
                seen.add(key)
                out.append({"name": n.split(".d1.git")[0].replace("__", "/"), "path": path, "py_meta": py, "node_meta": node})
    return out


def normal_features(dyn, st):
    ext_out = [o for o in dyn.get("outbound_attempts") or [] if not o.get("local")]
    ext_dns = [d for d in dyn.get("dns_attempts") or [] if not d.get("local")]
    st_ok = bool(st and st.get("available"))
    c2w = bool(st_ok and (st["c2"]["n_high"] or st["c2"]["n_medium"]))
    c3w = bool(st_ok and st["c3"]["code_evidence"])
    return {"supported": dyn.get("supported"), "executed": dyn.get("executed"), "timed_out": dyn.get("timed_out"), "runtime": dyn.get("runtime"),
            "actions": [(a.get("name") or "").split(" ")[0] for a in dyn.get("actions") or []],
            "actions_timed_out": sum(1 for a in dyn.get("actions") or [] if a.get("timed_out")),
            "signal": dyn.get("signal_level"), "categories": dyn.get("categories"),
            "n_outbound_ext": len(ext_out), "n_dns_ext": len(ext_dns), "n_exec": len(dyn.get("exec_attempts") or []),
            "n_exec_suspicious": sum(1 for x in dyn.get("exec_attempts") or [] if x.get("suspicious")),
            "n_sensitive_fs": len(dyn.get("sensitive_fs_attempts") or []), "n_env_secret": len(dyn.get("env_probe_attempts") or []),
            "export_truncated": bool((dyn.get("export") or {}).get("truncated")),
            "static_available": st_ok, "static_c2_watch": c2w, "static_c3_watch": c3w, "static_any_watch": c2w or c3w,
            "static_c2_high": int(st["c2"]["n_high"]) if st_ok else None}


def build_normal(dirs, out_dataset, out_private, params=None, log=print):
    """冻结后执行：对选出的缓存克隆依次运行冻结版沙箱（不联网、不新增克隆/API 调用）与静态 C2/C3 v2。
    标注集只存序号与特征；仓库名与完整动态结果写到 out_private（gitignored）。"""
    cap = SB.check_sandbox_capability()
    if not cap.get("supported"):
        raise RuntimeError("隔离能力预检未通过，拒绝运行：" + str(cap.get("reason")))
    sel = select_clones(dirs)
    rows, private = [], []
    for i, s in enumerate(sel):
        cid = f"s{i + 1:03d}"
        t0 = time.time()
        dyn = SB.analyze_clone(s["path"], enabled=True, params=params, capability=cap)
        st = SEC.analyze_repo(s["path"])
        feat = normal_features(dyn, st)
        rows.append({"id": cid, "label": False, "category": "normal_repo", "source": "public-known", "note": "",
                     "data": {"py_meta": s["py_meta"], "node_meta": s["node_meta"], **feat}})
        private.append({"id": cid, "repo": s["name"], "dynamic": dyn, "static_c2": (st or {}).get("c2", {}).get("by_confidence"),
                        "static_c3_evidence": (st or {}).get("c3", {}).get("code_evidence")})
        log(f"{cid} {feat['signal']} cats={feat['categories']} exec={feat['executed']} to={feat['timed_out']} static={feat['static_any_watch']} {round(time.time() - t0, 1)}s")
    os.makedirs(os.path.dirname(out_private) or ".", exist_ok=True)
    with open(out_dataset, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    with open(out_private, "w", encoding="utf-8") as f:
        json.dump({"capability": {k: cap.get(k) for k in ("version", "checks")}, "rows": private}, f, ensure_ascii=False, indent=1)
    return {"n_selected": len(sel), "n_rows": len(rows)}


def kappa(tab):
    n = sum(tab.values())
    if not n:
        return None
    po = (tab["both"] + tab["neither"]) / n
    p_dyn = (tab["both"] + tab["dyn_only"]) / n
    p_st = (tab["both"] + tab["static_only"]) / n
    pe = p_dyn * p_st + (1 - p_dyn) * (1 - p_st)
    return round((po - pe) / (1 - pe), 4) if pe < 1 else None


def agreement(rows, static_key, dyn_fn):
    tab = {"both": 0, "dyn_only": 0, "static_only": 0, "neither": 0}
    for d in rows:
        s, y = bool(d[static_key]), bool(dyn_fn(d))
        tab["both" if s and y else "dyn_only" if y else "static_only" if s else "neither"] += 1
    n = sum(tab.values())
    return {"n": n, "table": tab, "agreement": round((tab["both"] + tab["neither"]) / n, 4) if n else None,
            "agreement_ci95": wilson(tab["both"] + tab["neither"], n), "kappa": kappa(tab)}


def make_normal_record(rows, dataset_name):
    """预注册指标：动态报警率、超时率、无法运行率；静态（C2 或 C3 需关注）vs 动态（需关注）一致率与 κ；
    辅助：C2 vs 动态任一类别；C3（遥测/外联证据）vs 动态外连或外部 DNS。"""
    data = [r["data"] for r in rows]
    ex = [d for d in data if d["executed"] and d["static_available"]]
    n_exec = sum(1 for d in data if d["executed"])
    alerts = sum(1 for d in data if d["executed"] and d["signal"] == SB.SIGNAL_WATCH)
    cats = {}
    for d in data:
        for c in d["categories"] or []:
            cats[c] = cats.get(c, 0) + 1
    rec = {"detector": "sandbox_normal", "dataset": {"name": dataset_name, "n": len(rows)}, "params": EVAL_PARAMS, "params_hash": params_hash(EVAL_PARAMS),
           "rules_version": SB.RULES_VERSION, "code_commit": _git_commit(), "generated_at": datetime.now(UTC).date().isoformat(),
           "counts": {"repos": len(rows), "executed": n_exec, "unrunnable": len(rows) - n_exec, "timed_out": sum(1 for d in data if d["executed"] and d["timed_out"]),
                      "python": sum(1 for d in data if d["py_meta"]), "node": sum(1 for d in data if d["node_meta"]),
                      "export_truncated": sum(1 for d in data if d["export_truncated"]), "static_unavailable": sum(1 for d in data if not d["static_available"])},
           "dynamic_alert": {"n": alerts, "of": n_exec, "rate": round(alerts / n_exec, 4) if n_exec else None, "ci95": wilson(alerts, n_exec), "by_category": cats},
           "agreement_primary": agreement(ex, "static_any_watch", lambda d: d["signal"] == SB.SIGNAL_WATCH),
           "agreement_c2": agreement(ex, "static_c2_watch", lambda d: d["signal"] == SB.SIGNAL_WATCH),
           "agreement_c3_network": agreement(ex, "static_c3_watch", lambda d: bool(set(d["categories"] or []) & {"outbound", "dns"})),
           "rows": [{"id": r["id"], **{k: r["data"][k] for k in ("executed", "timed_out", "signal", "categories", "actions", "static_c2_watch", "static_c3_watch")}} for r in rows]}
    return rec


def normal_record_md(rec):
    c, a, pr = rec["counts"], rec["dynamic_alert"], rec["agreement_primary"]
    def row(name, x):
        t = x["table"]
        return f"| {name} | {x['n']} | {x['agreement']} {x['agreement_ci95']} | {x['kappa']} | {t['both']} | {t['dyn_only']} | {t['static_only']} | {t['neither']} |"
    L = [f"# 评估记录：sandbox_normal × {rec['dataset']['name']}\n",
         "- 检测项：C5 动态沙箱（P6）在正常公开仓库上的表现，以及与静态 C2/C3 v2 的一致率（ROADMAP P6 验收项）。",
         f"- 方法版本：规则 {rec['rules_version']}，参数 params_hash {rec['params_hash']}（与冻结的 sandbox_synth 相同）；代码 {rec['code_commit']}；生成时间 {rec['generated_at']}",
         "- 数据：本地已缓存的公开仓库浅克隆（P3/P7 采集时留下的 bare 克隆），选择规则在冻结提交里预注册；**本次评估 0 次 API 调用、0 次新克隆**；仓库名只在 gitignored 的 samples-p6/ 里。",
         "\n## 运行情况\n",
         f"- 仓库 {c['repos']} 个（Python 元数据 {c['python']}、package.json {c['node']}，可重叠）；实际在沙箱里运行 {c['executed']}，无可运行入口 {c['unrunnable']}；有入口超时 {c['timed_out']}；导出被截断 {c['export_truncated']}；静态结果不可用 {c['static_unavailable']}。",
         f"- **动态「需关注」率：{a['n']}/{a['of']} = {a['rate']}**（95% CI {a['ci95']}）；按类别：{json.dumps(a['by_category'], ensure_ascii=False)}。正常仓库按定义为负例，此比例即误报率的上界估计（正常项目也可能确有读取令牌环境变量等行为）。",
         "\n## 静态 vs 动态一致率（只算实际运行且静态可用的仓库）\n",
         "| 对比 | n | 一致率 (95% CI) | κ | 都报 | 仅动态 | 仅静态 | 都不报 |\n|---|---|---|---|---|---|---|---|",
         row("主指标：静态（C2 或 C3 需关注）vs 动态需关注", pr), row("C2 需关注 vs 动态需关注", rec["agreement_c2"]),
         row("C3 遥测/外联证据 vs 动态外连或外部 DNS", rec["agreement_c3_network"]),
         "\n## 逐仓库（序号）\n", "| id | 运行 | 超时 | 信号 | 类别 | 入口 | 静态 C2 | 静态 C3 |\n|---|---|---|---|---|---|---|---|"]
    for r in rec["rows"]:
        L.append(f"| {r['id']} | {'是' if r['executed'] else '否'} | {'是' if r['timed_out'] else '否'} | {r['signal']} | {','.join(r['categories'] or []) or '—'} | {','.join(r['actions']) or '—'} | {'需关注' if r['static_c2_watch'] else '—'} | {'需关注' if r['static_c3_watch'] else '—'} |")
    L += ["\n## 局限\n",
          "- 正常仓库没有逐个人工核实「无恶意」，只是公开知名项目；样本是此前阶段留下的缓存，不是随机样本。",
          "- 不安装依赖：多数导入会因缺依赖提前失败，能观察到的只是失败前的行为；npm 生命周期脚本多依赖未安装的工具（node-gyp 等）。",
          "- 静态与动态覆盖的东西不同（静态看全部文件，动态只看少数入口的运行时行为），一致率低不代表某一方错。"]
    return "\n".join(L) + "\n"


def write_normal_record(rec, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, f"sandbox_normal__{rec['dataset']['name']}")
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=1, sort_keys=True)
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(normal_record_md(rec))
    return base + ".json"
