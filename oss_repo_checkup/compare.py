"""批量对比（oss-repo-checkup compare）：把 2 个及以上仓库的体检结果并列成 Markdown 表格 + JSON。

- 输入是 inspect 生成的 metrics.json（或其输出目录）；在线输入由 cli 先跑 inspect 再读取。
- 只并列「信号」：块状态、检查项状态（附证据等级/置信度）、少量客观事实（star/fork/许可/归档等）。不排名、不打总分、不下定论。
- --public：仓库一律写成 Repo 1 / Repo 2…；不输出检查项依据原文、输入路径、描述、主页；再对全部输出做一遍名称/URL/域名/路径清洗（有泄漏测试）。
"""
import json
import os
import re

from .card import BLOCKS, CATALOG, LIGHT, SKIPPED, UNKNOWN
from .publicmode import MIN_SCRUB_LEN, name_patterns, scrub_tree
from .sanitize import render_untrusted
from .util import now_iso

# 并列展示的检查项（覆盖 A/B/C/D 的关键信号）
ROWS = ("A1", "A2", "A3", "A4.1", "A4.2", "A4.3", "A4.4", "B1", "B1.2", "B1.3", "B2", "C1", "C2", "C3", "C4", "C5", "D1", "D2", "D3", "D4", "D5", "D6")
_TITLE = {c[0]: c[2] for c in CATALOG}
_BLOCK_OF = {c[0]: c[1] for c in CATALOG}
_SEVERITY = {"可疑信号": 3, "需关注": 2, "正常": 1, UNKNOWN: 0}
_URL_RX = re.compile(r"[a-z][a-z0-9+.-]*://[^\s|)\]>\"']+", re.I)
_EMAIL_RX = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# 任意 TLD（含 .de/.jp/.uk、xn-- 国际化域名）；排除常见源码/数据文件扩展名，避免把 package.json、README.md 当成域名
_FILE_EXTS = ("json|md|markdown|py|pyc|js|mjs|cjs|jsx|ts|tsx|txt|yml|yaml|toml|lock|cfg|ini|conf|html|htm|css|scss|xml|csv|tsv|log|c|h|cc|cpp|hpp|"
              "java|kt|kts|gradle|rb|php|go|rs|swift|m|mm|cs|sql|svg|png|jpg|jpeg|gif|webp|ico|pdf|zip|gz|tgz|bz2|xz|tar|whl|egg|exe|dll|bin|"
              "pem|crt|key|env|sum|mod|bat|ps1|vue|svelte|lua|pl|r|ipynb|map|wasm|jar|o|a|out|tmp|bak|patch|diff|rst|adoc|tex|cmake|mk|proto")
_DOMAIN_RX = re.compile(r"(?<![\w@/.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?!(?:" + _FILE_EXTS + r")(?![\w-]))(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})(?![\w-])", re.I)
_PATH_RX = re.compile(r"(?:(?<![\w.])/(?:home|root|Users|tmp|var|opt|mnt|srv|private|etc)/[^\s|)\]>\"']*|[A-Za-z]:\\[^\s|)\]>\"']+)")
FACTS = (("stargazers_count", "star 数"), ("forks_count", "fork 数"), ("license", "许可证（API 字段）"), ("archived", "已归档"),
         ("language", "主语言"), ("created", "创建（年-月）"), ("pushed", "最近推送（年-月）"))


def load_metrics(path):
    """读取 inspect 输出：metrics.json 文件或包含它的目录。格式不对时抛 ValueError（cli 转成退出码 4）。"""
    p = os.path.join(path, "metrics.json") if os.path.isdir(path) else path
    if not os.path.isfile(p):
        raise ValueError(f"找不到 metrics.json：{path}（请指向 oss-repo-checkup inspect 的输出目录或其中的 metrics.json）")
    try:
        with open(p, encoding="utf-8") as f:
            m = json.load(f)
    except (OSError, ValueError) as e:
        raise ValueError(f"无法读取 {path}：{type(e).__name__}（需要 oss-repo-checkup inspect 生成的 metrics.json）") from e
    if not isinstance(m, dict) or "repo" not in m or not isinstance(m.get("card"), dict):
        raise ValueError(f"{path} 不是 oss-repo-checkup inspect 生成的 metrics.json（缺少 repo 或 card 字段）")
    return m


def _license(meta):
    lic = meta.get("license")
    if isinstance(lic, dict):
        lic = lic.get("spdx_id") or lic.get("name")
    return lic or "—"


def coarse_count(n):
    """公开版：精确 star/fork 数 → 数量级区间（精确数字可直接用于反查仓库）。"""
    if not isinstance(n, int) or isinstance(n, bool):
        return "—"
    for hi, lab in ((10, "<10"), (100, "10–99"), (1000, "100–999"), (10_000, "1k–10k"), (100_000, "10k–100k")):
        if n < hi:
            return lab
    return "≥100k"


def _public_facts(f):
    """公开版事实：star/fork 改区间、创建时间只留年份（最近推送保留年-月，用于判断是否仍在维护）。"""
    return {**f, "stargazers_count": coarse_count(f.get("stargazers_count")), "forks_count": coarse_count(f.get("forks_count")),
            "created": (f.get("created") or "—")[:4] if f.get("created") not in (None, "—") else "—"}


def _facts(m):
    meta = m.get("meta") or {}
    return {"stargazers_count": meta.get("stargazers_count"), "forks_count": meta.get("forks_count"), "license": _license(meta),
            "archived": meta.get("archived"), "language": meta.get("language") or "—",
            "created": (meta.get("created_at") or "")[:7] or "—", "pushed": (meta.get("pushed_at") or "")[:7] or "—"}


def _identifiers(m, source=None):
    """收集可识别该仓库的字符串（用于公开版清洗）。"""
    meta = m.get("meta") or {}
    words = set()
    for v in (m.get("repo"), meta.get("full_name"), meta.get("name"), meta.get("html_url"), meta.get("homepage"), meta.get("description"),
              m.get("baseline_repo"), source):
        if isinstance(v, str) and v.strip():
            words.add(v.strip())
            if "/" in v and "://" not in v:
                words.update(x for x in v.strip().split("/") if x)
    own = meta.get("owner")
    if isinstance(own, dict) and own.get("login"):
        words.add(own["login"])
    return {w for w in words if len(w) >= MIN_SCRUB_LEN and w not in ("metrics.json",)}


MAX_SCRUB_CHARS = 4000  # 单条字符串跑 URL/邮箱/域名/路径正则前的长度上限（消除长输入的平方级回溯）
SCRUB_TRUNCATED = "…［已截断］"


def cap_for_scrub(text, limit=MAX_SCRUB_CHARS):
    """超长字符串截到 limit，并丢掉被截断的最后一个词（避免残留半截 URL/邮箱）；不用正则，线性时间。"""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    ws = max(cut.rfind(c) for c in (" ", "\t", "\n", "\r"))
    return (cut[:ws] if ws > 0 else "") + SCRUB_TRUNCATED


def scrub_public(text, words, _pats=None):
    """公开版清洗：真实名称（含 2 字符短名）→ 占位，URL/邮箱/域名（任意 TLD）/本地路径 → 占位。
    名称替换是转义后的字面量匹配（线性）；其后的 URL/邮箱/域名/路径正则只在截到 MAX_SCRUB_CHARS 的文本上运行。"""
    for rx, rp in (_pats if _pats is not None else name_patterns(words)):
        text = rx.sub(rp, text)
    text = cap_for_scrub(text)
    text = _URL_RX.sub("［链接已去除］", text)
    text = _EMAIL_RX.sub("［邮箱已去除］", text)
    text = _PATH_RX.sub("［路径已去除］", text)
    return _DOMAIN_RX.sub("［域名已去除］", text)


def _cell(it):
    if it is None:
        return "—"
    if it.get("skipped"):
        return f"{LIGHT[SKIPPED]} {SKIPPED}"
    s = f"{LIGHT.get(it['state'], '')} {it['state']}（{it['level']}"
    if it.get("confidence"):
        s += f"，置信度{it['confidence']}"
    return s + "）"


def build_comparison(ms, public=False, blocks=tuple(BLOCKS), sources=None):
    """返回可 JSON 序列化的对比结果（公开版已清洗）。"""
    sources = list(sources or [None] * len(ms))
    blocks = tuple(b for b in BLOCKS if b in blocks)
    rows = [r for r in ROWS if _BLOCK_OF[r] in blocks]
    repos, words = [], set()
    for n, (m, src) in enumerate(zip(ms, sources, strict=True), 1):
        card = m.get("card") or {}
        skipped = set(card.get("skipped_blocks") or [])
        items = {i["id"]: i for i in card.get("items") or []}
        words |= _identifiers(m, src)
        r = {"label": f"Repo {n}" if public else m["repo"], "audience": "public" if public else (m.get("audience") or "internal"),
             "partial": bool(m.get("partial")), "facts": _public_facts(_facts(m)) if public else _facts(m),
             "block_states": {b: ({"state": SKIPPED, "skipped": True} if b in skipped else
                                  {"state": (card.get("blocks") or {}).get(b, {}).get("state", UNKNOWN), "skipped": False}) for b in blocks},
             "items": {}, "unknown": []}
        if not public and src:
            r["source"] = src
        for rid in rows:
            if _BLOCK_OF[rid] in skipped:
                r["items"][rid] = {"skipped": True}
                continue
            it = items.get(rid)
            if it is None:
                r["items"][rid] = None
                continue
            e = {"state": it["state"], "level": it["level"], "confidence": it.get("confidence")}
            if not public:
                e["text"] = ((it.get("reason") if it["state"] == UNKNOWN else it.get("evidence")) or "").replace("\n", " ")[:240]
            r["items"][rid] = e
            if it["state"] == UNKNOWN:
                r["unknown"].append({"id": rid, **({} if public else {"reason": (it.get("reason") or "")[:240]})})
        repos.append(r)
    res = {"tool": "oss-repo-checkup compare", "generated_at": now_iso(), "audience": "public" if public else "internal",
           "blocks": list(blocks), "rows": rows, "repos": repos, "highlights": _highlights(repos, rows, blocks),
           "notes": ["所有内容都是「信号」（附证据等级与置信度），不是定论；不排名、不打总分。",
                     "「无法判断」是正式结论（数据不可得或方法未达发布门槛），不是遗漏；「正常」只表示在已检查范围内未发现已知模式。"]}
    if public:
        res["notes"].append("公开版：仓库以 Repo 1/Repo 2… 表示，已去除名称、描述、主页、依据原文与输入路径；star/fork 数已改为数量级区间、创建时间只留年份（最近推送保留年-月），熟悉领域的人仍可能据此推断项目（假名化 ≠ 匿名化）。")
        pats = name_patterns(words)
        res = scrub_tree(res, lambda t: scrub_public(t, words, pats))
    return res


def _highlights(repos, rows, blocks):
    out = []
    for rid in rows:
        cells = [(r["label"], r["items"].get(rid)) for r in repos]
        live = [(lab, c) for lab, c in cells if c and not c.get("skipped")]
        if not live:
            continue
        states = {c["state"] for _, c in live}
        if states == {UNKNOWN}:
            out.append({"kind": "all_unknown", "id": rid, "text": f"{rid} {_TITLE[rid]}：所有仓库都是「无法判断」，这一项无法用来比较"})
        elif len(states) > 1:
            worst = max(_SEVERITY[s] for s in states)
            tag = "、".join(f"{lab} {c['state']}" for lab, c in live)
            kind = "diff_unknown" if UNKNOWN in states and len(states - {UNKNOWN}) == 1 else "diff"
            note = "（部分仓库无法判断，差异可能只是数据可得性不同）" if UNKNOWN in states else ""
            out.append({"kind": kind, "id": rid, "severity": worst, "text": f"{rid} {_TITLE[rid]}：{tag}{note}"})
    for key, lab in (("license", "许可证"), ("archived", "归档状态")):
        vals = {str(r["facts"].get(key)) for r in repos}
        if len(vals) > 1:
            out.append({"kind": "fact", "id": key, "text": f"{lab}不同：" + "、".join(f"{r['label']} {r['facts'].get(key)}" for r in repos)})
    out.sort(key=lambda h: (h["kind"] == "all_unknown", -h.get("severity", 0)))
    return out


def render_markdown(res):
    repos = res["repos"]
    labs = [_md(r["label"]) for r in repos]
    head = "| 项 | " + " | ".join(labs) + " |\n|---|" + "---|" * len(labs)
    L = [f"# 多仓库对比（{len(repos)} 个仓库）\n",
         f"> 工具：oss-repo-checkup compare｜生成时间：{res['generated_at'][:16].replace('T', ' ')}｜对比块：{','.join(res['blocks'])}｜"
         + ("**公开版**（Repo 1/Repo 2…，已去除名称/路径/域名）" if res["audience"] == "public" else "**内部版**（含真实仓库名，仅供内部使用；对外分享请加 --public）"),
         "> 并列展示各仓库的「信号」，附证据等级（E1 直接事实 / E2 统计推断 / E3 启发式相似 / E4 无法获取）与置信度；**不是排名，也不是定论**。\n"]
    L.append("## 1. 基本信息\n")
    L.append(head)
    for k, lab in FACTS:
        L.append(f"| {lab} | " + " | ".join(_fmt(r["facts"].get(k)) for r in repos) + " |")
    L.append("| 数据完整度 | " + " | ".join("部分数据" if r["partial"] else "完整" for r in repos) + " |")
    L.append("\n## 2. 体检卡块状态\n")
    L.append(head.replace("| 项 |", "| 块 |", 1))
    for b in res["blocks"]:
        L.append(f"| {b} {BLOCKS[b]} | " + " | ".join(f"{LIGHT.get(r['block_states'][b]['state'], '')} {r['block_states'][b]['state']}" for r in repos) + " |")
    L.append("\n## 3. 关键检查项并列\n")
    L.append(head.replace("| 项 |", "| 检查项 |", 1))
    for rid in res["rows"]:
        L.append(f"| {rid} {_TITLE[rid]} | " + " | ".join(_cell(r["items"].get(rid)) for r in repos) + " |")
    L.append("\n## 4. 差异亮点\n")
    diffs = [h for h in res["highlights"] if h["kind"] != "all_unknown"]
    L.extend(f"- {_md(h['text'])}" for h in diffs) if diffs else L.append("- 所选块内各仓库的检查项状态没有差异。")
    L.append("\n## 5. 无法判断 / 已跳过\n")
    for h in res["highlights"]:
        if h["kind"] == "all_unknown":
            L.append(f"- {_md(h['text'])}")
    for r in repos:
        sk = [b for b, s in r["block_states"].items() if s["skipped"]]
        if sk:
            L.append(f"- {_md(r['label'])}：块 {','.join(sk)} 在原体检中未选择（已跳过，不是无法判断）")
        if r["unknown"]:
            if res["audience"] == "public":
                L.append(f"- {_md(r['label'])}：无法判断 {len(r['unknown'])} 项（{', '.join(u['id'] for u in r['unknown'])}；原因见该仓库的公开版报告）")
            else:
                L.append(f"- {_md(r['label'])}：无法判断 {len(r['unknown'])} 项")
                L.extend(f"  - {u['id']}：{_md(u['reason'])}" for u in r["unknown"])
    if res["audience"] != "public":
        L.append("\n## 6. 依据摘要（内部版）\n")
        for r in repos:
            L.append(f"### {_md(r['label'])}\n")
            for rid in res["rows"]:
                it = r["items"].get(rid)
                if it and not it.get("skipped") and it["state"] != UNKNOWN:
                    L.append(f"- {rid}：{_md(it.get('text') or '')}")
            L.append("")
    L.append("\n## 读法与局限\n")
    L.extend(f"- {n}" for n in res["notes"])
    L.append("- 各仓库的体检可能在不同时间、不同档位（lite/standard）下生成，比较前请核对各自报告的数据完整度与生成时间。")
    L.append("- 对外引用前须人工复核证据，并给被提及方回应机会；疑似安全问题请先私下报告（见 RESPONSIBLE_USE.md）。")
    return "\n".join(L) + "\n"


def _fmt(v):
    if v is None:
        return "—"
    if isinstance(v, bool):
        return "是" if v else "否"
    if isinstance(v, int):
        return f"{v:,}"
    return _md(str(v))


def _md(s):
    return render_untrusted(s, limit=2000, md=True)
