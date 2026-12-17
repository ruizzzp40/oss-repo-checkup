"""信号汇总 + 中文 Markdown 报告 + PNG 图表。报告不包含任何个人用户名/邮箱/个人账号名单。"""
import json
import os

from . import __version__
from .activity import LEVEL_TEXT
from .analyze import conf_cap, min_conf
from .card import BLOCKS, LIGHT, SKIPPED, render_card, selected_blocks, star_access_text
from .sanitize import deep_strip, render_untrusted
from .util import tz_label


def _tzl(m):
    """报告里时间的时区标签（取自 generated_at 的后缀；默认 UTC）。"""
    return tz_label((m or {}).get("generated_at"))


TOOL_LABEL = f"oss-repo-checkup {__version__}"


def _fmt(x, pct=False):
    if x is None:
        return "—"
    if isinstance(x, bool):
        return "是" if x else "否"
    if pct:
        return f"{x * 100:.1f}%"
    return f"{x:,}" if isinstance(x, int) else str(x)


def _timeline_signals(S, tl, kind):
    if tl.get("spikes"):
        top = sorted(tl["spikes"], key=lambda x: -x["value"])[:3]
        S.append({"title": f"{kind} 日增量突增", "conf": "低",
                  "evidence": "；".join(f"{x['date']} {'实测' if tl.get('exact_daily') else '估算'} {x['value']:,.0f}/天（14 日中位 {x['median']}，稳健 z={x['z']}）" for x in top),
                  "method": ("/stargazers/history 周聚合给出的逐日精确计数（API 日界线，近似 UTC，无插值），" if tl.get("exact_daily") else "采样页累计序号插值成日序列（报告时区），") + "滚动中位数 + MAD 稳健 z ≥ 3.5 且 ≥ 3 倍中位数",
                  "caveat": ("该端点只给聚合计数，看不到是谁点的星；" if tl.get("exact_daily") else "日序列多为插值，突增日期精度受采样页间距限制；") + "病毒式传播、上热榜同样会产生突增"})
    for j in tl.get("rate_jumps", [])[:3]:
        S.append({"title": f"{kind} 增速跳变", "conf": "低",
                  "evidence": f"{j['from_seg']['from'][:10]}~{j['from_seg']['to'][:10]} 平均 {j['from_seg']['per_day']}/天 → {j['to_seg']['from'][:10]}~{j['to_seg']['to'][:10]} 平均 {j['to_seg']['per_day']}/天（{j['ratio']} 倍，区间内约 {j['to_seg']['events']:,} 个事件）",
                  "method": "相邻采样页之间按列表序号差 / 时间差计算分段平均速率，后段 ≥ 前段 5 倍且 ≥200 个事件",
                  "caveat": "分段平均无法定位到具体日期；发布、上热榜、媒体报道都会造成跳变"})
    if tl.get("burst_pages"):
        bp = tl["burst_pages"]
        regular = [x for x in bp if x["gap_cv"] < 0.3 or x["same_second_ratio"] > 0.2]
        S.append({"title": f"{kind} 短时间集中（lockstep 近似）", "conf": "中" if regular else "低",
                  "evidence": f"{len(bp)} 个采样页（每页约 100 个连续事件）速率 ≥ 采样页中位数 {tl['median_page_rate']}/小时 的 5 倍；其中 {len(regular)} 页间隔异常规则（CV<0.3 或同秒占比>20%）",
                  "method": "StarScout lockstep 思路的单仓库近似：只看时间集中度，不含跨仓库共同行为",
                  "caveat": "缺少跨仓库验证，不能区分自然热度与人为集中"})


def _account_signals(S, acc, bacc, bname, kind):
    n = acc.get("n_profiles") or 0
    cap = conf_cap(n)
    for key, label, thr in (("share_age_lt_30d", "时账号注册不足 30 天", 0.2),
                            ("share_zero_activity", " 账号零活动（0 仓库/0 粉丝/0 关注/0 gist）", 0.3),
                            ("share_new_and_zero", " 账号新注册且零活动", 0.1)):
        v, bv = acc.get(key), (bacc or {}).get(key)
        if v is None:
            continue
        if v >= thr and (bv is None or v >= 2 * max(bv, 0.01)):
            S.append({"title": f"{kind}{label}占比偏高", "conf": min_conf("中", cap),
                      "evidence": f"抽样 {n} 个账号中占 {v * 100:.1f}%" + (f"；对照 {bname} 为 {bv * 100:.1f}%（n={(bacc or {}).get('n_profiles')}）" if bv is not None else ""),
                      "method": "StarScout low-activity 签名的 API 近似：GET /user/{id} 公开资料字段；年龄 = 事件时间 − created_at",
                      "caveat": f"样本量 {n}，置信度上限「{cap}」；资料字段为当前值而非事件当时值"})
    ev, bev = acc.get("est_share_age_lt_30d"), (bacc or {}).get("est_share_age_lt_30d")
    if ev is not None and ev >= 0.2 and (bev is None or ev >= 2 * max(bev, 0.01)):
        S.append({"title": f"{kind}（id 推算）新注册账号集中", "conf": min_conf("中", conf_cap(acc.get("est_n", 0))),
                  "evidence": f"{acc['est_n']} 个已采样事件中，推算注册不足 30 天的占 {ev * 100:.1f}%" + (f"；对照 {bev * 100:.1f}%" if bev is not None else ""),
                  "method": "GitHub 用户 id 随注册时间单调递增，用抽样账号 (id, created_at) 单调插值估算其余账号注册时间（零额外调用）",
                  "caveat": "插值精度取决于校准样本数量与分布；热门项目本身会吸引新注册用户"})


def _batch_signal(S, cl, bcl, kind):
    v = (cl or {}).get("share_in_clusters")
    if v is None:
        return
    bv = (bcl or {}).get("share_in_clusters")
    if v >= 0.1 and (bv is None or v >= 2 * max(bv, 0.01)):
        S.append({"title": f"{kind} 账号批量注册簇", "conf": "低",
                  "evidence": f"同页内注册时间（id 推算）相差 ≤1 天且 ≥5 个账号的簇覆盖 {v * 100:.1f}% 的已推算事件" + (f"；对照 {bv * 100:.1f}%" if bv is not None else ""),
                  "method": "按页对推算注册时间做滑动窗口聚类", "caveat": "热门仓库会吸引大量新注册用户，单凭此项不足以判断"})


def build_signals(m, base):
    S = []
    if "A" not in selected_blocks(m):  # 现有信号全部来自块 A；未选择块 A（inspect --blocks）时不计算
        return S
    b = base or {}
    bname = b.get("repo")
    sh = m.get("star_history") or {}
    if sh.get("available"):
        _timeline_signals(S, sh, "star")
        _timeline_signals(S, dict(m["stars"], spikes=[]), "star（采样页）")
    else:
        _timeline_signals(S, m["stars"], "star")
    _timeline_signals(S, m.get("fork_timeline") or {}, "fork")
    _account_signals(S, m["fork_accounts"], b.get("fork_accounts"), bname, "fork ")
    _batch_signal(S, m.get("fork_batch"), b.get("fork_batch"), "fork")
    _s, f, imp = m["stars"], m["forks"], m["impersonation"]
    r, br, med = f.get("fork_star_ratio"), (b.get("forks") or {}).get("fork_star_ratio"), m.get("baseline_fork_star_median")
    if r is not None and med and (r > 2 * med or r < 0.5 * med):
        S.append({"title": "fork/star 比偏离基线", "conf": "低",
                  "evidence": f"本仓库 {r}；GitHub 高星前 100 仓库中位数 {med}" + (f"；对照 {bname} {br}" if br is not None else ""),
                  "method": "search/repositories stars:>10000 按 star 排序前 100 个仓库的 fork/star 中位数",
                  "caveat": "教程/模板类仓库 fork 比天然偏高；StarScout 指出部分商家同时售卖 fork"})
    for row in imp.get("rows", []):
        if row.get("signal_conf"):
            S.append({"title": f"疑似仿冒/投毒候选：repo_id {row['repo_id']}（{_u(row['owner_pid'], 100)}/{_u(row['name'], 200)}）",
                      "conf": row["signal_conf"], "evidence": "；".join(row["evidence"]),
                      "method": "search/repositories 名称/描述检索 → 名称相似度、README 5-gram Jaccard、release 资产与根目录可执行文件检查",
                      "caveat": "相似 README 也可能是合法镜像/个人备份/翻译；可执行文件需另行沙箱/杀毒复核"})
    return S


def charts(m, outdir):
    import matplotlib
    matplotlib.use("Agg")
    from datetime import datetime

    import matplotlib.pyplot as plt
    files = []
    if "A" not in selected_blocks(m):  # 图表只画块 A 的 star/fork 曲线
        return files
    os.makedirs(outdir, exist_ok=True)
    s = m["stars"]
    sh = m.get("star_history") or {}
    if sh.get("available"):
        fig, ax = plt.subplots(figsize=(9, 4))
        ax.plot([datetime.fromisoformat(t) for t, _ in sh["cum_points"]], [c for _, c in sh["cum_points"]], "-", lw=1.5)
        ax.set_title(f"{m['repo']} cumulative stars from /stargazers/history (exact, daily)"); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "stars_history_cumulative.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
        fig, ax = plt.subplots(figsize=(9, 3.5))
        ax.bar([datetime.fromisoformat(x) for x, _ in sh["daily_estimated"]], [y for _, y in sh["daily_estimated"]], width=1.0, color="#6a8")
        for sp in sh.get("spikes", []):
            ax.axvline(datetime.fromisoformat(sp["date"]), color="r", alpha=.5)
        ax.set_title("daily new stars (exact from API weekly aggregates; red = robust-z spike)"); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "stars_history_daily.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    if s.get("cum_points"):
        fig, ax = plt.subplots(figsize=(9, 4))
        xs = [datetime.fromisoformat(t) for t, _ in s["cum_points"]]
        ys = [c for _, c in s["cum_points"]]
        ax.plot(xs, ys, ".", ms=2, label="sampled stargazer events (API)")
        if not s["full_list_accessible"]:
            ax.plot([xs[-1], datetime.fromisoformat(m["generated_at"])], [ys[-1], s["total_stars"]], "r--",
                    label="not visible via REST pagination (avg only)")
        ax.set_title(f"{m['repo']} cumulative stars ({_tzl(m)})"); ax.legend(); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "stars_cumulative.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    if s.get("daily_estimated"):
        fig, ax = plt.subplots(figsize=(9, 3.5))
        d = [datetime.fromisoformat(x) for x, _ in s["daily_estimated"]]
        v = [y for _, y in s["daily_estimated"]]
        ax.bar(d, v, width=1.0, color="#6a8")
        for sp in s.get("spikes", []):
            ax.axvline(datetime.fromisoformat(sp["date"]), color="r", alpha=.5)
        ax.set_title("estimated daily new stars (interpolated; red = robust-z spike)"); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "stars_daily.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    ages = (m.get("fork_accounts") or {}).get("age_hist") or []
    if ages:
        fig, ax = plt.subplots(figsize=(6, 3.2))
        ax.hist([max(a, 0) / 365 for a in ages], bins=20, color="#88a")
        ax.set_title("sampled forker accounts: account age at fork time (years)")
        p = os.path.join(outdir, "account_age.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    ft = m.get("fork_timeline") or {}
    if ft.get("cum_points"):
        fig, ax = plt.subplots(figsize=(9, 4))
        ax.plot([datetime.fromisoformat(t) for t, _ in ft["cum_points"]], [c for _, c in ft["cum_points"]], ".", ms=2)
        ax.set_title(f"{m['repo']} cumulative forks from sampled pages ({_tzl(m)}; gaps interpolated)"); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "forks_cumulative.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    if ft.get("daily_estimated"):
        fig, ax = plt.subplots(figsize=(9, 3.5))
        ax.bar([datetime.fromisoformat(x) for x, _ in ft["daily_estimated"]], [y for _, y in ft["daily_estimated"]], width=1.0, color="#a86")
        for sp in ft.get("spikes", []):
            ax.axvline(datetime.fromisoformat(sp["date"]), color="r", alpha=.5)
        ax.set_title("estimated daily new forks (interpolated; red = robust-z spike)"); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "forks_daily.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    fc = None
    if fc:
        fig, ax = plt.subplots(figsize=(9, 3))
        ax.plot([datetime.fromisoformat(x) for x in fc], range(len(fc)), ".", ms=2)
        ax.set_title("sampled forks (oldest & newest pages) by created_at"); ax.grid(alpha=.3)
        fig.autofmt_xdate(); p = os.path.join(outdir, "forks_sampled.png"); fig.savefig(p, dpi=110, bbox_inches="tight"); plt.close(fig); files.append(p)
    return [os.path.basename(x) for x in files]


def activity_md(act):
    if not act:
        return ["本次未采集活跃度数据。"]
    L = []
    inp, res, p = act["inputs"], act["result"], act["params"]
    clone = act.get("clone") or {}
    g = act.get("git")
    L.append(f"**活动状态（只看提交活动，不看 archived 标记）：{LEVEL_TEXT[res['level']]}**；archived：{'是' if inp.get('archived') else '否'}。")
    if clone:
        sz = f"{clone['size_bytes'] / 2**20:.1f} MB" if clone.get("size_bytes") else "—"
        L.append(f"- git 提交历史：克隆状态 {clone.get('status')}（过滤器 {clone.get('filter') or '无'}，本地占用 {sz}，耗时 {clone.get('seconds', '—')} 秒）" + (f"；{clone['reason']}" if clone.get("reason") else "") + "。只读提交对象，不检出、不执行仓库任何代码。")
    if g:
        L.append(f"- 读取 {g['n_commits_read']:,} 个提交（人类 {g['n_human']:,}，机器人 {g['n_bot']:,}；机器人按邮箱/姓名规则识别并排除）" + ("；**已达读取上限，更早的提交被截断**" if g.get("truncated") else "") + "。")
    if inp.get("commits_12m") is not None:
        L.append(f"- 维护者集中度（近 12 个月、非合并人类提交 {inp['commits_12m']}）：作者 {inp['authors_12m']} 位，bus factor {inp['bus_factor']}，首位占 {_fmt(inp['top1_share'], True)}，前三位占 {_fmt(inp['top3_share'], True)}；近 90 天活跃作者 {inp['authors_90d']} 位；历史累计作者 {inp.get('authors_all_time')} 位。作者只做加盐哈希计数，不输出姓名/邮箱。")
    r = act.get("response") or {}
    if r.get("n"):
        L.append(f"- issue 响应抽样：{r['n']} 个（创建于 14 天前以上、等距抽样）；无人类回复 {_fmt(r['unanswered_ratio'], True)}（95% 区间 {r['unanswered_ci95']}）；首次回复中位 {r.get('median_days')} 天（区间 {r.get('median_ci95') or '样本过小，不给'}）" + ("" if r.get("sufficient") else "；**样本不足，不参与评分**") + "。")
    else:
        L.append("- issue 响应抽样：无样本（无符合条件的 issue、功能关闭或调用预算用尽）。")
    pr = act.get("pulls") or {}
    if pr.get("n"):
        L.append(f"- 已关闭 PR 样本 {pr['n']} 个：合并占比 {_fmt(pr['merged_ratio'], True)}；合并耗时中位 {pr.get('median_days_to_merge')} 天（区间 {pr.get('median_ci95') or '样本过小，不给'}）。")
    L.append("\n**健康评分（本工具公式，公开；与 Scorecard 并列、不混算）**\n")
    L.append("| 分项 | 得分 | 权重 | 说明 |\n|---|---|---|---|")
    names = {"recency": "最近提交新鲜度", "consistency": "近 52 周提交持续性", "breadth": "维护者广度", "response": "issue 响应", "release": "release 新鲜度"}
    for k, nm in names.items():
        v = res["subscores"].get(k)
        L.append(f"| {nm} | {_fmt(v)} | {res['weights'][k]} | {res['not_scored'].get(k, '')} |")
    L.append(f"\n总分：**{res['total'] if res['total'] is not None else '无法判断'}**（已覆盖权重 {res['covered_weight']}，低于 {p['min_weight_covered']} 则不给总分）。公式：各分项 0–100，按已覆盖权重加权平均；"
             f"新鲜度 = 100×(1−ln(天数/满分阈值)/ln(零分阈值/满分阈值))（对数插值，阈值见 metrics.json）；这是一个排序用的启发式分数，不是对项目好坏的定论。")
    cc = act.get("crosscheck") or {}
    if cc:
        L.append("\n**git log 与 API 交叉核对**\n")
        L.append("| 项 | git | API | 差 | 在容差内 | 备注 |\n|---|---|---|---|---|---|")
        w = cc.get("weekly_52")
        if w:
            L.append(f"| 近 52 周提交数（{w['time_field']}，{w.get('window', '含当前周')}） | {w['git_52w']} | {w['api_52w']} | {w['delta']} | {'是' if w['within_tolerance'] else '否'} | 52 周中 {w['weeks_exact_equal']} 周逐周完全一致；周序列相关系数 {w['corr']} |")
        t = cc.get("total_commits")
        if t:
            L.append(f"| 默认分支总提交数 | {t['git']} | {t['api']} | {t['delta']} | {'是' if t['within_tolerance'] else '否'} | API 取 commits 分页最后一页页码 |")
        L.append("\n容差：52 周总数 ±max(3, 5%)，总提交数 ±max(2, 1%)。participation 是 GitHub 后台缓存值，可能滞后；git 侧含合并提交。")
    return L


def _ev_str(e):
    t = e.get("t")
    if t == "line":
        return f"{_u(e['path'])}:{e['l1']}" + (f"“{_u(e['quote'][:60])}”" if e.get("quote") else "")
    if t == "file":
        return _u(e["path"])
    if t == "count":
        return f"路径规则命中 {e['n']} 个" + (f"（如 {'、'.join(_u(x) for x in e['examples'][:2])}）" if e.get("examples") else "")
    if t == "absent":
        return "路径规则未命中任何文件"
    if t == "metric":
        return f"{_u(e['key'])}={_u(e['value'])}"
    return _u(str(e))


def render_originality(m):
    """1d. 原创性（A1）：历史特征 + 代码指纹比较；A2 竞品暂不输出。"""
    o = m.get("originality") or {}
    L = ["## 1d. 原创性与相似项目（A1 / A2）\n"]
    if not o.get("available"):
        L.append(f"- **原创性：无法判断**（{o.get('reason') or '未做'}）。")
    else:
        h = o.get("history") or {}
        if h:
            L.append(f"- 提交历史特征：{h['n_commits']} 个提交；首个提交早于仓库创建 {h['first_commit_days_before_created']} 天；同一时间戳提交占比 {h['same_ts_share']}。")
        for f_ in o.get("history_flags") or []:
            L.append(f"- 历史指示项：{_u(f_)}")
        if o.get("rows"):
            L.append("\n| 候选 | 创建 | 早于本仓库 | star | 许可证 | 共享指纹 | 本仓库被包含 | 候选被包含 | 相似 |\n|---|---|---|---|---|---|---|---|---|")
            for r in o["rows"]:
                L.append(f"| {_u(r['name'] or r['repo_id'])} | {_u(r['created_at'])} | {r['days_earlier']} 天 | {r['stars']} | {_u(r['license'] or '—')} | {r['shared']} | {r['contain_ab']:.0%} | {r['contain_ba']:.0%} | {'是' if r['similar'] else '否'}{'（fork 父仓库）' if r['is_parent'] else ''} |")
        else:
            L.append("- 没有创建时间更早且可比较的候选。")
        L.append(f"- 覆盖范围：A3 候选中更早的 {o.get('cands_older', 0)} 个、比较了 {o.get('n_compared', 0)} 个；方法对「只拷了一小部分」的衍生不敏感（评估集上占比 < 50% 的混合拷贝大多漏报）。相似性证据不等于抄袭。")
    L.append("- 相似与竞品项目（A2）：**暂不输出**（v1 评估未达标）。\n")
    return L


def render_deps(m):
    """1e. 依赖漏洞线索（C1）：锁定版本 → OSV 公告；不判断可达性。"""
    d = m.get("deps") or {}
    L = ["## 1e. 依赖漏洞线索（C1）\n"]
    if not d.get("available"):
        L.append(f"- **依赖漏洞：无法判断**（{d.get('reason') or '未做'}）。\n")
        return L
    L.append(f"- 数据源：{d.get('source')}，查询时间 {d.get('queried_at')}；解析 {d['n_files']} 个清单文件，{d['n_packages']} 个锁定包版本（开发依赖 {d['n_dev']}），生态分布 {json.dumps(d['by_eco'], ensure_ascii=False)}。")
    if d["vulns"]:
        s = d["summary"]
        L.append(f"- 命中 {s['n']} 条公告（严重度 {json.dumps(s['by_severity'], ensure_ascii=False)}；仅开发依赖 {s['dev_only']}；有修复版本 {s['with_fix']}）。\n")
        L.append("| 公告 | 严重度 | 受影响（包@版本） | 已知修复版本 |\n|---|---|---|---|")
        for v in d["vulns"][:25]:
            pk = "、".join(f"{_u(p['name'], 200)}@{_u(p['version'], 100)}{'（dev）' if p['dev'] else ''}" for p in v["pkgs"][:3]) or f"{v.get('n_pkgs', 0)} 个包"
            L.append(f"| {_u(v['id'], 100)} | {_u(v['severity'] or '未标注', 40)} | {pk}{' …' if len(v['pkgs']) > 3 else ''} | {('、'.join(_u(x, 100) for x in v['fixed'][:3]) if isinstance(v['fixed'], list) else ('有' if v['fixed'] else '未给出')) or '未给出'} |")
        if len(d["vulns"]) > 25:
            L.append(f"\n（另有 {len(d['vulns']) - 25} 条未列出，见 metrics.json）")
    else:
        L.append("- OSV 未对已解析的锁定版本返回公告（不等于没有漏洞，见下）。")
    L.append("\n**未覆盖/局限**（不要把它们当作「干净」）：")
    for u in d.get("unscannable") or []:
        L.append(f"- {_u(u['path'])}：{_u(u['reason'])}")
    L.append("- 只查锁定版本；范围依赖、传递依赖里没锁定的、动态依赖、C/系统库、容器镜像不在内；漏洞库有滞后；不判断可达性与可利用性。")
    L.append("- 方法验证见 eval/records/vuln_regression*、vuln_consistency*（回归 21/21；三源一致率样本里仅 6 个有公告，不足以证明正例一致率）。\n")
    return L


def render_security(m):
    """1f. 代码/安装脚本/release 资产中的已知风险写法（C2）、遥测与外联（C3）、隐私线索（C4）。公开版不含路径、域名与字段名。"""
    sec = m.get("security")
    if sec is None:
        return []
    L = ["## 1f. 已知风险写法、遥测与隐私线索（C2 / C3 / C4）\n"]
    if not sec.get("available"):
        L.append(f"- **无法判断**（{sec.get('reason') or '未做'}）。\n")
        return L
    pub = m.get("audience") == "public" or bool(sec.get("public"))
    c2, c3, c4 = sec["c2"], sec["c3"], sec["c4"]
    L.append("### C2 代码 / 安装脚本 / release 资产中的已知风险写法\n")
    L.append(f"- 静态读取 {sec.get('n_files_scanned')} 个文本文件（只当文本读，不执行）；规则版本 {sec.get('rules_version')}；按置信度计：{json.dumps(c2['by_confidence'], ensure_ascii=False)}。")
    rows = [f for f in c2["findings"] if f["confidence"] in ("高", "中")]
    if rows:
        L.append("\n| 规则 | 置信度 | 位置 | 说明 |\n|---|---|---|---|")
        for f in rows[:30]:
            loc = "（公开版省略）" if pub else f"{_u(f.get('path'))}:{_u(f.get('line'), 20)}"
            L.append(f"| {_u(f['rule'], 80)} | {f['confidence']} | {loc} | {_u(f.get('note', ''))} |")
        if len(rows) > 30:
            L.append(f"\n（另有 {len(rows) - 30} 处未列出）")
    else:
        L.append("- 未发现已知的高/中置信模式（静态未发现不等于没有此类模式）。")
    ra = c2.get("release_assets") or {}
    if ra.get("available"):
        L.append(f"- release 资产：{ra.get('n_releases')} 个 release、{ra.get('n_assets')} 个资产，其中可执行/压缩包类 {ra.get('n_exec_like', 0)} 个、校验和/签名类 {ra.get('n_signature_or_checksum', 0)} 个。{ra.get('note', '')}")
    else:
        L.append(f"- release 资产：无法判断（{ra.get('reason', '未提供')}）。")
    L.append("- 评估提示：30 个正常仓库中 9 个出现「高」置信命中（多为 Dockerfile/安装脚本中的 curl|bash 与前端打包产物），所以高置信命中只作需关注线索，不是结论。\n")
    L.append("### C3 遥测与外联（静态）\n")
    L.append(f"- 已知遥测/分析 SDK：{c3['n_sdks']} 个" + ("（" + "、".join(s['id'] for s in c3['sdks']) + "）" if c3["sdks"] else "") + f"；名单版本 {c3.get('sdk_list_version')}。")
    L.append(f"- 提取到的域名按类别：{json.dumps(c3['domains_by_category'], ensure_ascii=False)}；IP 形式的 URL {c3['n_ip_urls']} 个。")
    if not pub and c3.get("telemetry_domains"):
        L.append("- 遥测类域名：" + "、".join(_u(x, 200) for x in c3["telemetry_domains"][:15]))
    L.append(f"- 默认开关：{c3['default_switch']}（可关闭迹象 {c3['n_opt_out']} 处，opt-in 迹象 {c3['n_opt_in']} 处）。")
    L.append(f"- 文档声明：{ {'declares': '有遥测相关表述', 'denies': '有「不收集遥测或使用数据」类表述', 'none': '未见遥测说明'}.get(c3['doc_claim'], c3['doc_claim'])}。" + (f"对照：{c3['mismatch']}。" if c3.get("mismatch") else ""))
    if not pub and c3.get("payload_fields"):
        L.append("- 遥测相关代码中出现的载荷字段名（只记字段名）：" + "、".join(_u(x, 100) for x in c3["payload_fields"]))
    L.append("- 局限：运行时拼接的地址、混淆域名、经依赖间接外传静态看不到" + ("；动态观察见 1g（C5）。\n" if (m.get("sandbox") or {}).get("enabled") else "；未做动态分析（动态沙箱默认关闭）。\n"))
    L.append("### C4 隐私：数据存放与隐私声明\n")
    L.append(f"- 隐私声明：{'有' if c4['has_privacy_statement'] else '未发现'}（隐私文件 {c4['n_privacy_files']} 个、文档隐私段落 {c4['n_privacy_sections']} 处）。")
    L.append("- 存储去向线索：" + ("、".join(f"{k} {v['n_paths']} 个文件" for k, v in c4["storage"].items()) or "未见已知线索") + "。")
    L.append(f"- 账号类字段名文件 {c4['n_account_field_files']} 个；设备标识字段名文件 {c4['n_device_id_files']} 个；{'提到' if c4['self_host_mentioned'] else '未见'}自托管说明。")
    L.append(f"- {c4['note']}\n")
    return L


def _untrusted(s, limit=600):
    """来自目标仓库/目标代码的文字（路径、README 摘录、包名/版本、沙箱主机/命令/入口名……）：统一走 render_untrusted(md=True)——
    去掉 ANSI/控制/零宽/双向字符、截断，并转义 Markdown/HTML 注入字符（含表格分隔符 |）。"""
    return render_untrusted(s if s is not None else "", limit, md=True)


_u = _untrusted


def render_sandbox(m):
    """1g. 动态沙箱（C5，P6；可选，默认关闭）。公开版不含主机/IP、命令原文、路径与环境变量名。"""
    sb = m.get("sandbox")
    L = ["## 1g. 动态沙箱（C5，可选，默认关闭）\n"]
    if not sb or not sb.get("enabled"):
        L.append("- **未启用，默认关闭**。需显式加 --sandbox 才会在 bubblewrap 隔离沙箱里运行目标仓库的安装/导入入口；本报告 C 块的其他结论只来自静态检查。\n")
        return L
    pub = m.get("audience") == "public" or bool(sb.get("public"))
    if not sb.get("supported"):
        L.append("- **无法判断**：本机隔离能力预检未通过，拒绝执行目标代码（fail closed；不做无隔离运行）。\n")
        return L
    if not sb.get("executed"):
        L.append("- **无法判断**：未在沙箱里运行任何入口。" + ("" if pub else _untrusted("；".join(sb.get("notes") or []))) + "\n")
        return L
    L.append(f"- 信号：**{sb.get('signal_level')}**；规则版本 {sb.get('rules_version')}；运行时 {', '.join(sb.get('runtime') or [])}；用时 {sb.get('seconds')} 秒；" + ("有入口超时被强制结束。" if sb.get("timed_out") else "各入口均在时限内结束。"))
    L.append("\n| 入口 | 超时 |\n|---|---|")
    for a in sb.get("actions") or []:
        L.append(f"| {_untrusted((a.get('name') or '').split(' ')[0] if pub else a.get('name'))} | {'是' if a.get('timed_out') else '否'} |")
    ext = [o for o in sb.get("outbound_attempts") or [] if not o.get("local")]
    L.append(f"\n- 外部连接/请求 {len(ext)} 次；外部域名解析 {sum(1 for d in sb.get('dns_attempts') or [] if not d.get('local'))} 次；"
             f"下载执行类命令 {sum(1 for x in sb.get('exec_attempts') or [] if x.get('suspicious'))} 次（命令共 {len(sb.get('exec_attempts') or [])} 次）；"
             f"敏感路径 {len(sb.get('sensitive_fs_attempts') or [])} 次；密钥类环境变量读取 {len(sb.get('env_probe_attempts') or [])} 次。")
    if sb.get("evidence"):
        L.append("- 证据：" + _untrusted("；".join(sb["evidence"]), 4000))
    L.append("- 方法：bubblewrap 命名空间隔离（user/mount/pid/ipc/uts/cgroup/net，无外网）、只读最小系统挂载、清空环境变量（沙箱内没有任何真实密钥）、prlimit 资源限制与超时；"
             "Python 审计钩子 + Node 预加载探针 + 网络工具替身记录行为。")
    L.append("- 局限：只运行 setup.py 元数据查询、顶层导入、npm 生命周期脚本与 main 入口；不安装依赖、无外网（第二阶段载荷取不到）、有时限；"
             "延时/条件触发的行为与原生代码绕过探针的行为可能看不到。未观察到不代表没有；观察到也只说明出现了这些行为，不说明意图。\n")
    return L


def render_popularity(m):
    """1c. 热度曲线与比例（A4.4）与下游 fork/仿冒分类（A3）。只有聚合数字，没有个人信息。"""
    L = ["## 1c. 热度曲线与下游 fork（A4.4 / A3）\n"]
    pop = m.get("popularity")
    if not pop:
        L.append("- **热度曲线：无法判断**（star 时间线不可用）。\n")
    else:
        f = pop["features"]
        L.append(f"- 可见 {f['visible_days']} 天、{f['visible_stars']:,} 个 star{'（时间线被截断）' if f['truncated'] else ''}；突增日占比 {f['spike_share']}（{f['n_spike_days']} 天）；最集中 7 天占比 {f['top7_share']}；"
                 f"fork/star {f['fork_per_star']}；watcher/star {f['watch_per_star']}")
        if pop["indicators"]:
            L.append("- 触发的指示项：" + "；".join(f"{i['id']} {i['text']}" for i in pop["indicators"]))
        L.append(f"- 状态：{ {'normal': '未触发', 'watch': '需关注（1 个指示项）', 'suspicious': '需关注（>= 2 个指示项；本项最高只标需关注）'}[pop['state']] }" + (f"，检测置信度 {pop['confidence']}" if pop["confidence"] else "") +
                 "。**自然爆款（真实的短期大量关注）也会触发突增/集中度指示项**；本方法不看账号，只看曲线和计数，信号不是定论。")
    L.append("- stargazer 账号画像：**无法判断**（2026-12-13 用 fine-grained PAT 实测第三方 stargazer 列表返回 403；classic token/OAuth 未测）。")
    from .card import fork_class_text
    t = fork_class_text(m.get("fork_classes"))
    if t:
        L.append(f"- {t}。")
    imp = m.get("impersonation") or {}
    rows = [r for r in imp.get("rows", []) if r.get("checked")]
    if rows:
        cnt = {}
        for r in rows:
            cnt[r.get("alike_class", "无法判断")] = cnt.get(r.get("alike_class", "无法判断"), 0) + 1
        L.append(f"- 同名/相似候选深查 {len(rows)} 个，名称近似分类：" + "、".join(f"{k} {v}" for k, v in sorted(cnt.items())) + "（元数据判断，不克隆候选；名称相近的合法项目很多）。")
    L.append("")
    return L


def render_profile(m):
    """块 B 画像：许可、开放度、功能与优缺点。公开版（public_view）没有路径/引文，只给聚合与模板化结论。"""
    prof = m.get("profile") or {}
    pub = m.get("audience") == "public"
    L = ["## 1b. 项目画像（块 B）\n"]
    if not prof.get("available"):
        L.append(f"- 本次没有取得仓库文件内容，块 B 只有 API 许可字段可用（{prof.get('reason') or '未采集'}）。\n")
        return L
    lic, bn, oc, cl, cls = prof["license"], prof["binaries"], prof["open_core"], prof["cloud"], prof["classification"]
    L.append(f"**画像分类（规则判定，信号不是定论）**：{cls['class']}——{'；'.join(_u(r, 1000) for r in cls['reasons'])}。\n")
    L.append("### 许可与开放度\n")
    L.append(f"- 许可识别：{'、'.join(lic['primary_ids']) or '无'}（状态 {lic['state']}；SPDX 清单 {lic.get('spdx_list_version')}）；与 API 字段：{ {True: '一致', False: '不一致', None: 'API 未给出明确 SPDX'}[lic.get('api_agrees')] }。")
    for sg in lic["signals"]:
        L.append(f"- 信号：{_u(sg['text'], 2000)}" + (f"（证据：{'、'.join(_u(x) for x in sg['paths'][:3])}）" if sg.get("paths") else ""))
    if not pub:
        for f in lic.get("files_detail", [])[:6]:
            L.append(f"- 许可文件 {_u(f['path'])}：{'专有/保留所有权利' if f['proprietary'] else ('无法识别' if f['custom'] else '、'.join(i[0] for i in f['ids']) or '无法识别')}")
    L.append(f"- 预编译可执行文件（非测试/文档目录）：{bn.get('n_exec_nonbenign', 0)} 个；归档文件 {bn.get('n_archives', 0)} 个；扫描文件 {bn.get('n_files', '?')} 个。" + ("" if pub or not bn.get("examples") else "示例：" + "、".join(_u(e["path"]) for e in bn["examples"][:4])))
    ndir = oc.get("n_dirs", len(oc.get("dirs", [])))
    L.append(f"- open-core 类目录：{ndir} 个" + ("" if pub or not oc.get("dirs") else "（" + "、".join(_u(d["dir"]) for d in oc["dirs"][:4]) + "）") + "。")
    ch = prof.get("closed_hint") or {}
    n_h = len(ch["hits"]) if ch.get("hits") is not None else (ch.get("n_hits") or 0)
    if n_h:
        L.append(f"- **需关注**：README/描述里有 {n_h} 处自述为闭源产品或仅用于反馈/发布的措辞" + ("" if pub else "：" + "；".join(f"{_u(h['src'], 200)} 第 {h['line']} 行“{_u(h['quote'])}”" for h in ch.get("hits", [])[:3])) + "。这类仓库通常不含产品源码，许可证状态不能代表产品本身的开放程度。")
    ra = prof.get("release_assets") or {}
    L.append(f"- release：{ra.get('n_releases', 0)} 个，二进制类资产 {ra.get('n_binary_assets', 0)} 个，校验/签名/SBOM 类文件 {ra.get('n_integrity_assets', 0)} 个；CI 配置：{ {True: '有', False: '未发现', None: '未知'}[ra.get('has_ci_config')] }。")
    ch_ = cl.get("hits") or []
    L.append(f"- 登录/云服务依赖提示：{len(ch_)} 处" + ("" if pub or not ch_ else "：" + "；".join(f"{_u(h['path'])}:{h['line']}“{_u(h['quote'][:60])}”" for h in ch_[:3])) + (f"；自托管/本地运行说明 {len(cl.get('selfhost') or [])} 处" if cl.get("selfhost") else "") + "。")
    L.append("\n### 功能清单（README/清单/CLI 定义的规则抽取，README 声称不等于已实现）\n")
    claims = prof.get("claims") or {}
    for c in claims.get("features", []):
        L.append(f"- {_u(c['text'])}（依据：{c['basis']}" + ("" if pub or not c["evidence"] else "；证据：" + "；".join(_ev_str(e) for e in c["evidence"][:2])) + "）")
    if not claims.get("features"):
        L.append("- 无法判断：没有可抽取的功能描述。")
    for title, key in (("优点（客观可核对项）", "strengths"), ("缺点/风险（客观可核对项）", "weaknesses")):
        L.append(f"\n### {title}\n")
        for c in claims.get(key, []):
            L.append(f"- {_u(c['text'])}（依据：{c['basis']}" + ("" if pub or not c["evidence"] else "；证据：" + "；".join(_ev_str(e) for e in c["evidence"][:2])) + "）")
        if not claims.get(key):
            L.append("- 未触发任何规则。")
    und = claims.get("undetermined") or []
    if und:
        L.append("\n### 无法判断\n")
        for u in und:
            L.append(f"- {_u(u if isinstance(u, str) else u.get('text') or u)}")
    v = prof["verification"]
    L.append(f"\n> 证据指针有效 {v['supported']}/{v['n']}（只验证指针有效：文件存在、行内容匹配、计数一致；不代表语义正确）。规则与阈值已冻结（见 eval/records/profile_class__*.md）；没有使用 LLM。\n")
    return L


def render(m, signals, chart_files, card=None):
    """渲染前先对指标与信号做 deep_strip（清洗控制/ANSI/零宽/双向字符，不转义）；仓库来源的文字在各渲染点再用 _u 转义。"""
    m, signals = deep_strip(m), deep_strip(signals)
    sel = selected_blocks(m)
    if "A" not in sel:
        return _render_partial(m, signals, card, sel)
    s, f, facc, imp, h = m["stars"], m["forks"], m["fork_accounts"], m["impersonation"], m["health"]
    meta = m["meta"]
    L = []
    A = L.append
    A(f"# 开源项目尽调报告：{_u(m['repo'], 200)}\n")
    A(f"> 生成时间：{m['generated_at'][:16].replace('T', ' ')}（{_tzl(m)}）｜工具：{TOOL_LABEL}｜数据源：GitHub 官方 REST API、OSV.dev、OpenSSF Scorecard API（数据 CDLA-Permissive-2.0，https://cdla.dev/permissive-2-0/）、deps.dev API（CC-BY-4.0，https://creativecommons.org/licenses/by/4.0/）；漏洞公告保留上游许可（如 GitHub Advisory Database，CC-BY-4.0），署名见 THIRD_PARTY_NOTICES.md；本工具与上述数据源无官方关联")
    A(f"> 认证方式：{'单一 token' if m['api']['authed'] else '未认证（60 次/小时）'}｜采样档位：{m['plan_name']}｜对照基线：{m.get('baseline_repo') or '无'}\n")
    if m.get("audience") == "public":
        A("> **公开版**：项目名、候选仓库名与项目描述已假名化；star/fork 数量与创建日期仍保留，熟悉该领域的人可能据此推断项目，对外使用前请自行评估。\n")
    else:
        A("> **内部报告**：含真实项目名，仅供内部使用；需要对外分享请加 --public 重新生成（项目名与候选仓库名将被假名化）。\n")
    if len(sel) < 4:
        A(_scope_line(sel))
    if card is not None:
        A(render_card(card))
    A("## 0. 结论摘要（统计信号，不是定性；star/fork 热度类信号在体检卡上最高只标「需关注」）\n")
    if signals:
        A("| # | 信号 | 检测置信度 | 证据 |\n|---|---|---|---|")
        for i, x in enumerate(signals, 1):
            A(f"| {i} | {x['title']} | {x['conf']} | {x['evidence']} |")
    else:
        A("在本次采样覆盖范围内，未触发任何信号阈值。这不代表不存在异常（见第 6 节局限）。")
    A("\n### 数据完整度与「无法判断」项\n")
    sa_name, sa_text = star_access_text(m)
    A("| 数据块 | 状态 | 说明 |\n|---|---|---|")
    shh = m.get("star_history") or {}
    A(f"| star 时间线（/stargazers/history） | {'可用' if shh.get('available') else '不可用'} | " + (
        f"{shh.get('weeks')} 周、精确到日；{'已追溯到创建当周' if shh.get('reaches_creation') else '未追溯到创建（截断或数据缺失）'}" if shh.get("available")
        else f"HTTP {shh.get('status')} {shh.get('message') or ''}") + " |")
    A(f"| stargazer 账号画像（注册年龄/零活动/批量注册簇） | **无法判断**（不做） | {sa_name}：{sa_text} |")
    A(f"| fork 时间线与 forker 账号画像 | {'可用（抽样）' if facc.get('n_profiles') else '**无法判断**'} | " + (f"抽样 {facc.get('n_profiles')} 个账号" if facc.get("n_profiles") else "未取得 fork 账号样本（预算/限流/无 fork）") + " |")
    for n_ in m.get("notes", []):
        A(f"| 其他未完成项 | 部分 | {n_} |")
    A("\n各信号的方法和注意事项见第 5 节。置信度 = 低/中/高，受样本量上限约束（n<20 最高「低」，n<100 最高「中」）。\n")
    A("## 1. 基本信息\n")
    A("| 项 | 值 |\n|---|---|")
    for k, lab in (("created_at", "创建时间(UTC)"), ("pushed_at", "最近推送(UTC)"), ("stargazers_count", "star"), ("forks_count", "fork"),
                   ("subscribers_count", "watch"), ("open_issues_count", "open issue+PR"), ("license", "许可证"), ("archived", "已归档"), ("language", "主语言")):
        A(f"| {lab} | {_fmt(meta.get(k))} |")
    A(f"| 描述 | {'（公开版已省略）' if m.get('audience') == 'public' else _u(meta.get('description') or '', 200)} |\n")
    if "B" in sel:
        L.extend(render_profile(m))
    L.extend(render_popularity(m))
    L.extend(render_originality(m))
    if "C" in sel:
        L.extend(render_deps(m))
        L.extend(render_security(m))
        L.extend(render_sandbox(m))
    A("## 2. star / fork 增长曲线与突增\n")
    sh = m.get("star_history") or {}
    if sh.get("available"):
        A(f"- **star 时间线（/stargazers/history 周聚合，公开端点，逐日精确、无插值）**：读取 {sh['pages_fetched']} 页共 {sh['weeks']} 周；读到的最早一周起点 {sh['oldest_week_start']}，首个有 star 的日期 {sh['first_nonzero_day']}（仓库创建日 {sh['created_day']}），" +
          ("已追溯到创建当周。" if sh["reaches_creation"] else "**未追溯到创建当周（被调用上限截断或数据缺失）**。") +
          f" 周聚合合计 {sh['sum_history']:,}，/stargazers/count 为 {_fmt(sh['count_endpoint'])}，仓库元数据 stargazers_count 为 {sh['meta_stars']:,}（差 {_fmt(sh['diff_vs_count'])}，{_fmt(sh['diff_ratio'], True)}；取消 star 等会造成小幅差异）。")
        A(f"- 全生命周期平均 {sh['lifetime_avg_per_day']} star/天；单周最高 {sh['max_week']:,}，周中位数 {sh['median_week']}。单日最高：" + "；".join(f"{x['date']} {x['stars']:,}（{_fmt(x['share'], True)}）" for x in sh["top_days"][:3]) + "。")
        if sh.get("spikes"):
            A(f"- 突增日（逐日精确值，共 {len(sh['spikes'])} 天，按当日 star 数列前 10）：" + "；".join(f"{x['date']}（{x['value']:.0f}/天，14 日中位 {x['median']}，z={x['z']}）" for x in sorted(sh["spikes"], key=lambda x: -x["value"])[:10]))
        else:
            A("- 突增日：未检出（滚动中位数 + MAD 稳健 z ≥ 3.5 且 ≥ 3 倍中位数）。")
    else:
        A(f"- **star 时间线不可用**：/stargazers/history 返回 HTTP {sh.get('status')}「{sh.get('message') or '无'}」。")
    if not s["pages_fetched"]:
        A(f"- stargazer 列表（含 starred_at，用于账号级抽样）：**{star_access_text(m)[0]}**。{star_access_text(m)[1]} 因此第 3 节 stargazer 账号画像为「无法判断」；以 fork 时间序列与 forker 抽样作为补充。")
    if s['pages_fetched']:
        A(f"- 覆盖：stargazer 列表共约 {s['total_pages']:,} 页，REST 分页上限下可访问 {s['accessible_pages']:,} 页（≈前 {s['accessible_star_events']:,} 个 star，{'全部可见' if s['full_list_accessible'] else '**仅占总量 ' + format(s['accessible_star_events'] / max(1, s['total_stars']) * 100, '.1f') + '%，更晚的 star 无法经未认证 REST 读取**'}）。")
        A(f"- 实际抓取 {len(s['pages_fetched'])} 页（页码 {', '.join(map(str, s['pages_fetched']))}），共 {s['sampled_star_events']:,} 个 star 事件；首个 star {s['first_star']}，已采样最晚 {s['last_sampled_star']}（{_tzl(m)}）。")
        A(f"- 全生命周期平均 {s['lifetime_avg_per_day']} star/天" + (f"；可见区间平均 {s['visible_avg_per_day']}/天，不可见区间平均 {s['invisible_avg_per_day']}/天。" if s.get('visible_avg_per_day') else "。"))
        if s.get("spikes"):
            A("- 突增日（估算）：" + "；".join(f"{x['date']}（{x['value']}/天，z={x['z']}）" for x in s["spikes"][:10]))
        else:
            A("- 突增日：未检出（或日序列不足 10 天）。")
        A("\n采样页时间集中度（每页约 100 个连续 star）：\n")
        A(f"| 页 | 起({_tzl(m)}) | 止 | star/小时 | 间隔 CV | 同秒占比 | 突增窗口加采 |\n|---|---|---|---|---|---|---|")
        for p in s["page_stats"]:
            A(f"| {p['page']} | {p['start']} | {p['end']} | {p['stars_per_hour']} | {p['gap_cv']} | {p['same_second_ratio']} | {'是' if p['spike_window_sample'] else ''} |")
    ft = m.get("fork_timeline") or {}
    if ft.get("pages_fetched"):
        A(f"\n**fork 时间序列**：fork 列表约 {ft['total_pages']:,} 页（按 created_at 正序可访问 {m['forks'].get('accessible_pages_oldest') or '—'} 页，另取倒序最新页）。抓取 {len(ft['pages_fetched'])} 页（虚拟页码 {', '.join(str(x) for x in ft['pages_fetched'])}），{ft['sampled_star_events']:,} 个 fork 事件；最早 {ft['first_star']}，最晚 {ft['last_sampled_star']}（{_tzl(m)}）。未抓取区间为线性插值。全生命周期平均 {ft['lifetime_avg_per_day']} fork/天。")
        if ft.get("spikes"):
            A("- fork 突增日（只在实测日上检测）：" + "；".join(f"{x['date']}（{x['value']}/天，z={x['z']}）" for x in ft["spikes"][:10]))
        else:
            A(f"- fork 突增日：未检出（实测日 {ft.get('observed_days', 0)} 天；少于 10 天不检测）。")
        if ft.get("segments"):
            A(f"\n分段平均速率（相邻采样页之间）：\n\n| 起({_tzl(m)}) | 止 | 区间事件数 | 平均/天 |\n|---|---|---|---|")
            for g in ft["segments"]:
                A(f"| {g['from']} | {g['to']} | {g['events']:,} | {g['per_day']} |")
        A(f"\n| 虚拟页 | 起({_tzl(m)}) | 止 | fork/小时 | 间隔 CV | 同秒占比 |\n|---|---|---|---|---|---|")
        for p in ft["page_stats"]:
            A(f"| {p['page']} | {p['start']} | {p['end']} | {p['stars_per_hour']} | {p['gap_cv']} | {p['same_second_ratio']} |")
    A(f"\nfork：总数 {_fmt(f['total_forks'])}，抽样 {f['sampled_forks']} 个（最早页 + 最新页）；fork/star = {f['fork_star_ratio']}" +
      (f"（高星前 100 仓库中位数 {m['baseline_fork_star_median']}）" if m.get('baseline_fork_star_median') else "") +
      f"；最新一页 fork 速率 {f['recent_forks_per_hour']}/小时（窗口 {f['recent_window']}）；创建后未再推送的 fork 占 {_fmt(f['never_pushed_ratio'], True)}。\n")
    for c in chart_files:
        A(f"![{c}](charts/{c})")
    A("\n## 3. 账号抽样（聚合、假名化）\n")
    bf = (m.get("baseline") or {}).get("fork_accounts") or {}
    cols = [("forker 抽样", facc, not facc.get("n_profiles"))]
    # 对照列：只有对照仓库在该维度有账号样本时才显示（无数据则隐藏，避免把“无数据”显示成 0）
    hidden = []
    for lab, b in ((f"对照 {m.get('baseline_repo')} forker", bf),):
        if m.get("baseline") and b.get("n_profiles"):
            cols.append((lab, b, False))
        elif m.get("baseline"):
            hidden.append(lab)
    A("| 指标 | " + " | ".join(c[0] for c in cols) + " |")
    A("|---|" + "---|" * len(cols))
    for k, lab, pct in (("n_profiles", "有效样本数", False), ("n_missing_or_deleted", "已删除/不可读", False),
                        ("median_age_days", "star/fork 时账号年龄中位数(天)", False), ("share_age_lt_7d", "注册 <7 天", True),
                        ("share_age_lt_30d", "注册 <30 天", True), ("share_zero_activity", "零活动", True),
                        ("share_empty_profile", "资料全空", True), ("share_new_and_zero", "新号且零活动", True),
                        ("est_n", "id 推算样本数", False), ("est_share_age_lt_30d", "id 推算注册 <30 天", True)):
        A(f"| {lab} | " + " | ".join(("无法判断" if na else _fmt(d.get(k), pct)) for _n, d, na in cols) + " |")
    A(f"\n> stargazer 账号：**无法判断**（本工具不做 stargazer 账号画像）——{star_access_text(m)[0]}。{star_access_text(m)[1]}")
    for lab in hidden:
        A(f"\n> 已隐藏列「{lab}」：对照仓库在该维度没有账号样本，不做比较。")
    A("\n批量注册簇（star）：无法判断（不做 stargazer 账号画像）。")
    A("\n## 4. 仿冒 / 投毒仓库排查\n")
    A(f"- 搜索命中候选 {imp['n_search_matches']} 个（名称相似度 ≥0.6 或描述 Jaccard ≥0.3），深查前 {imp['n_checked']} 个；候选只以 repo_id 与假名 owner 展示，可用 GET /repositories/{{id}} 复核。")
    te = m["target_exec"]
    A(f"- 目标仓库自身：最近 {te['n_releases_seen']} 个 release 中含可执行/压缩包类资产 {te['exec_like_assets']} 个 {te['exts'] or ''}。")
    if imp["rows"]:
        A("\n| repo_id | 假名 owner/名称 | star | 创建 | 名称相似 | 描述相似 | README Jaccard | 可执行(release/根目录) | 信号置信度 |\n|---|---|---|---|---|---|---|---|---|")
        for r in imp["rows"]:
            if not r.get("checked"):
                A(f"| {r['id']} | {_u(r['name'], 200)} | {r.get('stargazers_count')} | — | {r['name_sim']} | {r['desc_sim']} | 未深查（预算） | — | — |")
                continue
            A(f"| {r['repo_id']} | {_u(r['owner_pid'], 100)}/{_u(r['name'], 200)} | {r['stars']} | {r['created_at']} | {r['name_sim']} | {r['desc_sim']} | {_fmt(r['readme_jaccard'])} | {r['exe_release_assets']}/{r['exe_root_files']} {r['exe_ext_seen'] or ''} | {r['signal_conf'] or '未触发'} |")
    if "D" in sel:
        L.extend(_render_block_d(m, h))
    else:
        A("\n## 5. 维护健康度（块 D）\n")
        A(f"> {LIGHT[SKIPPED]} 已跳过：本次 --blocks 未选择块 D。")
    _render_signal_methods(L, signals)
    L.extend(_render_tail(m))
    return "\n".join(L) + "\n"


def _render_block_d(m, h):
    L = []
    A = L.append
    A("\n## 5. 维护健康度（块 D）\n")
    for ln in activity_md(m.get("activity")):
        A(ln)
    A("\n### GitHub API 原始指标\n")
    A("| 指标 | 值 |\n|---|---|")
    for k, lab in (("commits_last_4w", "近 4 周提交"), ("commits_last_12w", "近 12 周提交"), ("commits_last_52w", "近 52 周提交"),
                   ("active_weeks_52", "52 周中有提交的周数"), ("commits_count_default_branch", "默认分支总提交数"),
                   ("contributors_count", "贡献者数（含匿名）"), ("releases_seen", "release 数（最多读 30）"),
                   ("latest_release", "最新 release"), ("recent_issues_n", "最近 issue 样本"), ("recent_issues_window", "样本时间窗"),
                   ("recent_issues_closed_ratio", "其中已关闭"), ("recent_issues_median_days_to_close", "关闭中位天数"),
                   ("recent_issues_with_comments_ratio", "有回复的 issue 占比"), ("recent_closed_prs_n", "最近已关闭 PR 样本"),
                   ("recent_closed_prs_merged_ratio", "其中合并占比"), ("recent_merged_median_days", "合并中位天数"),
                   ("search_open_issues", "open issue（search 计数）"), ("search_open_prs", "open PR（search 计数）"),
                   ("scorecard_score", "OpenSSF Scorecard 总分"), ("scorecard_date", "Scorecard 日期"), ("scorecard_status", "api.securityscorecards.dev 状态"), ("scorecard_source", "Scorecard 来源"),
                   ("depsdev_linked_packages", "deps.dev 关联包")):
        if k in h:
            A(f"| {lab} | {_fmt(h[k])} |")
    if h.get("scorecard_checks"):
        A("\nScorecard 分项：" + "，".join(f"{_u(n, 100)} {_u(sc, 20)}" for n, sc in h["scorecard_checks"]))
    return L


def _render_signal_methods(L, signals):
    A = L.append
    A("\n### 可疑信号的方法与注意事项\n")
    for i, x in enumerate(signals, 1):
        A(f"{i}. **{x['title']}**（置信度：{x['conf']}）\n   - 证据：{x['evidence']}\n   - 方法：{x['method']}\n   - 注意：{x['caveat']}")


def _render_tail(m):
    L = []
    A = L.append
    A("\n## 6. 覆盖范围、API 用量与局限\n")
    api = m["api"]
    u = api.get("usage") or {}
    stt = api["stats"]
    A(f"- 本次请求（按响应头记账，含 304）：GitHub core {stt['core_calls']} 次（其中 304 条件请求 {stt['not_modified_304']} 次），search {stt['search_calls']} 次，缓存命中 {stt['cache_hits']} 次，限流等待 {stt['rate_limit_waits']} 次；外部（Scorecard/deps.dev）{stt['external_calls']} 次。")
    rl = (u.get("rate_limit_endpoint") or {}).get("core")
    if rl and rl.get("delta") is not None:
        gap = u.get("core_unaccounted")
        A(f"- /rate_limit（不计入配额）core used：运行开始 {rl['used_start']} → 结束 {rl['used_end']}，本次增量 {rl['delta']}；本次非 304 core 请求 {u.get('core_non304_requests')} 次，二者相差 {gap}。" +
          ("两种口径一致。" if gap == 0 else "差额来自 GitHub 对 /user/{id}、/repos/{o}/{r} 响应使用另一条计数序列（响应头 used 递增，但 /rate_limit 不增；2026-12-13 实测）。两种口径并列给出；等待判断取最紧的一条。") +
          f" 缓存命中 {stt['cache_hits']} 次不产生请求（其计费发生在更早的运行）。")
    else:
        A("- /rate_limit 前后快照未落在同一窗口，无法给出增量（见 metrics.json 的 api.usage）。")
    A(f"- 端点分布（本次，含 304）：{json.dumps(api['endpoints'], ensure_ascii=False)}")
    if u.get("quota_anomalies"):
        A("- **配额头矛盾**：" + "；".join(u["quota_anomalies"]))
    for e in u.get("errors_seen", [])[:8]:
        A(f"- 非 200 响应：{e[0]} → HTTP {e[1]}「{e[2] or '无信息'}」")
    for n_ in m.get("notes", []):
        A(f"- 未完成：{n_}")
    A("- 方法依据：CMU StarScout（arXiv:2412.13459）的 low-activity 与 lockstep 两类签名及“月度假星 >50 且占比 >50%、总体 >10%”后处理思想；本工具只能用 API 做单仓库近似，**没有** StarScout 依赖的全量 GH Archive 事件数据和跨仓库 CopyCatch 聚类。")
    A("- stargazer 列表需认证且对第三方公开仓库不开放（见第 0 节「数据完整度」）；star 时间线改用公开的 /stargazers/history 周聚合（精确到日，但不含账号信息）。fork 列表同样受 400 页上限，用正序抽页 + 倒序最新页覆盖两端，中间插值。默认头像无法通过 API 字段可靠判断，未纳入。账号资料为当前值，不是 star 当时的值。")
    A("\n## 7. 免责声明\n")
    A("本报告基于公开 API 数据的自动化抽样统计，所列内容均为「可疑信号」，附证据、方法与置信度，**不构成对任何项目或个人“刷星”“恶意”“仿冒”的认定**，也不是法律意见。抽样存在误差，正常的爆发式传播、上热榜、媒体报道同样会产生类似信号。报告不包含个人用户名、邮箱或个人账号名单，账号仅以加盐哈希假名聚合呈现。如需对外引用，须先人工复核证据并给被提及方回应机会。")
    return L


def _scope_line(sel):
    skipped = [b for b in BLOCKS if b not in sel]
    return (f"> **检查范围（--blocks）**：本次只运行块 {','.join(sel)}；块 {','.join(skipped)} 已跳过（未采集、未计算）。"
            "已跳过不是「无法判断」，也不代表正常。\n")


def _render_partial(m, signals, card, sel):
    """未选择块 A 时的精简报告：只渲染所选块的章节（块 A 的增长曲线、账号抽样、仿冒排查都不出现）。"""
    meta, h = m.get("meta") or {}, m.get("health") or {}
    L = []
    A = L.append
    A(f"# 开源项目尽调报告：{_u(m['repo'], 200)}\n")
    A(f"> 生成时间：{m['generated_at'][:16].replace('T', ' ')}（{_tzl(m)}）｜工具：{TOOL_LABEL}｜数据源：GitHub 官方 REST API、OSV.dev、OpenSSF Scorecard API（数据 CDLA-Permissive-2.0，https://cdla.dev/permissive-2-0/）、deps.dev API（CC-BY-4.0，https://creativecommons.org/licenses/by/4.0/）；漏洞公告保留上游许可（如 GitHub Advisory Database，CC-BY-4.0），署名见 THIRD_PARTY_NOTICES.md；本工具与上述数据源无官方关联")
    A(f"> 认证方式：{'单一 token' if (m.get('api') or {}).get('authed') else '未认证（60 次/小时）'}｜采样档位：{m.get('plan_name')}\n")
    if m.get("audience") == "public":
        A("> **公开版**：项目名、候选仓库名与项目描述已假名化；star/fork 数量与创建日期仍保留，熟悉该领域的人可能据此推断项目，对外使用前请自行评估。\n")
    else:
        A("> **内部报告**：含真实项目名，仅供内部使用；需要对外分享请加 --public 重新生成（项目名与候选仓库名将被假名化）。\n")
    A(_scope_line(sel))
    if card is not None:
        A(render_card(card))
    A("## 0. 结论摘要（统计信号，不是定性）\n")
    A("现有的统计类信号都来自块 A（本次未选择）；所选块的结论见上方体检卡。\n")
    for n_ in m.get("notes", []):
        A(f"- 未完成：{n_}")
    A("\n## 1. 基本信息\n")
    A("| 项 | 值 |\n|---|---|")
    for k, lab in (("created_at", "创建时间(UTC)"), ("pushed_at", "最近推送(UTC)"), ("stargazers_count", "star"), ("forks_count", "fork"),
                   ("license", "许可证"), ("archived", "已归档"), ("language", "主语言")):
        A(f"| {lab} | {_fmt(meta.get(k))} |")
    A(f"| 描述 | {'（公开版已省略）' if m.get('audience') == 'public' else _u(meta.get('description') or '', 200)} |\n")
    if "B" in sel:
        L.extend(render_profile(m))
    if "C" in sel:
        L.extend(render_deps(m))
        L.extend(render_security(m))
        L.extend(render_sandbox(m))
    if "D" in sel:
        L.extend(_render_block_d(m, h))
    _render_signal_methods(L, signals)
    L.extend(_render_tail(m))
    return "\n".join(L) + "\n"
