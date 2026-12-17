"""体检卡：四个块（A 身份确认 / B 项目画像 / C 安全与隐私 / D 活跃与维护）× 四种状态 × 证据等级。

规则（由数据类的校验强制，违反即抛 ValueError，测试覆盖）：
- 四种状态：正常 / 需关注 / 可疑信号（必须附证据、方法、置信度低/中/高）/ 无法判断（必须写原因，且证据等级只能是 E4）；
- 证据等级：E1 直接事实（API 返回/文件存在）；E2 统计推断；E3 启发式相似；E4 无法获取；
- 「未发现」永远不写成「不存在」；结论文字不得含定论措辞（见 FORBIDDEN）；
- 尚未实现的检查项也必须出现在卡上，状态为「无法判断」并注明计划阶段，避免读者误以为“没列出来 = 没问题”。
"""
from dataclasses import asdict, dataclass

from .activity import STATUS_TEXT as ACT_STATUS_TEXT
from .sandbox import sanitize_text
from .sanitize import render_untrusted

NORMAL, WATCH, SUSPICIOUS, UNKNOWN = "正常", "需关注", "可疑信号", "无法判断"
STATES = (NORMAL, WATCH, SUSPICIOUS, UNKNOWN)
LEVELS = {"E1": "直接事实（API 返回/文件存在）", "E2": "统计推断", "E3": "启发式相似", "E4": "无法获取"}
CONF = ("低", "中", "高")
BLOCKS = {"A": "身份确认", "B": "项目画像", "C": "安全与隐私", "D": "活跃与维护"}
SKIPPED = "已跳过"  # 块级状态（inspect --blocks 未选择的块）；不是检查项状态，不能用于 Item
LIGHT = {SUSPICIOUS: "🔴", WATCH: "🟡", NORMAL: "🟢", UNKNOWN: "⚪", SKIPPED: "⏭"}
# 定论性措辞：证据/原因/结论文字里不得出现（可疑信号用“相似性证据”“未发现已知模式”等）
FORBIDDEN = ("抄袭了", "刷星了", "确认刷星", "是恶意", "确认恶意", "无遥测", "绝对安全", "一定是", "实锤", "不存在", "没有问题")

# 完整检查项目录：(id, 块, 标题, 要回答的问题, 计划阶段)。未实现的项会以「无法判断」出现在体检卡里。
CATALOG = [
    ("A1", "A", "原创性：是否有更早的上游", "是否存在更早的上游/是否由拷贝、改名、重新上传而来？", "P4b"),
    ("A2", "A", "相似与竞品项目", "有哪些功能相近的项目，差异在哪？", "P4b"),
    ("A3", "A", "仿冒/投毒候选与下游 fork", "是否存在同名/相似仓库，其 release 或文件是否可疑？", "已实现（P4a：名称近似分类 + 元数据 + 搜索 API；不克隆候选）"),
    ("A4.1", "A", "star 时间线与突增", "star 增长曲线是否出现异常突增？", "已实现"),
    ("A4.2", "A", "stargazer 账号画像", "点 star 的账号是否集中为新号/零活动/批量注册？", "不做（2026-12-13 用 fine-grained PAT 实测第三方 stargazer 列表返回 403；classic token/OAuth 未测）"),
    ("A4.3", "A", "fork 时间线与 forker 画像", "fork 的增长与账号是否异常？", "已实现（抽样）"),
    ("A4.4", "A", "热度曲线与比例（时间线 + 比例）", "star 曲线是否异常集中，fork/watcher 与 star 的比例是否失衡？", "已实现（信号不是定论，自然爆款会误报；最高只标需关注）"),
    ("B1", "B", "它是什么，是否真开源", "许可证是什么，是否为真正的开源许可？", "已实现（P3：许可文件/清单/文件头 + API 字段）"),
    ("B1.2", "B", "闭源/预编译二进制与 open-core", "仓库里是否有预编译二进制、open-core 分区，或自述为闭源产品/仅反馈仓库？", "已实现（P3）"),
    ("B1.3", "B", "登录/云服务依赖提示", "使用它是否需要注册账号、API Key 或依赖作者托管的云服务？", "已实现（P3：静态读 README/示例配置）"),
    ("B2", "B", "功能清单与优缺点", "它能做什么，有哪些客观优缺点？", "已实现（P3：规则抽取，每条带证据指针）"),
    ("C1", "C", "依赖漏洞", "依赖中是否有已知漏洞？", "已实现（P5a：锁定版本 → OSV 公告；不判断可达性）"),
    ("C2", "C", "代码/安装脚本/release 资产中的已知风险写法", "代码、安装脚本、release 资产里是否出现已知的高风险写法（如下载后直接执行、解码后执行）？", "已实现（P5b：静态规则；评估中高置信规则在正常仓库上误报很多，最高只给需关注）"),
    ("C3", "C", "隐藏遥测与数据外传", "是否存在未声明的遥测或外联？", "已实现（P5b：静态 SDK/域名/开关/文档对照）"),
    ("C4", "C", "隐私：数据存放与隐私声明", "数据存放位置与隐私声明是否与行为一致？", "已实现（P5b：隐私声明存在性 + 存储去向线索；仅客户端代码）"),
    ("C5", "C", "动态沙箱（隔离执行观察）", "在隔离环境里运行安装/导入入口时，是否尝试外连、下载执行或读取凭据？", "已实现（P6：可选，默认关闭；需显式 --sandbox）"),
    ("D1", "D", "提交与发布活跃度", "项目最近是否仍在持续提交和发布？", "已实现（P2：git log + API）"),
    ("D2", "D", "issue/PR 响应时长", "维护者对 issue/PR 的响应与关闭速度如何？", "已实现（P2：抽样，小样本给区间）"),
    ("D3", "D", "维护者集中度（bus factor）", "维护是否过度依赖少数人，近期活跃作者是否在减少？", "已实现（P2）"),
    ("D4", "D", "停更/弃坑状态", "仓库是否已归档或长期没有人类提交？", "已实现（P2）"),
    ("D5", "D", "健康评分（本工具公式）", "按公开公式给出的维护健康分是多少？", "已实现（P2；公式与权重公开）"),
    ("D6", "D", "OpenSSF Scorecard（并列，不混算）", "公开的供应链安全实践评分是多少？", "已实现"),
]
_CAT = {c[0]: c for c in CATALOG}


@dataclass
class Item:
    id: str
    block: str
    title: str
    state: str
    level: str
    evidence: str | None = None
    method: str | None = None
    confidence: str | None = None   # 仅「可疑信号」
    reason: str | None = None       # 仅「无法判断」
    planned: str | None = None      # 未实现时的计划阶段

    def __post_init__(self):
        if self.state not in STATES:
            raise ValueError(f"{self.id}: 非法状态 {self.state}")
        if self.level not in LEVELS:
            raise ValueError(f"{self.id}: 非法证据等级 {self.level}")
        if self.block not in BLOCKS:
            raise ValueError(f"{self.id}: 非法块 {self.block}")
        if self.state == UNKNOWN:
            if not (self.reason and self.reason.strip()):
                raise ValueError(f"{self.id}: 「无法判断」必须写原因")
            if self.level != "E4":
                raise ValueError(f"{self.id}: 「无法判断」的证据等级只能是 E4")
        else:
            if self.level == "E4":
                raise ValueError(f"{self.id}: E4 只能用于「无法判断」")
            if not (self.evidence and self.evidence.strip()):
                raise ValueError(f"{self.id}: 「{self.state}」必须附证据")
        if self.state == SUSPICIOUS:
            if self.confidence not in CONF:
                raise ValueError(f"{self.id}: 「可疑信号」必须给置信度（低/中/高）")
            if not self.method:
                raise ValueError(f"{self.id}: 「可疑信号」必须写方法")
        elif self.confidence is not None:
            raise ValueError(f"{self.id}: 只有「可疑信号」才有置信度")
        for field in (self.evidence, self.reason):
            for w in FORBIDDEN:
                if field and w in field:
                    raise ValueError(f"{self.id}: 文字含定论措辞「{w}」")

    @property
    def implemented(self):
        return self.planned is None


def unknown(item_id, reason, planned=None):
    _, blk, title, _q, _ph = _CAT[item_id]
    return Item(item_id, blk, title, UNKNOWN, "E4", reason=reason, planned=planned)


def not_implemented(item_id):
    ph = _CAT[item_id][4]
    return unknown(item_id, f"本版本尚未实现该检查（计划：{ph}）", planned=ph)


def selected_blocks(m):
    """metrics 里记录的本次检查范围（inspect --blocks）；旧版 metrics 没有该字段时视为全部块。"""
    sel = (m or {}).get("blocks")
    return tuple(b for b in BLOCKS if b in sel) if sel else tuple(BLOCKS)


@dataclass
class Card:
    items: list
    skipped: tuple = ()

    def block_items(self, b):
        order = {c[0]: n for n, c in enumerate(CATALOG)}
        return sorted((i for i in self.items if i.block == b), key=lambda i: order.get(i.id, 999))

    def summary(self, b):
        if b in self.skipped:
            return {"state": SKIPPED, "checked": 0, "unknown": 0, "not_implemented": 0, "top_confidence": None, "skipped": True}
        its = self.block_items(b)
        checked = [i for i in its if i.state != UNKNOWN]
        unk = [i for i in its if i.state == UNKNOWN]
        if any(i.state == SUSPICIOUS for i in its):
            state = SUSPICIOUS
        elif any(i.state == WATCH for i in its):
            state = WATCH
        elif checked:
            state = NORMAL
        else:
            state = UNKNOWN
        confs = [i.confidence for i in its if i.state == SUSPICIOUS]
        top = max(confs, key=CONF.index) if confs else None
        return {"state": state, "checked": len(checked), "unknown": len(unk), "not_implemented": sum(1 for i in unk if i.planned),
                "top_confidence": top, "skipped": False}

    def to_dict(self):
        return {"blocks": {b: self.summary(b) for b in BLOCKS}, "items": [asdict(i) for i in self.items], "skipped_blocks": list(self.skipped)}


# ---------- 文案：stargazer 列表端点状态（401 与 403 必须区分） ----------
def star_access_text(m):
    """返回 (状态名, 说明)。"""
    a = m.get("star_access") or {}
    st_ = a.get("state")
    msg = a.get("message")
    if st_ == "ok":
        return "ok", "stargazer 列表可读（含 starred_at）。"
    if st_ == "policy_blocked":
        return "未请求（第三方仓库实测 403）", ("第三方仓库的 stargazer 账号列表在 2026-12-13 用 fine-grained PAT 实测对非协作者返回 HTTP 403（classic token/OAuth 未测），本工具不请求，也不做 stargazer 账号画像。"
                                                   "热度曲线只用 /stargazers/history 曲线与 star/fork/watcher 计数（见 A4.4）。")
    if st_ == "unauthenticated":
        return "未认证（401）", ("本次未认证运行：stargazer 列表（含 starred_at）端点对未认证请求返回 HTTP 401（2026-12-13 实测，本次未再请求）。"
                              "配置 GITHUB_TOKEN 后：仅当 token 对应身份是该仓库的协作者/管理员才可读取；对第三方公开仓库会得到 HTTP 403（见 403 情形），因此“配置 token 重跑”并不能补齐第三方仓库的 stargazer 账号数据。")
    if st_ == "restricted":
        return "已认证但无权（403）", (f"已携带 token 请求，GitHub 返回 HTTP 403：「{msg or '无详细信息'}」。"
                                  "这表示 token 有效但该身份无权读取此仓库的 stargazer 列表（2026-12-13 用 fine-grained PAT 实测：第三方公开仓库的 REST 与 GraphQL stargazers 均被拒；classic token 未测，不作结论）。"
                                  "换更多权限或重跑不会改变结果，除非使用该仓库协作者/管理员身份。")
    if st_ == "token_invalid":
        return "token 无效（401）", f"已携带 token 但 GitHub 返回 HTTP 401：「{msg or '无详细信息'}」，请检查 token 是否有效/过期。"
    if st_ == "error":
        return f"请求失败（HTTP {a.get('status')}）", f"stargazer 列表请求返回 HTTP {a.get('status')}：「{msg or '无详细信息'}」。"
    return "未取得", "stargazer 列表因调用预算/限流等原因未取得。"


def _build_a1(m):
    o = m.get("originality")
    if not o or not o.get("available"):
        return unknown("A1", (o or {}).get("reason") or "未做原创性检查（缺少克隆数据）")
    rows, flags = o.get("rows") or [], o.get("history_flags") or []
    hist = o.get("history") or {}
    hit = [r for r in rows if r["similar"] and not r["is_parent"]]
    par = [r for r in rows if r["similar"] and r["is_parent"]]
    cov = (f"覆盖范围：与 A3 名称/描述相似候选中创建时间更早的 {o.get('cands_older', 0)} 个中的 {o.get('n_compared', 0)} 个做了代码指纹比较"
           f"（{o.get('n_unavailable', 0)} 个无法克隆/过大）；不含搜索看不到的上游、也不含已被删除的仓库")
    if hit:
        r = hit[0]
        mx = max(r["contain_ab"], r["contain_ba"])
        lic = f"；候选许可证 {r['license'] or '未声明'}，本仓库许可证 {(m.get('meta') or {}).get('license') or '未声明'}（许可证允许的合法 fork/引入也会高度相似，需对照许可与致谢）"
        return Item("A1", "A", _CAT["A1"][2], SUSPICIOUS, "E3", evidence=f"{len(hit)} 个更早的候选与本仓库代码指纹高度重合：最高包含度 {mx:.0%}、共享指纹 {r['shared']}；候选创建早 {r['days_earlier']} 天" + lic + "；" + cov,
                    method="winnowing 代码指纹（去注释/标识符归一化，k=16）的包含度；只比较创建时间更早的候选；相似性证据不等于抄袭", confidence="中" if mx >= 0.8 else "低")
    if flags and not hist.get("squashed"):
        return Item("A1", "A", _CAT["A1"][2], WATCH, "E2", evidence="；".join(flags) + "（只说明历史有此特征，不说明动机）；" + cov)
    if hist.get("squashed"):
        return unknown("A1", "历史被压缩（提交数极少），无法凭提交历史判断先后；" + cov)
    ev = "未发现更早来源；" + cov
    if par:
        ev = "与 fork 父仓库相似属预期（合法 fork，请对照许可与致谢）；" + ev
    return Item("A1", "A", _CAT["A1"][2], NORMAL, "E3", evidence=ev)


def _unscan_text(d):
    u = d.get("unscannable") or []
    if not u:
        return "未发现需单独列出的未覆盖项（仍可能有清单里看不到的依赖）"
    rs = {}
    for x in u:
        rs.setdefault(x["reason"], []).append(x["path"])
    return "未覆盖 " + str(len(u)) + " 项：" + "；".join(f"{k}（{len(v)} 处）" for k, v in list(rs.items())[:4])


def _build_c1(m):
    d = m.get("deps")
    if not d or not d.get("available"):
        return unknown("C1", (d or {}).get("reason") or "未做依赖漏洞检查（缺少克隆数据）")
    if not d.get("n_packages"):
        return unknown("C1", "未找到可解析的锁定依赖版本，无法查询已知公告；" + _unscan_text(d))
    s, lag = d["summary"], "漏洞库有滞后，未命中不等于没有漏洞"
    if d.get("failed_batches") and not d["vulns"]:
        return unknown("C1", f"OSV 查询失败（{d['failed_batches']} 个批次），未取得结果；" + _unscan_text(d))
    sev = "、".join(f"{k} {v}" for k, v in s["by_severity"].items())
    cov = f"解析 {d['n_files']} 个清单文件、{d['n_packages']} 个锁定包版本（其中开发依赖 {d['n_dev']}）；" + _unscan_text(d) + "；" + lag
    if d["n_not_queried"] or d.get("failed_batches") or d.get("details_missing"):
        cov += f"；有 {d['n_not_queried']} 个包超出上限、{d.get('failed_batches', 0)} 个批次失败、{d.get('details_missing', 0)} 条公告详情缺失，结果不完整"
    if d["vulns"]:
        top = "、".join(v["id"] for v in d["vulns"][:3])
        ev = (f"OSV 对 {d['n_vulnerable_pkgs']} 个锁定包版本返回 {s['n']} 条公告（严重度：{sev}；仅影响开发依赖的 {s['dev_only']} 条；已有修复版本的 {s['with_fix']} 条；前几条 {top}）；"
              "只说明锁定版本落在公告的受影响范围内，未判断代码是否调用到有问题的功能；" + cov)
        return Item("C1", "C", _CAT["C1"][2], WATCH, "E1", evidence=ev)
    return Item("C1", "C", _CAT["C1"][2], NORMAL, "E1", evidence="OSV 未对这些锁定版本返回已知公告；" + cov)


# 卡片里引用的评估数字（必须与 eval/records/ 里最新冻结记录一致；tests/test_redteam_hardening.py 有防漂移测试）
EVAL_NUMBERS = {
    # C2 合成样本（code_pattern_synth × secpat-synth-v2）
    "c2_synth_tp": 18, "c2_synth_pos": 19, "c2_synth_fp": 0, "c2_synth_neg": 17,
    # C2 全新正常仓库（code_pattern_repos × fresh-p7-secrepo）：高置信命中仓库数 / 卡片实际标「需关注」（高或中置信命中）的仓库数
    "c2_repos_n": 30, "c2_repos_high": 2, "c2_repos_watch": 9,
    # C3 文档未声明遥测的全新仓库（telemetry_absent × fresh-p7-telemetry-absent）
    "c3_absent_fp": 3, "c3_absent_n": 25,
    # C4 隐私声明（privacy_statement × fresh-p7-privacy）
    "c4_tp": 1, "c4_pos": 2, "c4_fp": 0, "c4_neg": 27,
}
EVAL_RECORDS = {
    "c2_synth": "code_pattern_synth__secpat-synth-v2.json",
    "c2_repos": "code_pattern_repos__fresh-p7-secrepo.json",
    "c3_absent": "telemetry_absent__fresh-p7-telemetry-absent.json",
    "c4": "privacy_statement__fresh-p7-privacy.json",
}
_E = EVAL_NUMBERS


def _pct1(a, b):
    return f"{100 * a / b:.1f}%"


C2_EVAL_NOTE = (f"评估：合成样本召回 {_E['c2_synth_tp']}/{_E['c2_synth_pos']}、误报 {_E['c2_synth_fp']}/{_E['c2_synth_neg']}（只代表作者编写的合成样本）；"
                f"{_E['c2_repos_n']} 个全新正常仓库中 {_E['c2_repos_high']} 个出现「高」置信命中（{_pct1(_E['c2_repos_high'], _E['c2_repos_n'])}），"
                f"本项实际标「需关注」的（高或中置信命中）为 {_E['c2_repos_watch']}/{_E['c2_repos_n']}（{_pct1(_E['c2_repos_watch'], _E['c2_repos_n'])}），"
                "多为构建/安装脚本里的下载后执行与打包产物；因此本项最高只标「需关注」")
C3_EVAL_NOTE = (f"评估中文档未声明遥测的 {_E['c3_absent_n']} 个全新仓库里 {_E['c3_absent_fp']} 个出现此类证据"
                f"（{_pct1(_E['c3_absent_fp'], _E['c3_absent_n'])}）；声明遥测的召回在全新样本上无法测量")
C4_EVAL_NOTE = (f"隐私声明识别在全新样本上：命中 {_E['c4_tp']}/{_E['c4_pos']}（正例过少，不能下结论）、"
                f"误报 {_E['c4_fp']}/{_E['c4_neg']}")


def _loc(f, pub):
    return f["rule"] if pub else f"{f['rule']}@{f['path']}:{f['line']}"


def _build_c2(sec, te):
    if not sec or not sec.get("available"):
        return unknown("C2", (sec or {}).get("reason") or "未做静态检查（缺少克隆数据）")
    pub = bool(sec.get("public"))
    c2 = sec["c2"]
    ra = c2.get("release_assets") or {}
    rel = ""
    if te and te.get("n_releases_seen"):
        rel = f"；最近 {te['n_releases_seen']} 个 release 中可执行/压缩包类资产 {te.get('exec_like_assets', 0)} 个（按文件名）"
    if ra.get("available") and ra.get("findings"):
        rel += "；" + "；".join(f.get("note") or f["rule"] for f in ra["findings"])
    cov = f"静态读取 {sec.get('n_files_scanned')} 个文本文件，安装/构建相关入口 {c2['n_install_hooks']} 个"
    if c2["n_high"] or c2["n_medium"]:
        hi = "、".join(_loc(f, pub) for f in c2["high"][:4])
        md = "、".join(c2["medium_rules"])
        ev = (f"命中「高」置信规则 {c2['n_high']} 处{('（' + hi + '）') if hi else ''}，中置信 {c2['n_medium']} 处{('（规则：' + md + '）') if md else ''}；{cov}{rel}。"
              "只说明出现了已知模式，不说明意图；" + C2_EVAL_NOTE)
        return Item("C2", "C", _CAT["C2"][2], WATCH, "E3", evidence=ev)
    return Item("C2", "C", _CAT["C2"][2], NORMAL, "E3", evidence=f"未发现已知的高/中置信可疑模式（{cov}{rel}）；静态未发现不等于没有此类模式，加密/打包二进制与运行时下载的内容静态不可见")


def _build_c3(sec):
    if not sec or not sec.get("available"):
        return unknown("C3", (sec or {}).get("reason") or "未做遥测静态检查（缺少克隆数据）")
    pub = bool(sec.get("public"))
    c3 = sec["c3"]
    sdks = "、".join(s["id"] for s in c3["sdks"]) or "无"
    dom = f"遥测类域名 {c3.get('n_telemetry_domains', len(c3.get('telemetry_domains') or []))} 个"
    if not pub and c3.get("telemetry_domains"):
        dom += "（" + "、".join(c3["telemetry_domains"][:4]) + "）"
    claim = {"declares": "文档中有遥测相关表述", "denies": "文档中有「不收集遥测或使用数据」类表述", "none": "文档中未见遥测说明"}.get(c3["doc_claim"], c3["doc_claim"])
    base = f"已知遥测/分析 SDK {c3['n_sdks']} 个（{sdks}）；{dom}；默认开关：{c3['default_switch']}；{claim}"
    lim = "。静态检查没看到，不代表运行时没有遥测行为：运行时拼接的地址、混淆域名、经依赖间接外传都可能看不到；SDK 名称匹配可能把普通词或集成对象算进来（" + C3_EVAL_NOTE + "）"
    if c3["code_evidence"]:
        mm = ("；" + c3["mismatch"]) if c3.get("mismatch") else ""
        return Item("C3", "C", _CAT["C3"][2], WATCH, "E3", evidence="发现遥测相关证据：" + base + mm + lim)
    return Item("C3", "C", _CAT["C3"][2], NORMAL, "E3", evidence="未发现已知遥测 SDK 或遥测类域名：" + base + lim)


def _build_c4(sec):
    if not sec or not sec.get("available"):
        return unknown("C4", (sec or {}).get("reason") or "未做隐私静态检查（缺少克隆数据）")
    c4 = sec["c4"]
    st = "、".join(f"{k} {v['n_paths']} 个文件" for k, v in c4["storage"].items()) or "未见已知存储去向线索"
    ps = f"有隐私声明（隐私文件 {c4['n_privacy_files']} 个、文档隐私段落 {c4['n_privacy_sections']} 处）" if c4["has_privacy_statement"] else "未发现隐私声明文件或文档隐私段落"
    ev = (f"{ps}；存储去向线索：{st}；出现账号类字段名的文件 {c4['n_account_field_files']} 个、设备标识字段名的文件 {c4['n_device_id_files']} 个；"
          f"{'提到' if c4['self_host_mentioned'] else '未见'}自托管说明。只能看仓库/客户端代码，服务端处理不可见；" + C4_EVAL_NOTE)
    collects = c4["n_account_field_files"] or c4["n_device_id_files"]
    if not c4["has_privacy_statement"] and collects:
        return Item("C4", "C", _CAT["C4"][2], WATCH, "E3", evidence=ev)
    return Item("C4", "C", _CAT["C4"][2], NORMAL, "E3", evidence=ev)


def _build_c5(m):
    """C5 动态沙箱：默认关闭；开启后也只给信号（需关注 / 已运行，未观察到（无法排除篡改）/ 无法判断）。"""
    sb = m.get("sandbox")
    if not sb or not sb.get("enabled"):
        return unknown("C5", "动态沙箱未启用，默认关闭（需显式 --sandbox；只在通过隔离预检的 bubblewrap 命名空间沙箱里运行）")
    if not sb.get("supported"):
        return unknown("C5", "本机隔离能力预检未通过，拒绝执行目标代码（fail closed，不做无隔离运行）")
    if not sb.get("executed"):
        return unknown("C5", "未在沙箱里运行任何入口：" + (sanitize_text("；".join(sb.get("notes") or []), 1000) or "没有可安全运行的入口"))
    acts = sb.get("actions") or []
    names = sanitize_text("、".join(dict.fromkeys((a.get("name") or "").split(" ")[0] for a in acts)), 300)
    lim = (f"。方法：bubblewrap 命名空间隔离（无外网、只读挂载、清空环境变量）+ Python 审计钩子/Node 预加载探针 + 网络工具替身；只运行了 {len(acts)} 个入口（{names}），"
           "每个入口有时限；沙箱无外网，第二阶段载荷取不到；需要依赖安装、特定时间/环境才触发的行为看不到；探针可被原生代码绕过。未观察到的行为不代表没有"
           + ("；有入口超时被强制结束" if sb.get("timed_out") else ""))
    if sb.get("signal_level") == "需关注":
        return Item("C5", "C", _CAT["C5"][2], WATCH, "E1", evidence="隔离运行时观察到：" + sanitize_text("；".join(sb.get("evidence") or []), 4000) + "。只说明出现了这些行为，不说明意图" + lim)
    if sb.get("signal_level") != "已运行，未观察到（无法排除篡改）":
        probs = "；".join(dict.fromkeys(x for i in sb.get("integrity") or [] for x in i.get("problems") or []))
        return unknown("C5", "沙箱已运行，但观测完整性校验未通过（探针心跳缺失/日志截断/标记伪造/写满等），无法判断" + ("：" + sanitize_text(probs, 600) if probs else ""))
    return Item("C5", "C", _CAT["C5"][2], NORMAL, "E3", evidence="已运行，未观察到（无法排除篡改）：隔离运行期间探针未记录到外部连接、外部域名解析、下载执行类命令、敏感路径或密钥类环境变量读取。"
                "这不代表安全，也不证明没有恶意行为：目标代码可能检测沙箱后隐藏行为，或用原生代码绕过/篡改探针" + lim)


def fork_class_text(fc):
    """fork 样本的聚合分类（只有计数）。"""
    if not fc or not fc.get("n"):
        return None
    cl = fc.get("classes") or {}
    return (f"fork 抽样 {fc['n']} 个（元数据分类，未比对提交内容）：活跃改版 {cl.get('活跃改版', 0)}、休眠 {cl.get('休眠', 0)}、可疑 {cl.get('可疑', 0)}、无法判断 {cl.get('无法判断', 0)}；"
            f"star 高于本仓库的 fork {fc.get('more_starred', 0)} 个；名称近似的 fork {fc.get('name_alike', 0)} 个")


def _sig_conf(signals, kind_prefix):
    """取以 kind_prefix 开头的信号，返回 (信号列表, 最高置信度)。"""
    sel = [s for s in signals if s["title"].startswith(kind_prefix)]
    top = max((s["conf"] for s in sel), key=CONF.index) if sel else None
    return sel, top


def build_card(m, signals):
    """从 metrics 与信号构造体检卡。未实现项以「无法判断」列出；inspect --blocks 未选择的块整块标为「已跳过」（不生成检查项）。"""
    sel = selected_blocks(m)
    items = []
    if "A" in sel:
        items.extend(_build_a_items(m, signals))
    if "B" in sel:
        items.extend(_build_b(m))
    if "C" in sel:
        items.extend(_build_c_items(m))
    if "D" in sel:
        items.extend(_build_d(m, m.get("health") or {}))
    order = {c[0]: n for n, c in enumerate(CATALOG)}
    items.sort(key=lambda i: order[i.id])
    return Card(items, skipped=tuple(b for b in BLOCKS if b not in sel))


# A4（star/fork 热度与账号）最高只标「需关注」：自然爆款、上热榜、媒体报道都会产生同样的曲线，评估中无法与人为刷量可靠区分，
# 因此即使多个指示项同时触发，也不给红灯「可疑信号」。原始检测置信度写进证据文字，供人工复核参考。
A4_MAX_STATE = WATCH


def _a4_watch(item_id, evidence, method, conf):
    ev = f"{evidence}（检测置信度 {conf}；本项最高只标「需关注」，热度异常不能区分人为刷量与自然传播，需人工复核）"
    return Item(item_id, "A", _CAT[item_id][2], A4_MAX_STATE, "E2", evidence=ev, method=method)


def _build_a_items(m, signals):
    items = []
    # ---- A4.1 star 时间线 ----
    sh = m.get("star_history") or {}
    if not sh.get("available"):
        items.append(unknown("A4.1", f"/stargazers/history 不可用：HTTP {sh.get('status')} {sh.get('message') or ''}".strip()))
    else:
        cov = (f"覆盖 {sh['weeks']} 周，" + ("已追溯到创建当周" if sh["reaches_creation"] else "未追溯到创建当周（被调用上限截断）") +
               f"；周合计 {sh['sum_history']:,}，count 端点 {sh['count_endpoint'] if sh['count_endpoint'] is not None else '—'}")
        sel, top = _sig_conf(signals, "star 日增量突增")
        if sel:
            items.append(_a4_watch("A4.1", sel[0]["evidence"] + "；" + cov, sel[0]["method"], top))
        else:
            items.append(Item("A4.1", "A", _CAT["A4.1"][2], NORMAL, "E2", evidence="逐日精确序列上未检出突增（滚动中位数 + MAD）；" + cov))
    # ---- A4.2 stargazer 账号画像 ----
    # 不做 stargazer 账号画像：A4.2 固定为「无法判断」（旧版 metrics 里即使有账号抽样数据也不再使用）
    name, text = star_access_text(m)
    items.append(unknown("A4.2", f"{name}：{text}"))
    # ---- A4.3 fork ----
    facc = m.get("fork_accounts") or {}
    if not facc.get("n_profiles"):
        items.append(unknown("A4.3", "未取得 fork 账号样本（调用预算/限流用尽，或仓库没有 fork）"))
    else:
        sel = [s for s in signals if s["title"].startswith("fork")]
        if sel:
            items.append(_a4_watch("A4.3", "；".join(s["evidence"] for s in sel[:2]), sel[0]["method"], max((s["conf"] for s in sel), key=CONF.index)))
        else:
            items.append(Item("A4.3", "A", _CAT["A4.3"][2], NORMAL, "E2", evidence=f"抽样 {facc['n_profiles']} 个 forker，未触发阈值"))
    # ---- A4.4 热度曲线与比例 ----
    pop = m.get("popularity")
    if not pop:
        items.append(unknown("A4.4", "star 时间线不可用，无法计算集中度与突增占比"))
    else:
        f_ = pop["features"]
        cov = (f"可见 {f_['visible_days']} 天、{f_['visible_stars']:,} 个 star" + ("（时间线被截断，只看到最近部分）" if f_["truncated"] else "") + "；星数 " + (f"{f_['stars']:,}" if f_["stars"] is not None else "—"))
        if pop["state"] == "suspicious":
            items.append(_a4_watch("A4.4", "；".join(i["text"] for i in pop["indicators"]) + "。自然爆款也会触发这些指标；" + cov,
                                   "逐日 star 序列的突增占比/7 日集中度 + fork、watcher 与 star 的比例；>= 2 个指示项才触发（阈值在采集评估数据前冻结）", pop["confidence"]))
        elif pop["state"] == "watch":
            items.append(Item("A4.4", "A", _CAT["A4.4"][2], WATCH, "E2", evidence=pop["indicators"][0]["text"] + "（仅 1 个指示项，不构成可疑信号）；" + cov))
        else:
            items.append(Item("A4.4", "A", _CAT["A4.4"][2], NORMAL, "E2", evidence="突增占比、7 日集中度、fork/watcher 比例均未触发阈值；" + cov))
    # ---- A3 仿冒/投毒候选 ----
    imp = m.get("impersonation") or {}
    sel = [s for s in signals if s["title"].startswith("疑似仿冒/投毒候选")]
    if sel:
        items.append(Item("A3", "A", _CAT["A3"][2], SUSPICIOUS, "E3", evidence=f"{len(sel)} 个候选触发：" + "；".join(s["evidence"] for s in sel[:2]),
                          method=sel[0]["method"], confidence=max((s["conf"] for s in sel), key=CONF.index)))
    elif any(r.get("alike_class") == "可疑" for r in imp.get("rows", [])):
        bad = [r for r in imp["rows"] if r.get("alike_class") == "可疑"]
        items.append(Item("A3", "A", _CAT["A3"][2], SUSPICIOUS, "E3", evidence=f"{len(bad)} 个候选为仿冒式命名且伴随其他指示项：" + "；".join("/".join(r["alike_indicators"]) for r in bad[:2]),
                          method="名称近似（分隔符/同形字符/编辑距离/诱导词）+ star、推送、创建时间、可执行资产等元数据；不克隆候选", confidence="低"))
    elif imp.get("n_checked"):
        items.append(Item("A3", "A", _CAT["A3"][2], NORMAL, "E3", evidence=f"深查 {imp['n_checked']} 个同名/相似候选（共命中 {imp.get('n_search_matches')} 个），未发现已知模式；覆盖仅限搜索结果前列"))
    else:
        items.append(unknown("A3", "未深查任何候选（无命中或调用预算用尽）"))
    fc_text = fork_class_text(m.get("fork_classes"))
    if fc_text and items[-1].id == "A3" and items[-1].evidence:
        items[-1].evidence += "；" + fc_text
    items.append(_build_a1(m))
    items.append(unknown("A2", "竞品发现方案未达发布门槛：v2 在全新目标集上召回@10 仅 18.5%（10/54，95% CI 10.4%–30.8%；发布门 60%；v1 为 5.5%），主要瓶颈是官方搜索的候选池覆盖不到公认竞品；暂不输出竞品清单以免误导（见 eval/records/p7-summary-report.md）"))
    return items


def _build_c_items(m):
    items = []
    te = m.get("target_exec") or {}
    sec = m.get("security")
    if sec is not None:
        items.append(_build_c2(sec, te))
        items.append(_build_c1(m))
        items.append(_build_c3(sec))
        items.append(_build_c4(sec))
    else:
        if not te or not te.get("n_releases_seen"):
            items.append(unknown("C2", "未读取到 release 或没有 release；代码与安装脚本未做静态检查"))
        elif te["exec_like_assets"]:
            items.append(Item("C2", "C", _CAT["C2"][2], WATCH, "E1", evidence=f"最近 {te['n_releases_seen']} 个 release 含 {te['exec_like_assets']} 个可执行/压缩包类资产 {te.get('exts')}（仅按文件名判断，未检查内容）"))
        else:
            items.append(Item("C2", "C", _CAT["C2"][2], NORMAL, "E1", evidence=f"最近 {te['n_releases_seen']} 个 release 的资产中未发现可执行/压缩包类文件名（仅按文件名；代码与安装脚本未检查）"))
        items.append(_build_c1(m))
        for i in ("C3", "C4"):
            items.append(unknown(i, "未做静态检查（本次运行没有 C2–C4 扫描结果）"))
    items.append(_build_c5(m))
    return items


def _pct(x):
    return "—" if x is None else f"{x * 100:.0f}%"


def _build_d(m, h):
    act = m.get("activity")
    out = []
    if not act:
        for i in ("D1", "D2", "D3", "D4", "D5"):
            out.append(unknown(i, "本次未采集活跃度数据"))
    else:
        inp, res, resp = act["inputs"], act["result"], act.get("response") or {}
        pr = act.get("pulls") or {}
        lvl = {"active": "活跃", "slowing": "放缓", "stalled": "停更", "abandoned": "疑似弃坑"}.get(res["level"])
        lvl_state = NORMAL if res["level"] in ("active", "slowing") else WATCH
        elev = "E1" if inp.get("git_available") else "E2"
        # D1
        if inp.get("age_days") is None:
            out.append(unknown("D1", "无法确定最后一次提交时间（无 git 历史且 API 未给出提交周分布）"))
        else:
            ev = (f"最后一次人类提交距今 {inp['age_days']} 天（来源：{inp.get('age_source')}）；近 52 周 {inp.get('commits_52w')} 次提交（{inp.get('active_weeks_52')} 周有提交）；"
                  + (f"release {inp['release_n']} 个，最近一个 {inp['release_latest_age_days']} 天前" if inp.get("release_n") else "没有 release 记录（不扣分）")
                  + f"；活动状态：{lvl}")
            out.append(Item("D1", "D", _CAT["D1"][2], lvl_state, elev, evidence=ev))
        # D2
        if inp.get("has_issues") is False:
            out.append(unknown("D2", "仓库关闭了 issue 功能"))
        elif not resp.get("sufficient"):
            out.append(unknown("D2", f"样本不足：创建于 14 天前以上的 issue 抽样 {resp.get('n', 0)} 个（<{act['params']['resp_min_n']}），不给点估计"))
        else:
            ci = resp.get("median_ci95")
            med = (f"{resp['median_days']} 天（95% 区间 {ci[0]}–{ci[1]} 天）" if ci else (f"{resp['median_days']} 天（已回复样本过小，不给区间）" if resp.get("median_days") is not None else "无已回复样本"))
            uc = resp.get("unanswered_ci95")
            ev = (f"抽样 {resp['n']} 个 issue：无人类回复 {_pct(resp['unanswered_ratio'])}（95% 区间 {_pct(uc[0])}–{_pct(uc[1])}）；首次回复时长中位 {med}；"
                  f"回复者属协作者/成员占 {_pct(resp.get('maint_share'))}"
                  + (f"。已关闭 PR 样本 {pr['n']} 个，合并占比 {_pct(pr.get('merged_ratio'))}，合并耗时中位 {pr.get('median_days_to_merge')} 天" if pr.get("n") else ""))
            slow = resp["unanswered_ratio"] > 0.5 or (resp.get("median_days") is not None and resp["median_days"] >= 30)
            out.append(Item("D2", "D", _CAT["D2"][2], WATCH if slow else NORMAL, "E2", evidence=ev))
        # D3
        if inp.get("bus_factor") is None:
            out.append(unknown("D3", "无 git 提交历史（未克隆、超限或被截断），无法计算作者集中度；API 的贡献者计数不含提交占比"))
        elif not inp.get("commits_12m"):
            out.append(Item("D3", "D", _CAT["D3"][2], WATCH, "E1", evidence="近 12 个月没有非合并的人类提交"))
        else:
            ev = (f"近 12 个月 {inp['commits_12m']} 次非合并人类提交、{inp['authors_12m']} 位作者；bus factor={inp['bus_factor']}（覆盖半数提交所需的最少作者数），"
                  f"首位作者占 {_pct(inp['top1_share'])}、前三位占 {_pct(inp['top3_share'])}；近 90 天活跃作者 {inp['authors_90d']} 位；"
                  f"前一年 {inp.get('authors_prev_12m')} 位作者中 {inp.get('authors_12m_also_in_prev')} 位仍在提交；仓库所有者类型 {inp.get('owner_type') or '未知'}（作者只做计数，不输出身份）")
            single = inp["bus_factor"] == 1 and inp["commits_12m"] >= 20
            out.append(Item("D3", "D", _CAT["D3"][2], WATCH if single else NORMAL, "E1", evidence=ev))
        # D4
        if inp.get("archived"):
            out.append(Item("D4", "D", _CAT["D4"][2], WATCH, "E1", evidence="仓库已归档（archived=true，维护者明确将其设为只读）"
                            + (f"；最后一次人类提交距今 {inp['age_days']} 天" if inp.get("age_days") is not None else "")))
        elif (act.get("maintenance") or {}).get("notice"):
            nt = act["maintenance"]["notice"]
            src = "README 开头" if nt["source"] == "readme" else "仓库简介"
            out.append(Item("D4", "D", _CAT["D4"][2], WATCH, "E1",
                            evidence=f"{ACT_STATUS_TEXT[act['maintenance']['status']]}（依据：{src}的维护者声明「{nt['phrase']}」；仓库未归档）；"
                                     f"提交活动判定：{lvl or '无法判断'}" + (f"（最后一次人类提交 {inp['age_days']} 天前）" if inp.get("age_days") is not None else "")
                                     + "。声明以维护者原话为准，有零星提交不代表恢复积极维护"))
        elif res["level"] == "unknown":
            out.append(unknown("D4", "无法确定最后一次提交时间"))
        else:
            out.append(Item("D4", "D", _CAT["D4"][2], NORMAL if res["level"] in ("active", "slowing") else WATCH, elev,
                            evidence=f"仅依据 GitHub 上的提交活动：{lvl}（最后一次人类提交 {inp['age_days']} 天前；阈值 {act['params']['slow_days']}/{act['params']['stale_days']}/{act['params']['abandoned_days']} 天）。"
                                     "活动若发生在别处（其他平台、邮件列表、私有分支）或本仓库是镜像，则此判断不成立"))
        # D5
        if res["total"] is None:
            why = "；".join(res["not_scored"].values()) or "可用分项权重不足"
            out.append(unknown("D5", f"可计分的分项权重合计 {res['covered_weight']} < {act['params']['min_weight_covered']}：{why}"))
        else:
            nm = {"recency": "提交新鲜度", "consistency": "提交持续性", "breadth": "维护者广度", "response": "issue 响应", "release": "release 新鲜度"}
            parts = "，".join(f"{nm[k]} {v}" for k, v in res["subscores"].items() if v is not None)
            skipped = "；未计分：" + "；".join(f"{nm[k]}（{v}）" for k, v in res["not_scored"].items()) if res["not_scored"] else ""
            out.append(Item("D5", "D", _CAT["D5"][2], WATCH if res["total"] < 40 else NORMAL, "E2",
                            evidence=f"总分 {res['total']}/100（已覆盖权重 {res['covered_weight']}；分项：{parts}{skipped}）。公式与权重公开，见 README 与 metrics.json；与下一行 Scorecard 并列、不混算"))
    sc = h.get("scorecard_score")
    if sc is None:
        out.append(unknown("D6", f"Scorecard 无数据（api.securityscorecards.dev 状态 {h.get('scorecard_status')}）；Scorecard 衡量的是安全实践而不是活跃度"))
    else:
        out.append(Item("D6", "D", _CAT["D6"][2], WATCH if sc < 4 else NORMAL, "E1", evidence=f"总分 {sc}（{h.get('scorecard_date')}；来源 {h.get('scorecard_source') or 'api.securityscorecards.dev'}；衡量安全实践，与活跃度评分并列、不混算）"))
    return out


# ---------- 渲染 ----------
def render_card(card):
    L = ["## 体检卡\n"]
    L.append("> 每个检查项只有四种状态之一：正常 / 需关注 / 可疑信号（附证据、方法、置信度）/ 无法判断（必须写原因）。「无法判断」是正式结论，不是遗漏；"
             "「正常」只表示在已检查的范围内未发现已知模式，**不代表不存在问题**。\n")
    L.append("| 块 | 状态灯 | 已检查 | 无法判断 | 其中尚未实现 |\n|---|---|---|---|---|")
    for b, name in BLOCKS.items():
        s = card.summary(b)
        extra = f"（最高置信度：{s['top_confidence']}）" if s["top_confidence"] else ""
        if s["skipped"]:
            L.append(f"| {b} {name} | {LIGHT[SKIPPED]} {SKIPPED}（未选择） | — | — | — |")
            continue
        L.append(f"| {b} {name} | {LIGHT[s['state']]} {s['state']}{extra} | {s['checked']} | {s['unknown']} | {s['not_implemented']} |")
    L.append("\n证据等级：" + "；".join(f"{k} {v}" for k, v in LEVELS.items()) + "。\n")
    for b, name in BLOCKS.items():
        L.append(f"### {b} {name}\n")
        if b in card.skipped:
            L.append(f"> {LIGHT[SKIPPED]} 已跳过：本次 --blocks 未选择块 {b}，该块既未采集也未计算。这不是「无法判断」，也不代表该块正常。\n")
            continue
        L.append("| 编号 | 检查项 | 状态 | 证据等级 | 置信度 | 依据 / 原因 |\n|---|---|---|---|---|---|")
        for i in card.block_items(b):
            txt = render_untrusted(i.reason if i.state == UNKNOWN else i.evidence, limit=8000, md=True)
            L.append(f"| {i.id} | {i.title} | {LIGHT[i.state]} {i.state} | {i.level} | {i.confidence or '—'} | {txt} |")
        L.append("")
    unk = [i for i in card.items if i.state == UNKNOWN]
    L.append("### 无法判断清单（含原因）\n")
    if unk:
        for i in unk:
            L.append(f"- **{i.id} {i.title}**：{render_untrusted(i.reason, limit=8000, md=True)}")
    else:
        L.append("- 无。")
    L.append("\n### 本报告不能回答的问题\n")
    if unk:
        for i in unk:
            L.append(f"- {_CAT[i.id][3]}")
    for b in card.skipped:
        L.append(f"- 块 {b}（{BLOCKS[b]}）的全部问题：本次 --blocks 未选择该块，已跳过。")
    if not unk and not card.skipped:
        L.append("- 无。")
    L.append("")
    return "\n".join(L)


# ---------------- 块 B：项目画像 ----------------
def _prof_unavailable(m, reason):
    meta = m.get("meta") or {}
    lic = meta.get("license")
    out = []
    if not m.get("meta"):
        out.append(unknown("B1", "仓库元数据不可用"))
    elif lic in (None, "NOASSERTION", "NONE", ""):
        out.append(Item("B1", "B", _CAT["B1"][2], WATCH, "E1", evidence=f"API 未给出可识别的 SPDX 许可证（未读取 LICENSE 文件全文；{reason}）"))
    else:
        out.append(Item("B1", "B", _CAT["B1"][2], NORMAL, "E1", evidence=f"API license 字段为 {lic}（仅读取该字段，未核对 LICENSE 全文与源文件头；{reason}）"))
    for i in ("B1.2", "B1.3", "B2"):
        out.append(unknown(i, f"未取得仓库文件内容，无法静态读取（{reason}）"))
    return out


def _quote_text(h):
    return f"“{h['quote']}”" if h.get("quote") else ""


def _build_b(m):
    prof = m.get("profile") or {}
    if not prof.get("available"):
        return _prof_unavailable(m, prof.get("reason") or "本次没有采集仓库文件")
    lic, bn, oc, cl, ch = prof["license"], prof["binaries"], prof["open_core"], prof["cloud"], prof.get("closed_hint") or {}
    items = []
    # ---- B1 许可 ----
    ids = "、".join(lic["primary_ids"]) or "无"
    sigs = "；".join(x["text"] for x in lic["signals"][:3])
    agree = {True: "与 API 字段一致", False: "与 API 字段不一致", None: "API 未给出明确 SPDX"}[lic.get("api_agrees")]
    meth = "读取许可文件全文做签名比对 + 包清单 license 字段 + 源文件头 SPDX 抽样（clone 的 HEAD，静态读取）"
    st = lic["state"]
    if st == "open":
        txt = f"许可识别为 {ids}（{ '、'.join(sorted({lic['kinds'].get(i, '?') for i in lic['primary_ids']}))}）；{agree}" + (f"；{sigs}" if sigs else "")
        items.append(Item("B1", "B", _CAT["B1"][2], WATCH if lic["signals"] else NORMAL, "E2", evidence=txt, method=meth))
    elif st == "source_available":
        items.append(Item("B1", "B", _CAT["B1"][2], WATCH, "E2", evidence=f"许可识别为 {ids}，属于 source-available / 非 OSI 开源许可（可读源码，但使用或商用受限）；{agree}" + (f"；{sigs}" if sigs else ""), method=meth))
    elif st == "none":
        items.append(Item("B1", "B", _CAT["B1"][2], WATCH, "E2", evidence="未发现许可文件，包清单与文件头也未声明许可：默认保留所有权利，使用与再分发需要另行取得授权" + (f"；{sigs}" if sigs else ""), method=meth))
    elif st == "proprietary":
        items.append(Item("B1", "B", _CAT["B1"][2], WATCH, "E2", evidence="许可文件为专有/保留所有权利类表述，不是开源许可" + (f"；{sigs}" if sigs else ""), method=meth))
    else:
        items.append(unknown("B1", "许可文件文本无法识别为已知许可（可能是自定义条款），需人工阅读原文"))
    # ---- B1.2 闭源/二进制/open-core/自述 ----
    parts = []
    n_nb = bn.get("n_exec_nonbenign") or 0
    if n_nb:
        parts.append(f"非测试/文档目录下有 {n_nb} 个预编译可执行文件（按文件头魔数识别）")
    ndir = oc.get("n_dirs", len(oc.get("dirs", [])))
    if ndir:
        parts.append(f"{ndir} 个 open-core 类目录（ee/enterprise 等）" + ("，目录内另有许可文件" if oc.get("license_in_dir") or oc.get("n_license_in_dir") else "") + ("，根许可声明部分目录另行授权" if oc.get("root_mentions") else ""))
    hits = ch.get("hits")
    n_hint = len(hits) if hits is not None else (ch.get("n_hits") or 0)
    if n_hint:
        quote = "；".join(_quote_text(h) for h in (hits or [])[:2])
        parts.append(f"README/描述有 {n_hint} 处自述为闭源产品、仅用于反馈/发布的措辞" + (f"（{quote}）" if quote else ""))
        if st in ("none", "proprietary"):
            parts.append("且没有开源许可，更可能是产品的反馈/发布仓库，而不是源码仓库")
    if ch.get("few_source") and (n_hint or st in ("none", "proprietary")):
        parts.append("仓库里几乎没有源码文件")
    ra = prof.get("release_assets") or {}
    if ra.get("n_binary_assets") and not ra.get("n_integrity_assets"):
        parts.append(f"release 有 {ra['n_binary_assets']} 个二进制资产，且未附校验/签名/SBOM 类文件")
    if parts:
        items.append(Item("B1.2", "B", _CAT["B1.2"][2], WATCH, "E3", evidence="；".join(parts), method="文件头魔数 + 目录名/许可文本规则 + README/描述关键词规则（启发式，可能有误报）"))
    else:
        items.append(Item("B1.2", "B", _CAT["B1.2"][2], NORMAL, "E3", evidence=f"非测试/文档目录未发现预编译可执行文件，未发现 open-core 目录，README/描述无闭源产品自述（扫描 {bn.get('n_files', '?')} 个文件）", method="文件头魔数 + 目录名/许可文本规则 + README/描述关键词规则"))
    # ---- B1.3 云/登录依赖 ----
    ch_ = cl.get("hits") or []
    if ch_:
        kinds = sorted({h["kind"] for h in ch_})
        label = {"vendor_key": "项目自家服务的密钥变量", "account_phrase": "需要注册账号/密钥的措辞", "hosted_only": "仅云端提供的措辞"}
        mit = f"；同时有 {len(cl.get('selfhost') or [])} 处自托管/本地运行说明" if cl.get("selfhost") else ""
        items.append(Item("B1.3", "B", _CAT["B1.3"][2], WATCH, "E3", evidence=f"README/示例配置里有 {len(ch_)} 处提示：" + "、".join(label.get(k, k) for k in kinds) + mit, method="静态读取 README 与示例配置的关键词/环境变量规则（启发式，不运行代码）"))
    else:
        items.append(Item("B1.3", "B", _CAT["B1.3"][2], NORMAL, "E3", evidence="README/示例配置未发现需要注册账号、项目自家服务密钥或仅云端提供的措辞", method="静态读取 README 与示例配置的关键词/环境变量规则"))
    # ---- B2 功能与优缺点 ----
    cl_ = prof.get("claims") or {}
    nf, ns, nw = len(cl_.get("features", [])), len(cl_.get("strengths", [])), len(cl_.get("weaknesses", []))
    ver = prof["verification"]
    if not (nf + ns + nw):
        items.append(unknown("B2", "没有可抽取的功能描述（README/清单/CLI 定义为空或无法读取）"))
    else:
        txt = f"抽取 {nf} 项功能、{ns} 条优点、{nw} 条缺点；证据指针有效 {ver['supported']}/{ver['n']}（只验证指针有效，不代表语义正确）"
        items.append(Item("B2", "B", _CAT["B2"][2], WATCH if ver["supported"] < ver["n"] else NORMAL, "E3", evidence=txt, method="README/清单/CLI 定义的规则抽取，不用 LLM；每条结论带文件行/计数/缺失/指标类证据指针"))
    return items
