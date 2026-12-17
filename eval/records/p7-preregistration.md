# v2 预注册：v2 方法冻结与新目标集采集方案（冻结提交前写定）

本文件随「v2 冻结提交」一起提交。冻结提交之后才开始采集任何 v2 新评估数据；新数据上看到结果后**不改任何规则、阈值或名单**（先冻结方法再采数据，不回头调参）。

## 1. 冻结的 v2 改动

| 块 | 改动 | 代码/数据 |
|---|---|---|
| A2 竞品发现 v2 | 去掉目标自身品牌/生态主题与通用主题；新增「alternative to <名>」「<名> alternative」「<名> vs」README 查询、去品牌类别关键词查询、类别主题逐个查询（不限语言）；排除 fork、同名封装/镜像/awesome 清单/教程类；排序 = README 余弦 0.35 + 类别主题 0.15 + 描述 0.15 + 语言 0.05 + 自述替代品 0.20 + 人气先验 0.10。deps.dev 无「同类包」接口，未使用。 | `oss_repo_checkup/competitors.py`（PARAMS_V2 等）、`collect.competitor_candidates_v2` |
| C2 降噪 | 注释行里的下载执行 → 低；下载内容只作数据交给解释器（`python -c`/`-m json.tool`/`node -e`，且该行无 exec/eval）不再算下载执行；构建/CI/安装脚本里所有 URL 均为已知官方安装地址 → 中（setup.py/build.rs/npm 生命周期仍为高）；前端打包产物按内容识别（打包器运行时标记，或超长行且平均行长 >200）→ 按压缩产物处理（解码+执行降为低）；被 npm 生命周期脚本直接运行的文件强制按安装上下文源码处理（防止把恶意载荷藏进 dist/）。 | `oss_repo_checkup/security.py`（rules_version p7-v2）、`oss_repo_checkup/data/official_installers.json` |
| C3 结构化匹配 | SDK 名单改为按语言的 import/require/use 语句匹配、带标识符边界的 API 调用、网页脚本地址；依赖按生态分别结构化解析（tomllib 解析 pyproject/Pipfile/Cargo），dev/optional/peer 依赖只记为集成依赖、不算证据；OTel exporter（默认发往用户自配端点）只列出不算证据；遥测域名拆为数据接收端点（代码非注释行出现才算证据）与厂商官网/文档（只列出）；URL 支持 DSN 形式的 userinfo。 | `oss_repo_checkup/security.py`、`oss_repo_checkup/data/telemetry_sdks.json`（_version p7-v2） |
| C4 隐私声明 | 段落须满足：标题本身就是隐私主题的短标题；所在文件不是 RFC/设计文档/ADR/变更日志/翻译等；标题下 1500 字符内有数据处理措辞。PRIVACY 文件同样排除设计文档目录与源码文件。 | `oss_repo_checkup/security.py`（privacy_sections） |
| D4 停更未归档补强 | 维护者声明（README 开头 3000 字符去代码块/HTML，或仓库简介）：弃用/不再维护 与 维护模式 两类；综合状态 = 已归档 > 声明弃用 > 声明维护模式 > 活动判定；不改健康分；卡片 D4 显示声明原话短语。 | `oss_repo_checkup/activity.py`（maintainer_notice / maintenance_status）、`oss_repo_checkup/card.py` |

冻结时登记的新/重跑评估记录（开发集与合成集，均为样本内，不代表新集表现）：secpat-synth-v2、telsynth-v2、privacy-synth-v2、stall-synth-v2、块 C v1 开发集按 v2 重扫（secrepo / telemetry-declared / telemetry-absent / privacy）、A2 v1 的 12 个目标按 v2 重跑（competitors-v1-p7v2）。

## 2. 新目标集采集方案（冻结后执行）

**通用**：只用 GitHub 官方 API（经 `oss_repo_checkup.client`，含限流保护与逐响应记账）；克隆只用 `git clone --depth 1` bare、≤500 MB、只读文本、不执行任何代码；所有原始数据放在 gitignored 的 `samples-p7/v2-eval/`；标注集只存序号。每个新集都用程序核对与此前全部 v1 评估名单与缓存（`eval/datasets/*`、`cache*/`、`samples*/`、v2 第一阶段盲审包）**零重叠**。

1. **A2 v2 新目标集**：12 个目标 + 公认竞品清单已在冻结前写入 `samples-p7/v2-eval/a2-targets-p7.json`，sha256 = `cffd5a14a3d6694559f368f28feb25b1340bd2697a68af2f240bd3ba81717715`。与以往名单（prior_strict，见 samples-p7/work/prior_repos.py）重叠的 4 个目标已在采集前按备选顺序替换，最终 12 个目标见文件 final_targets 字段（程序核对零重叠）。发布门：召回@10 ≥ 60%（路线图暂定），未达标则卡片 A2 继续「无法判断」。
2. **C2/C3/C4 新正常仓库集（30 个）**：官方搜索 `language:<L> stars:>3000 archived:false fork:false`，L 取 Python、JavaScript、TypeScript、Go、Rust、Java、Ruby、PHP、C#、Kotlin，每种按 stars 排序取前 50，剔除与以往重叠、名称含 awesome/interview/tutorial/guide/book/roadmap/course、API size >300 MB 的，再用固定种子 20261217 每种随机取 3 个。C2 指标：每 100 个正常仓库的高置信告警（暂定目标 ≤2）。C3/C4 标签：作者阅读仓库内文档（README、docs、PRIVACY/TELEMETRY 类文件）人工判定「文档是否声明本项目遥测」「是否有本项目隐私声明」，判定规则同 v2 盲审包 Pack C 标准。标签由作者单人完成（与检测器作者同一人，存在偏差，报告中注明）。
3. **D4 停更未归档新集**：正例 = 未归档、带维护者状态主题（topic:deprecated / unmaintained / no-longer-maintained / maintenance-mode / abandoned / not-maintained）的仓库，stars ≥ 100——主题是维护者自己打的状态标签，而检测器只读 README 与简介，不读主题，避免标签与检测输入同源。负例 = 随机活跃仓库（stars ≥ 1000，近 60 天有推送，无状态主题）+ 困难负例（README 含 deprecated 字样的活跃仓库，同样无状态主题）。v1 基线 = 默认分支最近提交距今 >365 天（API 近似，不区分机器人提交）。

## 3. 不做的事

- 不下载任何公开恶意包样本集；C2 召回仍只来自合成样本。

## 冻结时开发集结果（旧数据，仅作「改前/改后」参照，不是新数据评估）

| 块 | 开发集 | v1 | v2（冻结版） |
|---|---|---|---|
| A2 召回@10 | A2 v1 12 目标 / 55 竞品 | 3/55 = 5.5% | 18/55 = 32.7% |
| C2 正常仓库高警报 | 块 C v1 30 仓库 | 9/30 | 4/30 |
| C3 声明遥测 召回 | 块 C v1 7 | 7/7 | 4/7（退步，照实记录） |
| C3 无遥测 误报 | 块 C v1 19 | 6/19 | 1/19 |
| C4 隐私说明 精确率/召回 | 块 C v1 30（3 正） | 0.50 / 3/3 | 0.50 / 2/3 |
| C2 合成 | 16 正 12 负 → v2 扩为 19 正 17 负 | — | 召回 18/19，误报 0/17 |
| D4 停更未归档 合成 | 6 正 6 负 | — | 12/12 |

开发集上的修订仅一次（A2，结构性，代码注释已写明），此后冻结；新数据上不再调参。
