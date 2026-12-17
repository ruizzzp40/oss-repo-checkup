# oss-repo-checkup：GitHub 开源项目体检

[English](README.en.md) ｜ 中文

> **状态**：v0.2.0.dev1，开发预览版，尚未发布到 PyPI。许可证 Apache-2.0，Copyright 2026 kuma (GitHub @ruizzzp40)。与 GitHub、Google（deps.dev / OSV）、OpenSSF、PyPI 无官方关联、未获认可。安全问题请见 [SECURITY.md](SECURITY.md)。

输入一个 GitHub 公开仓库，输出一份中文「体检报告」：**A 身份确认**（原创性、仿冒/投毒候选、star 热度真实性）、**B 项目画像**（许可/是否真开源、闭源二进制、云依赖、功能）、**C 安全与隐私**（依赖漏洞、可疑代码、遥测、隐私、可选的动态沙箱）、**D 活跃与维护**（提交、响应、bus factor、停更、健康分、Scorecard）。

**定位：只给「信号」——每条都附证据、方法与置信度，从不下定论。** 报告里不会出现"该项目是恶意的/刷星了/抄袭了"这类判决；「无法判断」是正式结论（数据拿不到或方法没达到发布门槛），不是遗漏；「正常」只表示在已检查范围内未发现已知模式，不代表没有问题。

- 方法白皮书：[docs/methodology.md](docs/methodology.md)
- 常见问题：[docs/faq.md](docs/faq.md)
- 负责任使用与披露：[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)
- 动态沙箱设计与残余风险：[docs/p6-sandbox-design.md](docs/p6-sandbox-design.md)
- 安全策略（本工具自身漏洞）：[SECURITY.md](SECURITY.md)
- 第三方开源项目与数据源引用清单：[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## 10 分钟上手

### 1. 安装（约 2 分钟）

需要 Python ≥ 3.12、git。动态沙箱（可选）另需 Linux 与 bubblewrap。

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt && .venv/bin/pip install -e .
source .venv/bin/activate        # 之后可以直接用 oss-repo-checkup 命令（也可以用 python -m oss_repo_checkup）
```

### 2. 先离线跑一遍（不联网，约 1 分钟）

仓库自带两个**完全合成**的示例结果（`examples/metrics/`，由 `scripts/make_examples.py` 从测试用假数据生成，不对应任何真实项目）。下面的命令不发任何网络请求，CI 每次都会原样执行它们：

<!-- doc-commands: offline -->
```bash
oss-repo-checkup --help
oss-repo-checkup inspect --help
oss-repo-checkup inspect --from-metrics examples/metrics/alpha-kit.json --out out
oss-repo-checkup inspect --from-metrics examples/metrics/alpha-kit.json --blocks C,D --public --out out-public
oss-repo-checkup compare examples/metrics/alpha-kit.json examples/metrics/beta-tool.json --out out/compare
oss-repo-checkup compare examples/metrics/alpha-kit.json examples/metrics/beta-tool.json --public --out out/compare-public
oss-repo-checkup inspect OWNER/REPO --blocks A,D --sandbox    # exit=4：--sandbox 只作用于块 C
oss-repo-checkup inspect OWNER/REPO --blocks A,X              # exit=4：无效的块
```

打开 `out/example-org__alpha-kit/report.md` 看体检卡，打开 `out/compare/compare.md` 看并列对比。

### 3. 体检真实仓库（联网，约 5 分钟）

建议配置一个**只读**令牌（fine-grained token，只访问公开仓库、无需任何权限）；不配也能跑，但会降为未认证 lite 档（60 次/小时）。

<!-- doc-commands: live -->
```bash
export GITHUB_TOKEN=<只读令牌>
oss-repo-checkup inspect OWNER/REPO                                  # 全部四块，输出到 samples/OWNER__REPO/
oss-repo-checkup inspect OWNER/REPO --blocks A,D                     # 只跑身份确认 + 活跃维护（更快、更省配额）
oss-repo-checkup inspect OWNER/REPO --public                         # 公开版：项目名假名化
oss-repo-checkup compare OWNER_A/REPO_A OWNER_B/REPO_B --blocks C,D --public
oss-repo-checkup inspect OWNER/REPO --blocks C --sandbox             # exit=0|5：可选动态沙箱，见下文
```

（CI 会给上面每条命令加 `--dry-run` 执行，只校验参数、不联网，保证文档与 CLI 不漂移。你自己运行时可以先加 `--dry-run` 看执行计划。）

输出目录 `samples/OWNER__REPO/`：`report.md`（体检卡 + 详细章节）、`metrics.json`（全部聚合指标，可用 `--from-metrics` 离线重渲染或喂给 `compare`）、`ledger.jsonl`（API 记账）、`charts/`。

## 命令速查

| 命令 / 参数 | 说明 |
|---|---|
| `oss-repo-checkup inspect OWNER/REPO` | 体检单个仓库（旧写法 `oss-repo-checkup OWNER/REPO` 仍可用） |
| `--blocks A,B,C,D` | 只运行部分块（逗号分隔、不区分大小写，默认全部）。未选择的块在卡片上标 **⏭ 已跳过**，不是「无法判断」，也不代表正常；未选择块的数据不采集、不计算 |
| `--public` | 公开版：项目名、候选仓库名、描述、路径、域名假名化或去除（默认是含真名的内部版） |
| `--from-metrics 路径` | 离线：从已有 metrics.json 重新生成卡片与报告（可配合 `--blocks`/`--public`），0 次网络请求 |
| `--sandbox` | 可选、默认关闭：块 C 的 C5 动态沙箱（见下文）；必须包含块 C |
| `--no-clone` | 不克隆，只用 API（B/C 与 git 历史指标标为无法判断） |
| `--plan auto/lite/standard` | 采样档位；standard 需要令牌 |
| `--dry-run` | 只校验参数、打印计划，不发请求、不写文件 |
| `--out 目录` | 输出目录（inspect 默认 `samples`；compare 默认 `samples/compare`） |
| `--cache 目录` | 缓存（默认 ~/.oss-repo-checkup-cache），重跑命中缓存不耗配额；`--public` 假名所用的盐 `.salt` 也存在这里（见「公开版」） |
| `--tz 时区` | 报告与指标里时间戳的时区：`UTC`（默认，ISO 时间以 Z 结尾）、`local`、固定偏移如 `+08:00` 或 IANA 名；也可用环境变量 `OSS_REPO_CHECKUP_TZ` |
| `--baseline metrics.json`、`--max-core-calls N`、`--no-wait`、`--max-wait 秒`、`--use-gh-token` | 对照基线、请求上限、限流处理、使用 gh 登录的令牌 |
| `oss-repo-checkup compare 输入1 输入2 …` | 并列对比 ≥2 个仓库；输入可以是 metrics.json、inspect 输出目录或 OWNER/REPO（会先在线体检，不含沙箱）。输出 `compare.md` + `compare.json`，同时打印 Markdown |

### 退出码

| 码 | 含义 |
|---|---|
| 0 | 完成，数据完整 |
| 1 | 运行错误（取不到仓库元数据、调用预算耗尽等） |
| 2 | **部分数据**：报告照常生成，缺失项在「数据完整度」里逐项写明 |
| 3 | 限流配额头矛盾，已停止（不得用多出口 IP/多令牌绕过限流） |
| 4 | 参数或输入错误（无效 `--blocks`、仓库地址无法解析、输入文件不存在、`--sandbox` 未含块 C、`--plan standard` 无令牌等），会打印怎么改 |
| 5 | 运行环境不满足（`--sandbox` 但不是 Linux、以 root 运行或缺少 bubblewrap） |
| 130 | 用户中断 |

## 能力与局限（如实）

| 块 / 检查项 | 现状 | 主要局限 |
|---|---|---|
| A1 原创性 | 历史特征 + 代码指纹（与更早的候选比较） | 合成集召回 0.73（目标 0.90 未达标），**占比不到一半的部分拷贝大多漏报** |
| **A2 相似与竞品** | **固定为「无法判断」** | v2 方案在全新目标集上召回@10 只有 18.5%（发布门 60%），不输出竞品清单以免误导 |
| A3 仿冒/投毒候选 | 名称近似 + 元数据 + README 相似 | 只覆盖搜索结果前列；不克隆候选 |
| A4 热度（总体） | **最高只标「需关注」，从不标「可疑信号」** | 热度异常无法区分人为刷量与自然传播；按冻结规则组合判定在 41 例真实集上 precision 0.33 / recall 1/9（0.11），只能当辅助线索 |
| A4.1 star 逐日曲线 | 滚动中位数 + MAD 突增检测 | **只有合成集评估**：召回 100/100、误报率 33%（100/300）；没有真实集上的单独评估 |
| A4.3 fork 抽样 | fork 列表抽页 + forker 账号抽样 | **无单独评估**（`fork_class` 分类评估属于 A3，不是 A4.3 的评估） |
| A4.4 比例指标（R3 低 fork 比、R4 低 watcher 比） | 比例阈值 | **R3/R4 阈值从未单独评估**，主要用于展示与解读；仍按冻结规则计入 A4 组合判定，A4 最高只标「需关注」 |
| **A4.2 stargazer 账号画像** | **固定为「无法判断」** | 2026-12-13 用 fine-grained PAT 实测返回 403（第三方仓库的 stargazer 列表）；classic token/OAuth 未测 |
| B1–B2 画像 | 许可识别、open-core/二进制、云依赖、功能抽取（规则，不用 LLM） | 分类准确率 76.7%（30 例）；只读静态文件 |
| C1 依赖漏洞 | 锁文件 → OSV 公告 | 只查锁定版本，不判断可达性；无锁文件/范围依赖/vendored/系统库都列为「未覆盖」 |
| C2 代码/安装脚本/release 资产中的已知风险写法 | 安装钩子 + 模式规则（静态） | 30 个全新正常仓库中高置信命中 2/30（6.7%，目标 ≤2%）；卡片实际标「需关注」（高或中置信命中）的为 **9/30（30.0%）**，多为构建/安装脚本里的下载后执行与打包产物；因此卡片最高只标「需关注」 |
| C3 遥测 | SDK 名单、域名、开关、文档对照（静态） | 文档未声明遥测的 25 个全新仓库里 3 个出现证据（3/25 = 12%）；声明遥测的召回在新集上无法测量 |
| C4 隐私 | 隐私声明存在性 + 存储去向线索 | 正例很少（精确率 1/1、召回 1/2），不能下结论 |
| C5 动态沙箱 | 可选，默认关闭（见下节）；规则 `p6-v2` | 合成集召回 21/24（87.5%）、误报 0/22；26 个正常仓库中 12 个实际运行、14 个无可运行入口、0 次超时，动态「需关注」**1/12（8.3%）**（v1 为 3/12）；只运行少数入口、短时限、无外网；探针可被原生代码绕过 |
| D1–D6 活跃与维护 | git 历史 + API + Scorecard（并列，不混算） | 停更未归档：召回 25/25、误报 2/40（README 声明被误识别） |

评估一律「先冻结方法再采数据」，详见 [方法白皮书](docs/methodology.md)。所有样本量都不大，区间很宽，请把数字当作量级参考。

> **冻结宣称的可验证性**：公开仓库以一次干净的初始提交发布，开发期间各次冻结提交的历史不随之公开，因此外部读者**无法独立验证**历史冻结提交的时间先后；能独立复核的是当前冻结的阈值、规则版本与数据集字节哈希（`python -m oss_repo_checkup.eval check`），见 [eval/datasets/README.md](eval/datasets/README.md)。

## 动态沙箱 `--sandbox`（可选，默认关闭）

> **风险提示**：这是**实验性、尽力而为**的 Linux 命名空间隔离，**不是恶意软件分析沙箱**，不防内核或 bubblewrap 自身的 0day。建议只在**专用虚拟机或一次性 CI runner** 里使用；**不要**在保存生产密钥的日常电脑上对高度可疑的仓库运行。每次运行时 CLI 都会在 stderr 打印这条警告。

- **默认关闭**：不加 `--sandbox` 时，本工具**不执行目标仓库的任何代码**（只读克隆 + 静态分析）。没有配置文件或环境变量能隐式打开它。
- **必须包含块 C**：`--sandbox` 只影响 C5；`--blocks` 未含 C 时直接报错（退出码 4）。
- **只支持 Linux + bubblewrap，fail closed**：非 Linux、以 root 运行、找不到 `bwrap` 时在任何网络请求前拒绝（退出码 5）；运行前还会做一次隔离预检（网络只有 lo、环境变量只有白名单、独立 PID 命名空间、看不到宿主私有目录、非特权 uid），任一项不满足就不执行，C5 记为「无法判断」。**代码里没有"没有沙箱就直接在宿主上跑"的降级路径，也不做假沙箱。**
- **隔离了什么**：user/mount/pid/ipc/uts/cgroup/net 命名空间全新；无外网（只有回环）；`--clearenv` 后只放常量白名单，**宿主的 GITHUB_TOKEN 等任何密钥都不会进入沙箱**；只读最小系统挂载，宿主的家目录与工作目录不挂载；写入只落在限额 tmpfs，退出即消失；prlimit 限 CPU/内存/文件/进程，超时强杀、不留孤儿进程；临时目录运行后删除。
- **运行什么**：`setup.py --name`、最多 3 个顶层 Python 包的导入、npm `preinstall/install/postinstall` 与 main 入口；不安装依赖、不联网。
- **残余风险**：①未使用 seccomp 过滤器，内核/bwrap 漏洞不在防护范围；②没有外网，第二阶段载荷取不到，依赖下载后才出现的行为看不到；③入口有限、时限短，延时/条件触发（检测 CI、时间、沙箱特征）的行为看不到；④原生扩展（Python `.so`、Node `.node`/N-API）、其他解释器、绝对路径调用真实工具可以绕过探针（绕过记录 ≠ 绕过隔离）；⑤沙箱特征明显，可被识别后"装乖"；⑥并发运行时 tmpfs 会叠加占用内存；宿主异常崩溃时临时目录可能残留，需要手动清理。完整列表见 [设计文档 §6](docs/p6-sandbox-design.md)。
- **怎么读 C5**：只有三种结果——需关注 / 已运行，未观察到（无法排除篡改）/ 无法判断。「需关注」只说明在少数入口里观察到了外连、下载执行类命令、敏感路径或令牌类环境变量读取（规则 `p6-v2` 只认精确的密钥类变量名单，排除 `npm_config_*`、`npm_lifecycle_*`、`GITHUB_ACTIONS`、`CI`、`TOKENIZERS_PARALLELISM` 等运行时变量），**不说明意图，不是恶意或投毒判定**；「已运行，未观察到（无法排除篡改）」是中性状态、证据等级 E3，**不代表安全**；探针缺少起止心跳、输出被截断或磁盘写满时一律判「无法判断」。
- **公开版**：C5 只保留信号、类别与计数，去掉主机/IP、URL、命令原文、路径、环境变量名与模块名。

## 公开版 `--public` 与隐私

- 默认是**内部版**（含真实仓库名，报告顶部有提示）；对外分享请务必用 `--public` 重新生成并**人工复核**。
- 公开版：仓库名/候选/对照仓库名换成加盐哈希假名（`project_xxxxxx`、`cand_xxxxxx`），描述/主页/话题置空；C1–C5 去掉包名、路径、域名、字段名、命令原文；逐日 star 序列不落盘。`compare --public` 把仓库写成 Repo 1/Repo 2…，不输出依据原文与输入路径，并再做一遍名称/URL/邮箱/域名/路径清洗（有泄漏测试）。
- 假名 → 真名的映射只写在本地缓存目录的 `public_names.json`（权限 600），不进任何输出。
- **同一缓存目录下的公开报告可互相关联**：假名用的盐保存在缓存目录的 `.salt` 里、跨运行复用，所以用同一 `--cache` 生成的多份公开报告里，同一项目的假名相同。如不希望报告之间可被关联，请每次用新的缓存目录（`--cache 新目录`）或先删除 `.salt`。
- **假名化 ≠ 匿名化**：`compare --public` 已把 star/fork 数改为区间、创建时间只留年份，但量级、年份等仍可能让熟悉领域的人推断出项目。**公开报告默认不点名真实项目。**
- 报告不含任何个人用户名、邮箱或账号名单；账号只以加盐哈希假名聚合呈现。

## 合规与安全底线

- 只用官方 API（GitHub REST/GraphQL、OpenSSF Scorecard、deps.dev、OSV），不抓网页、不绕反爬；运行时主机白名单有测试守护。
- **单一身份、顺序执行**：只用一个令牌或不认证；遵守 X-RateLimit 与二级限流；**禁止用多出口 IP、多令牌或代理轮换绕过限流**（配额头矛盾即停止，退出码 3）。
- 令牌不打印、不写盘、不进报告；令牌只发给 GitHub API 主机。
- 克隆是只读的 `--bare` 安全克隆（无钩子、无过滤器、无子模块、大小与时间上限），默认不执行任何仓库代码。
- 不下载来源或许可未核清的公开恶意包样本；评估只用合成样本与合规的公开正常仓库。

## 开发与 CI

```bash
.venv/bin/pip install -r requirements-dev.txt
bash scripts/ci.sh    # ruff、pytest + 覆盖率（≥93%）、文档命令、阈值冻结检查、gitleaks、令牌字面量检查
```

- 测试完全离线：假 GitHub 会话 + 本地 mock server + 合成 fixture；`tests/test_doc_commands.py` 会抽取本 README、英文 README 与 FAQ 里的 `oss-repo-checkup` 命令真实执行（联网命令加 `--dry-run`）。
- 检测阈值在 `eval/frozen_thresholds.json` 冻结；改阈值必须重跑评估并重新冻结，否则 CI 失败。
- 快照测试在 `tests/snapshots/`；有意修改时 `UPDATE_SNAPSHOTS=1 pytest` 并审阅 diff。

## 免责声明

1. **无担保与责任限制**：本软件及其生成的报告依据 Apache License 2.0 **第 7 条（无担保）与第 8 条（责任限制）**"按原样"（AS IS）提供，不附带任何明示或默示担保；在适用法律允许的最大范围内，作者与贡献者不对因使用本软件或其报告造成的任何直接、间接、附带、特殊或后果性损失承担责任。
2. **信号，不是结论**：输出是基于公开数据的自动化信号，每条附证据、方法与置信度；**不构成对任何项目、组织或个人存在"恶意""投毒""刷星""抄袭"等行为的认定**，也不是法律意见、安全审计或投资建议。「无法判断」不代表正面或负面评价。
3. **动态沙箱的边界**：`--sandbox` 默认关闭，是实验性、尽力而为的功能。它依赖 bubblewrap 命名空间隔离，**不保证能防御 Linux 内核、bubblewrap 或其他组件的 0day/未知漏洞**，也不是恶意软件分析沙箱；只应在专用虚拟机或一次性 CI 环境中、以非 root 用户开启，不要在存有生产密钥的日常机器上运行。C5 只反映少数入口在短时间内的观察结果，**不是恶意软件或投毒判定**。
4. **使用者的责任**：对外分享报告前请使用 `--public` 并人工复核证据，给被提及方回应机会；对**没有 LICENSE 的公开仓库**，克隆、分析与本地执行（包括 `--sandbox`）是否符合著作权法与当地法规，由使用者自行评估并承担责任；调用 GitHub、OSV.dev、deps.dev、OpenSSF Scorecard 等服务须遵守其各自条款（见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。
5. **无官方关联**：本项目与 GitHub、Google（deps.dev / OSV）、OpenSSF、PyPI 无官方关联、未获认可；提及这些名称只为标明数据来源。
6. 疑似第三方安全问题请按 [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) 私下报告；本工具自身的漏洞请按 [SECURITY.md](SECURITY.md) 通过 GitHub 私有漏洞报告提交。

## 获取帮助 / Support

- **用法提问与 bug 报告**：在 GitHub Issues 提交 <https://github.com/ruizzzp40/oss-repo-checkup/issues>，请使用对应模板（Bug 报告 / 异议与下架）；提交前请删除令牌、本地路径与个人信息。
- **本工具自身的安全漏洞**：不要公开提交，按 [SECURITY.md](SECURITY.md) 通过 GitHub 私有漏洞报告（<https://github.com/ruizzzp40/oss-repo-checkup/security/advisories/new>）提交。
- 参与贡献见 [CONTRIBUTING.md](CONTRIBUTING.md)，社区行为准则见 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。

## 异议与下架（移除请求）

本仓库的评估记录、文档与示例中可能出现公开开源项目的名称或聚合评估数据。**如果任何开源项目或其维护者对本仓库中的引用内容、评估数据或示例有异议，请在本仓库提交 GitHub Issue：<https://github.com/ruizzzp40/oss-repo-checkup/issues>**（无需邮件），注明涉及的文件路径或条目及理由；公开 issue 里请勿附敏感信息。我们会核实并尽快移除、匿名化或更正相关内容。涉及个人隐私时，公开 issue 里只写「请维护者联系我」（不附任何细节），维护者会跟进；也可以直接走 GitHub 官方的[私人信息移除政策（Private Information Removal Policy）](https://docs.github.com/en/site-policy/content-removal-policies/github-private-information-removal-policy)或 [DMCA 下架政策](https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy)流程。**从默认分支当前版本移除；涉及个人隐私时会视情况改写历史并联系 GitHub Support 清除缓存；已有 fork 与第三方镜像无法保证清除。** 本工具自身的安全漏洞请不要走公开 issue，按 [SECURITY.md](SECURITY.md) 通过 GitHub 私有漏洞报告提交。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)；Copyright 2026 kuma (GitHub @ruizzzp40)。本项目在开发中使用了 AI 编程辅助工具，全部代码、文档与评估记录由版权人指导、审阅并决定发布（见 NOTICE）。第三方依赖、外部工具与数据源的许可和署名见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
