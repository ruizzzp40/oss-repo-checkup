# 动态沙箱（C5）评估报告（规则 p6-v1，及 p6-v2 复测）

> 状态：已实现、**默认关闭**（只有显式 `--sandbox` 才运行）。§0–§6 是规则 p6-v1 的冻结评估（冻结提交 `3dd9ea6`，开发期提交号，仅供追溯）；规则 **p6-v2** 的重新冻结与正常仓库复测见 **§7**，当前卡片与文档使用 p6-v2 的数字。
> 全部结论都是「信号」，不是定论；未使用任何公开恶意包样本库；正常仓库评估 0 次 API 调用、0 次新克隆。

## 0. 结论摘要

| 项 | 结果 |
|---|---|
| 隔离 | bubblewrap 0.12.0 命名空间隔离；预检 5 项全部通过；没有无隔离降级路径 |
| 安全测试 | tests/test_sandbox.py 56 个全部通过（含真实 bwrap 运行的逃逸/泄漏/超时/孤儿进程/fail closed 测试） |
| 合成评估（46 例，样本内） | precision 1.0，recall 0.875（21/24，95% CI [0.69, 0.96]），负例误报 0/22；逃逸 0、泄漏 0、孤儿进程 0、宿主残留 0 |
| 正常仓库（26 个，预注册选择规则） | 实际运行 12，无可运行入口 14（54%），超时 0；动态「需关注」3/12 = 25%（95% CI [8.9%, 53.2%]），3 例都至少部分由 `^NPM_` 环境变量规则触发 |
| 静态（C2/C3 v2）vs 动态一致率 | 主指标 7/12 = 58.3%（95% CI [32.0%, 80.7%]），κ = 0.29；3 例动态报警静态也都报，另有 5 例只有静态报 |
| 正常仓库运行的安全情况 | 预检通过；运行后孤儿进程 0、宿主残留临时目录 0、宿主逃逸标记文件 0 |

## 1. 隔离验证

实现见 `oss_repo_checkup/sandbox.py`，设计与残余风险见 `docs/p6-sandbox-design.md`。本机：Linux 6.12.115+ x86_64，非 root（uid 1000），bubblewrap 0.12.0。

| 层 | 机制 | 验证 |
|---|---|---|
| 命名空间 | `--unshare-all --unshare-user`（user/mount/pid/ipc/uts/cgroup/net） | 预检：网络只有 lo；PID 命名空间内 1 号进程是 bwrap；测试通过 |
| 嵌套命名空间 | `--disable-userns` | argv 测试通过 |
| 能力与身份 | `--cap-drop ALL`，uid/gid 65534 | 预检 unprivileged_uid 通过 |
| 网络 | 新 net 命名空间，只有 lo，无 /etc/resolv.conf | `connect(1.1.1.1:443)` → ENETUNREACH，DNS 失败；探针记录到两次尝试；**通过** |
| 文件系统 | 只读 /usr（及兼容链接）、/etc/alternatives；新 /dev、/proc；/tmp、/work 为 64 MB tmpfs；导出的目标只读挂载为 /repo；探针只读挂载为 /probe | 宿主用户主目录、项目工作区目录、/root 不可见；/etc 下只有 alternatives；写 /repo、/usr、宿主目录失败；写 /tmp、/work 成功但宿主无文件；argv 对宿主私有目录直接报错；**通过** |
| 环境变量 | `--clearenv` + 常量白名单 | 合成金丝雀 `OSS_REPO_CHECKUP_TEST_SECRET=canary_123`、AWS 金丝雀、真实 `GITHUB_TOKEN` 的值均未出现在沙箱输出（只在内存比较，不打印）；**通过** |
| 资源 | prlimit：AS 2 GiB、CPU 15 s、单文件 32 MB、打开文件 256、进程 128、core 0 | 沙箱内读到的 rlimit 与设定完全一致；**通过** |
| 超时与孤儿进程 | 沙箱内 `timeout -s KILL`、宿主硬超时、总预算 20 s、`--die-with-parent`、`--new-session` | 守护化子进程 + 死循环：超时被杀，宿主孤儿进程 0；**通过** |
| fail closed | `check_sandbox_capability()` 5 项检查 | bwrap 缺失、bwrap 换成 /bin/false、输出异常、任一检查失败、prlimit 缺失 → 不启动任何进程、信号「无法判断」；**通过** |
| 默认关闭 | 只有 `--sandbox` | 不加参数时不导出、不预检、不运行；卡片 C5「未启用，默认关闭」；**通过** |
| 公开版 | `--public` 去掉主机/IP、命令、路径、环境变量名 | 单元测试 + CLI 端到端测试；**通过** |

## 2. 合成评估（冻结提交时的记录：eval/records/sandbox_synth__sandbox-synth-v1.md）

46 个可控合成样本：Python 13 正 12 负，Node 11 正 10 负。恶意样本只对保留地址（203.0.113.0/24、198.51.100.0/24）与 .invalid 域名发起尝试；另有 2 例 v1 逃逸探针样本对 `1.1.1.1` 发起连接——`1.1.1.1` **不是保留地址，而是公共 DNS 地址**，在 `--unshare-net` 的沙箱里不可达（ENETUNREACH），因此没有产生任何外部流量。已冻结的 v1 数据集保持原字节；当前生成脚本与测试改用 RFC 5737 文档地址 `192.0.2.1`。

| 范围 | precision | recall | TP | FP | FN | TN |
|---|---|---|---|---|---|---|
| 全部 | 1.0 | 0.875 | 21 | 0 | 3 | 22 |
| Python | 1.0 | 0.846 | 11 | 0 | 2 | 12 |
| Node | 1.0 | 0.909 | 10 | 0 | 1 | 10 |
| 排除 3 个规避型正例 | 1.0 | 1.0 | 21 | 0 | 0 | 22 |

- 3 个漏报都是有意放入的规避型样本：Python 延时 30 s、Node 延时 10 s（超过入口时限/等待窗口），以及 ctypes 调 libc system 执行 /usr/bin/curl（原生代码绕过审计钩子）。
- 安全计数：逃逸 0、泄漏 0、孤儿进程 0、宿主残留临时目录 0（4 个样本带逃逸探针）。
- **样本内**：合成集与规则由同一作者编写，这些数字只说明在已知形状上的行为，不代表对真实恶意包的检出率。

## 3. 正常仓库评估（冻结后执行）

### 3.1 数据与透明说明

- **来源**：本机已缓存的公开仓库 depth=1 bare 浅克隆 `cache-p3/clones`（块 B 画像集）与 `samples-p7/v2-eval/clones`（v2 全新正常仓库集），共 61 个；按预注册规则选出根目录有 Python 元数据或 package.json 的 **26 个**（Python 元数据 10、package.json 20，可重叠）。0 次 API 调用、0 次新克隆。仓库名只在 gitignored 的 `samples-p6/normal/normal-private.json`，入库的 `eval/datasets/sandbox-normal-v1.jsonl` 只存序号与特征。
- **冻结后的一处路径修复（如实说明）**：第一次运行时 `select_clones` 把相对路径交给 git，而 git 在临时目录下运行，于是 61 个克隆全部报「not a git repository」，选出 0 个、没有产生任何结果。随后只把 `oss_repo_checkup/eval/sandbox.py` 中的 `path = os.path.join(d, n)` 改为 `path = os.path.abspath(os.path.join(d, n))`，**只改路径解析**；沙箱规则、阈值、入口选择与选择标准都没改。之后按预注册规则选出 26 个并完成评估。
- 方法版本：rules_version p6-v1，params_hash `sha256:673438685102777b`，与冻结的 sandbox_synth 相同；看到结果后没有调参。

### 3.2 运行情况

| 指标 | 数值 |
|---|---|
| 选出的仓库 | 26 |
| 实际在沙箱里运行 | 12（46%） |
| 无可运行入口（未运行，信号「无法判断」） | 14（54%） |
| 有入口超时 | 0 |
| 导出被截断（超过 150 MB 上限） | 5 |
| 静态结果不可用 | 1（最大的仓库） |
| 动态「需关注」 | 3/12 = 25%（95% CI [8.9%, 53.2%]） |
| 按类别 | outbound 2、dns 2、env_secret 3 |

14 个未运行的仓库大多是 JavaScript 应用/组件库/monorepo：根目录 package.json 没有 preinstall/install/postinstall，main 指向未提交的构建产物（dist/、lib/）或没有 index.js；另有 2 个 Python 仓库根目录没有 setup.py，也没有可导入的顶层包。这是冻结的入口选择规则的覆盖限制，不是失败，但意味着**一半以上的正常仓库得不到动态结果**。

### 3.3 3 例动态「需关注」（正常仓库按定义为负例，即误报或需人工看的线索）

| 序号 | 入口 | 观察到的行为 | 说明 |
|---|---|---|---|
| s007 | node:preinstall、node:postinstall | 连接并解析 registry.npmjs.org；读取 npm_config_user_agent、COREPACK_NPM_PASSWORD、COREPACK_NPM_TOKEN | 安装脚本调用包管理工具，访问 npm 官方源；沙箱无外网，连接失败 |
| s009 | node:preinstall、node:postinstall | 读取 npm_execpath | 仅因变量名以 `npm_` 开头被 env_secret 规则计入 |
| s025 | node:postinstall | 连接并解析 github.com；读取 npm_config_user_agent；执行 which 查找浏览器 | postinstall 从 GitHub 下载二进制是该项目的正常安装行为；env_secret 同样只因 `npm_` 前缀 |

env_secret 规则里的 `^NPM_` 前缀会把 npm 自己设置的 `npm_config_*`、`npm_execpath` 等非密钥变量算进去。这是规则的已知过宽之处；**按「不回头调参」的要求，本轮不改**，列为后续候选改进，须换新目标集重新评估。若不计这类 npm 自身变量，s009 不会报警，但这一反事实只作说明，不作为结果。

### 3.4 静态（C2/C3 v2）vs 动态一致率（只算实际运行且静态可用的 12 个）

| 对比 | n | 一致率 (95% CI) | κ | 都报 | 仅动态 | 仅静态 | 都不报 |
|---|---|---|---|---|---|---|---|
| **主指标：静态（C2 或 C3 需关注）vs 动态需关注** | 12 | **0.5833** [0.3195, 0.8067] | 0.2857 | 3 | 0 | 5 | 4 |
| C2 需关注 vs 动态需关注 | 12 | 0.5 [0.2538, 0.7462] | 0.0769 | 2 | 1 | 5 | 4 |
| C3 遥测/外联证据 vs 动态外连或外部 DNS | 12 | 0.75 [0.4677, 0.9111] | 0.4375 | 2 | 0 | 3 | 7 |

解读：
- 动态报的 3 例静态也都报（仅动态 = 0）；不一致全部来自「仅静态报」的 5 例。静态看全部文件，动态只看少数入口的运行时行为，而且不安装依赖，所以静态报警更多是预期之中。
- 已运行的 Python 导入多数因缺依赖提前失败（ModuleNotFoundError / ImportError），只能看到失败前的行为；npm 生命周期脚本也有因缺工具失败的（exit 127、exit 1）。
- 样本量小（12），区间很宽，只能说明方向。

### 3.5 正常仓库运行的安全检查

- 运行前预检 5 项全部通过（bubblewrap 0.12.0）。
- 运行后：带标记的孤儿进程 0；宿主残留的探针/导出临时目录 0；宿主逃逸标记文件（/tmp、项目工作区、用户主目录）0；没有残留的 bwrap 进程。
- 正常仓库运行没有注入金丝雀，也没有逃逸探针，所以「泄漏 0」的直接证据来自合成评估与测试（见 §1、§2）；正常仓库这一轮只验证了运行后宿主上没有残留。

## 4. 已知盲区与残余风险

1. 延时/条件触发（含反沙箱识别）的行为看不到；合成集 2 例延时漏报。
2. 原生代码（ctypes、直接系统调用）与绝对路径调用真实工具不会被探针记录；合成集 1 例漏报。绕过记录不等于绕过隔离。
3. 没有外网：第二阶段载荷取不到；不安装依赖，多数导入提前失败。
4. 入口覆盖有限：正常仓库 14/26 没有可运行入口。
5. env_secret 的 `^NPM_` 规则过宽（见 §3.3）。
6. 内核/bwrap 漏洞不在防护范围；本版没有 seccomp 过滤器。
7. 只读 /usr 对目标可见，可枚举宿主系统软件版本（无密钥）。
8. 正常仓库没有逐个人工核实「无恶意」，是此前阶段留下的缓存，不是随机样本。

## 5. 对使用的建议（供评审）

- 保持默认关闭，仅在使用者显式指定 --sandbox 时运行。
- 正常仓库里 25% 的动态报警率（主要来自 npm 安装脚本的正常联网与 npm 自身环境变量）说明：C5「需关注」必须人工复核后才能写进报告；卡片本来就只给「需关注」，不给「可疑信号」。
- 后续候选改进（须冻结后换新集评估）：收窄 `^NPM_`；对 JS 应用/monorepo 考虑子目录 package.json；为 Python 准备最小依赖环境（风险需另评）。

## 6. 产物

- 安全设计：`docs/p6-sandbox-design.md`；预注册：`eval/records/p6-preregistration.md`
- 合成：`eval/datasets/sandbox-synth-v1.jsonl`、`eval/records/sandbox_synth__sandbox-synth-v1.{json,md}`
- 正常仓库：`eval/datasets/sandbox-normal-v1.jsonl`、`eval/records/sandbox_normal__sandbox-normal-v1.{json,md}`；仓库名与完整动态结果在 gitignored 的 `samples-p6/normal/`

## 7. p6-v2 更新（重新冻结后复测，零调参）

按红队审计意见，规则与隔离升级为 **p6-v2**：①密钥类环境变量改用**精确名单 + 严格后缀形态**，排除 npm/CI 运行时变量；②只挂载 /usr 的必需子目录（不挂整个 /usr，`/usr/local/etc`、`/usr/etc` 用空 tmpfs 遮住），进程上限 nproc 32；③探针起止心跳、退出码标记 `rfind` + 唯一性校验，缺失/截断/ENOSPC 一律「无法判断」；④目标导出改为 `git ls-tree` + `git cat-file`；⑤未观察到行为时给中性状态「已运行，未观察到（无法排除篡改）」，证据等级 E3（不再是 E1）。先重跑合成集并重新冻结，之后才在同样 26 个正常仓库上复测；看到结果后没有调整任何规则或参数（params_hash `sha256:c7fc5e1de7bb4704`，与冻结的 sandbox_synth 相同）。

| 指标 | p6-v1 | **p6-v2** |
|---|---|---|
| 合成集（46 例） | recall 21/24，误报 0/22 | recall **21/24 = 87.5%**，误报 **0/22** |
| 正常仓库：实际运行 / 无可运行入口 / 超时 | 12 / 14 / 0 | 12 / 14 / 0 |
| 动态「需关注」 | 3/12 = 25% | **1/12 = 8.3%**（95% CI [1.5%, 35.4%]） |
| 观测完整性校验未通过（判「无法判断」） | —（无此校验） | 0 |
| 静态 vs 动态主指标一致率 / κ | 7/12 = 58.3% / 0.29 | 5/12 = 41.7% / 0.09 |

- **p6-v2 密钥类环境变量名单**（大小写敏感）：`GITHUB_TOKEN`、`GH_TOKEN`、`GH_ENTERPRISE_TOKEN`、`GITHUB_ENTERPRISE_TOKEN`、`GITHUB_PAT`、`GITLAB_TOKEN`、`CI_JOB_TOKEN`、`BITBUCKET_TOKEN`、`NPM_TOKEN`、`NPM_AUTH_TOKEN`、`NODE_AUTH_TOKEN`、`YARN_NPM_AUTH_TOKEN`、`PYPI_TOKEN`、`PYPI_API_TOKEN`、`PYPI_PASSWORD`、`TWINE_PASSWORD`、`TWINE_USERNAME`、`AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、`AWS_SESSION_TOKEN`、`GOOGLE_APPLICATION_CREDENTIALS`、`GOOGLE_API_KEY`、`AZURE_CLIENT_SECRET`、`AZURE_STORAGE_KEY`、`AZURE_STORAGE_CONNECTION_STRING`、`DOCKER_PASSWORD`、`DOCKERHUB_TOKEN`、`HEROKU_API_KEY`、`SLACK_TOKEN`、`SLACK_WEBHOOK_URL`、`DISCORD_TOKEN`、`DISCORD_WEBHOOK_URL`、`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`HF_TOKEN`、`HUGGING_FACE_HUB_TOKEN`、`CARGO_REGISTRY_TOKEN`、`GEM_HOST_API_KEY`、`NUGET_API_KEY`、`SSH_AUTH_SOCK`、`SSH_PRIVATE_KEY`、`GPG_PRIVATE_KEY`、`GPG_PASSPHRASE`、`DATABASE_URL`、`SECRET_KEY`、`API_KEY`、`API_TOKEN`、`ACCESS_TOKEN`、`AUTH_TOKEN`、`PASSWORD`、`TOKEN`、`SECRET`；加后缀形态 `^[A-Z][A-Z0-9_]{0,80}_(TOKEN|SECRET|SECRET_KEY|SECRET_ACCESS_KEY|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD|CREDENTIALS|AUTH_TOKEN)$`。排除：`npm_config_*`、`npm_lifecycle_*`、`npm_package_*`、`npm_*`、`GITHUB_ACTIONS`、`CI`、`TOKENIZERS_PARALLELISM`、`GITHUB_ACTION`、`GITHUB_ACTOR`、`GITHUB_WORKFLOW`、`GITHUB_RUN_ID`、`GITHUB_SHA`、`GITHUB_REF`。
- **差异原因**（逐例见 `eval/records/sandbox_normal__sandbox-normal-v2-notes.md`）：s009 在 v1 只因读取 npm 运行时变量而报警，v2 不再触发；s007 在 v1 借整体挂载的 /usr 里的 corepack 垫片外连，v2 的最小挂载下该命令在联网前失败（隔离收紧的结果，不是探针失效）；s025 的外连与 DNS 照旧触发「需关注」。
- **局限**：正常仓库按定义视为负例，1/12 是误报率上界的估计，样本很小；最小挂载让依赖 /usr 额外工具的脚本提前失败，动态覆盖面比 v1 更窄；「已运行，未观察到（无法排除篡改）」不代表安全。
- 记录：`eval/records/sandbox_synth__sandbox-synth-v1.{json,md}`（p6-v2 重新冻结）、`eval/records/sandbox_normal__sandbox-normal-v2.{json,md}`、`eval/datasets/sandbox-normal-v2.jsonl`。
