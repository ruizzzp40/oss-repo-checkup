# 评估标注集

## activity-v1（块 D：活跃与维护）

- `activity-candidates-v1.json`：候选清单（45 个），每个候选写明预期类别与理由（`why`）。预期类别在看到任何活动数据之前写定。
- `activity-v1.jsonl`：实际入库的 39 例。每例含：类别（healthy / stalled / abandoned）、类别子类（category）、标签来源（label_source）、标签理由（label_rationale）、README 声明摘录（如有）、采集日期、采集时的聚合特征（inputs）、git log 与 API 交叉核对结果。评估可离线重算。
- `activity-v1.excluded.json`：被剔除的 6 个候选及原因。

### 标签规则（只看外部客观事实，不看活动数据）
| 类别 | 规则 |
|---|---|
| abandoned_archived | GitHub API archived=true（维护者明确设为只读） |
| abandoned_notice | 未归档，但 README 顶部有弃用/不再维护声明 |
| stalled_notice | 未归档，README 顶部有维护模式/停止积极开发声明 |
| healthy | 组织名下、未归档、README 顶部无弃用/维护模式声明；理由为基金会或大厂托管的主流项目 |

采集时由脚本按上述规则核对预期类别；不一致的候选只剔除、不改类别，唯一例外是 archived=true 会把类别改为 abandoned。只收录组织（Organization）名下的仓库，避免个人账号；数据中不含 login、邮箱、姓名或用户 id，只有仓库名、聚合计数和声明摘录。

### 构成与剔除
- 39 例：healthy 20、stalled_notice 6、abandoned_archived 12、abandoned_notice 1（abandoned 合计 13）。
- 剔除 6 个：bower/bower（预期停更，但 README 顶部无维护模式声明，证据不足）；Polymer/polymer、apache/mesos（预期弃坑，但未归档且 README 顶部无弃用声明，证据不足）；kubernetes-retired/kube-aws、yui/yui3、sass/node-sass（元数据 HTTP 401，无法读取）。

### 局限
- 候选由作者挑选，样本量小，结果只说明方向，不是总体精度。
- “健康”类别没有按活动数据筛选，可能混入实际已冷清的项目。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
- stalled 只进入排序评估，不进入二分类混淆矩阵。


## profile-v1（块 B，30 项）

- 文件：`profile-candidates-v1.json`（候选、标签、理由、人工复核记录；标签在看到检测器输出前写定）、`profile-v1.jsonl`（采集结果：标签 + 分类所需的聚合输入 + 许可一致性 + 证据复核计数；不含路径与引文）、`profile-v1.excluded.json`（剔除记录）。
- 类别：open 8、source_available 8、open_core_cloud 7、closed_binary 7（均为公开项目的公开事实；无个人数据）。
- 剔除并按同类备选递补：n8n-io/n8n（克隆 600 秒超时 → 递补 cockroachdb/cockroach）、PostHog/posthog（git ls-tree 300 秒超时 → 递补 chatwoot/chatwoot）、Infisical/infisical（克隆超过 500MB 上限 → 递补 strapi/strapi）。
- 完整画像（含路径与短引文）只在被忽略的缓存目录 `cache-p3/profiles/`，不入库。
- 局限：样本小、由作者挑选；「开放度」本身有争议（Directus、Unity）；类别各 7–8 个，单类别精确率/召回率误差很大。

## v2 全新评估集（fresh，v2 方法冻结提交之后采集）
- fresh-competitors-p7.jsonl（A2 v2，12 个新目标 / 54 个公认竞品，目标以 t01–t12 表示）、fresh-p7-secrepo.jsonl（C2，30 个正常仓库）、fresh-p7-telemetry-absent.jsonl（C3，25 个）、fresh-p7-privacy.jsonl（C4，29 个）、fresh-stall-p7.jsonl（D4，65 个）。
- 仓库只以序号（fNNN、p7sNNN）或目标编号记录，不含真实仓库名；原始名单、克隆与缓存留在 gitignored 的 samples-p7/v2-eval/。
- telemetry_declared 新集为空：30 个新正常仓库中没有标为「文档声明遥测」的（absent 25、边界 5），因此没有该文件。
- 评估记录见 eval/records/*fresh* 与 eval/records/p7-summary-report.md（文件名沿用开发期编号）。

## 动态沙箱（C5）

- sandbox-synth-v1.jsonl：46 个可控合成样本（Python 13 正 12 负、Node 11 正 10 负），由 scripts/make_sandbox_synth.py 生成；恶意样本只对保留地址与 .invalid 域名发起尝试，只在无外网隔离沙箱里运行；不含任何真实恶意包。
  - **字节冻结说明**：该文件保持冻结时的原字节（哈希登记在 eval/frozen_thresholds.json 与评估记录里），因此其中逃逸探针样本仍含生成时的旧标记/金丝雀文件名前缀与几个具体宿主目录字面量（只是在沙箱里探测这些路径「是否可见/可写」）。发布前清理后的 scripts/make_sandbox_synth.py 已改为只探测通用宿主目录（/home、/root、/srv、/mnt、/media）、文件名用 orc- 前缀，且默认输出新版本文件（v2），不会覆盖 v1；因此用当前脚本重新生成的内容与 v1 字节不同，这是预期的。评估代码（oss_repo_checkup/eval/sandbox.py）同时识别两种文件名。
- sandbox-normal-v1.jsonl（冻结后生成）：26 个本机已缓存公开仓库（cache-p3/clones 与 samples-p7/v2-eval/clones，按预注册规则选出）的动态/静态特征，只存序号；仓库名在 gitignored 的 samples-p6/。见 eval/records/p6-sandbox-eval-report.md。
- sandbox-normal-v2.jsonl（规则 p6-v2 冻结并提交之后生成，零调参）：与 v1 相同的 26 个缓存仓库、相同序号，在 p6-v2 下重跑的动态/静态特征；0 次 API 调用、0 次新克隆。见 eval/records/sandbox_normal__sandbox-normal-v2.md 与同名 -notes.md。

## 不公开的数据、哈希登记与可验证性（集中说明）

### 不随公开仓库发布的数据

| 文件 / 目录 | 内容 | 为什么不公开 | 用途 |
|---|---|---|---|
| `popularity-v1.jsonl` | A4 热度标注集 41 例的逐日 star 序列与计数 | 逐日序列可对照公开历史再识别具体仓库；正例多为第三方启发式标出的**疑似**项，公开会构成点名 | `star_authenticity` 评估（记录已入库，只含聚合指标） |
| `competitors-v1.top.private.json`（原 `competitors-v1.top.json`） | A2 v1 评估时每个目标的前 10 名候选仓库名 | 含大量第三方仓库与个人账号句柄，与评估结论无关的点名 | 仅供本地复核 `competitor_recall` v1；`eval` 命令默认读取此私有路径 |
| `popularity-seeds.private.json`、`popularity-candidates-v1.private.json`、`popularity-gist-rows.private.json` | A4 人工挑选的种子仓库与来源说明、由种子生成的候选清单、第三方研究名单的私有副本 | 含真实项目名与疑似刷量来源 | `scripts/make_popularity_candidates.py` 只从这些 gitignored 文件读取实名清单，脚本本身不含任何项目名 |
| `samples-*/`、`cache*/` | 原始名单、浅克隆、API 缓存、序号 → 仓库名映射 | 含真实仓库名与原始数据 | 评估采集与复核；全部 gitignored |

以上文件都匹配 `.gitignore`（`*.private.json`、`popularity-v1.jsonl`、`samples*/`、`cache*/`），不在公开仓库中；外部读者无法用它们重算对应评估，只能读入库的评估记录。

### 字节哈希登记（`eval check` 会校验）

`eval/frozen_thresholds.json` 的 `_dataset_files` 登记了本目录下全部受版本控制文件（含各 README）的 SHA-256；`python -m oss_repo_checkup.eval check` 会逐个比对，任何字节变化都会让 CI 失败（新增数据集时用 `eval freeze-datasets` 登记，已冻结的数据集不得修改）。当前登记的数据文件：

| 文件 | SHA-256 |
|---|---|
| `activity-candidates-v1.json` | `ac60db12ae454e49ac82894ae87fbd18d2841f5563cc495ff14efe57586292f0` |
| `activity-v1.excluded.json` | `a36dac29a6fc1043befdb6685776a0e5acbb7698629492339918e97e464f4476` |
| `activity-v1.jsonl` | `97a5f4b05f8025f0495adad93a2e03fe4ccce8e317de30a880d269c31f6e1ce4` |
| `codesim-v1.jsonl` | `e7a3d5f00259cd7a4d4bf4973794e4a9117ad455fcc5a5bc56866b4999df1fc4` |
| `competitors-targets-v1.json` | `079eb4d12218ac8f4f3d9e74bb495a3e2fbd7919ef28cacf26af97c580c391d3` |
| `competitors-v1-p7v2.jsonl` | `d4c958ae7cff95ca3ea45b92e5a5c5b19812eb4b125645cd470ca89089eef05f` |
| `competitors-v1.jsonl` | `54d9463f655db0113f967d78064ba6f2cf550c9a5cf5f48b033ae1d2772662fa` |
| `fresh-competitors-p7.jsonl` | `8d84c0255ee42e70a2b484c1a052c64f8a923dcfcc8bfd7bfaf7e14d61305fc0` |
| `fresh-p7-privacy.jsonl` | `76e7ad353019744ff83ee1a3b27fa89af42ff44b8b5733c062f7c66cec33e60c` |
| `fresh-p7-secrepo.jsonl` | `58dc35960bf9687b376187f45d25552a109b10f2b51beb046177965f9926ff18` |
| `fresh-p7-telemetry-absent.jsonl` | `f0d4f245f3f9f816fb73d3cfc71a26cb9b81b7bf3a49919e47a6e6b787aa3d54` |
| `fresh-stall-p7.jsonl` | `9ee42e48f4f597a828fd6c3dcb7d9656305142909cea65a0e73c53a162d762a2` |
| `popularity-v1.excluded.json` | `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a` |
| `privacy-synth-v2.jsonl` | `355f2bcde6a0c9f0c0e8d048930fbf0a8d002119ab011ae9ff2ba56bbd987fc0` |
| `privacy-v1-p7v2.jsonl` | `d6a5c548abebc071e9f0a484adaf327bc546f9d14784eb469fe1fd6a4d95a018` |
| `privacy-v1.jsonl` | `eaabcf5ee9fb374c7c289414f7f5f56d9405c8f38fcb871efa487dc050e1c319` |
| `profile-candidates-v1.json` | `b99bf7a49794e0515eb0a2b69f973b4fba17a3dfe459f98a6f66e2b944534782` |
| `profile-v1.excluded.json` | `88e7bfe6ead8286a1ce2e7a0b7bdc20946dee19759191fef3e7170d06cb6a6f5` |
| `profile-v1.jsonl` | `a2ec98f305aa80add180e8f7c3be7539f8f91a4ab9a7ea746cca274d63eaac86` |
| `sandbox-normal-v1.jsonl` | `4084e958425a2d8597886bdf3055a0b0703b4c5d0bae90d4f770188aa7ef7f83` |
| `sandbox-normal-v2.jsonl` | `ece95a16ef91bbbb52cc397b5521f09ee709972c15d3afdbc3882b7231b922c2` |
| `sandbox-synth-v1.jsonl` | `32ed4af19bb0c6d500ab03487772b0e452c015b8ffbd8855ea496d8ee207bf8a` |
| `secpat-synth-v1.jsonl` | `241e7ce136bfa0635914cef2b8e275da0ad381b45f185bf1720c1a923d6977a4` |
| `secpat-synth-v2.jsonl` | `340cc3beff0002d38aa596e7a15a00784f4cbb881da36493cc557f14fc0ad78f` |
| `secrepo-v1-p7v2.jsonl` | `887c2cfb3967496fb9539b4cfbd49f7b5ecdf7129465529aeb1a8d2cbdca97f0` |
| `secrepo-v1.jsonl` | `2d10343fb1ea5b514a1f43991919f1b5421e5bdb63d75a18ddec95fd5213bc7e` |
| `stall-synth-v2.jsonl` | `51d40b74fb09468271d7dbea1a9d4557fe5044eb6143131ca60dad575be672de` |
| `telemetry-absent-v1-p7v2.jsonl` | `3ce648d0c1ada5512f14fe56c27223387edec2453715eef6ef2ce3d155c8f6e9` |
| `telemetry-absent-v1.jsonl` | `6c2b1b37442c37bb38ca66170a4a330183e28a50e8b3225a2d2d52f295676a58` |
| `telemetry-declared-v1-p7v2.jsonl` | `3bbe9c80a1a27a2439ca6a2c35ef6902cc428a9571673ced5391d811765b29ae` |
| `telemetry-declared-v1.jsonl` | `d30304f285ce5e92531bdb8a565dc30f33d9ea285fdf287ae69803314dcffce7` |
| `telsynth-v1.jsonl` | `cc5b3565f578fe9d35ab907ea9348d28cd2ff9e7ee900d824b2b13ace159140a` |
| `telsynth-v2.jsonl` | `974506039668c0cbfdfe4f18a01d0b0728e4b21ed66eb1d5db507897ac1822fc` |
| `vuln-consistency-v1.jsonl` | `e9da7a3df9d3ae7323f630bfb20a62e551deab30e841a30828ea93774ade0479` |
| `vuln-regression-cases.json` | `ff0b23decc872cf9d0ec1e236dc84b8cd23b15fb5d77224d5ab365634d107060` |
| `vuln-regression-v1.jsonl` | `d5c39049e90d0594f61603a238b7569ebf829d694bbcfb157fa651a344f52139` |

不公开文件的哈希（只登记在此，供作者本地核对；外部无法验证）：

| 文件 | SHA-256 | 说明 |
|---|---|---|
| `competitors-v1.top.json` → `competitors-v1.top.private.json` | `cc08c75c3f027bf3b2a9a3483889b3dc3f73a632d4db82abe06c8f36c7818314` | 停止追踪前的最后版本，与本地私有副本字节相同 |
| `popularity-v1.jsonl` | `8720ed8c8db4e2d0b34710ed5ed46b7e9df8196d9e78c8013ec50ad5ee51e1e6` | 停止追踪前的最后版本，与本地副本字节相同 |
| `popularity-seeds.private.json` | `f1ca20ce38d49ebdc6b72711e662760518e8a1235e94b18da34e2172791df8be` | 当前本地版本 |

评估记录里的「哈希 sha256:xxxxx」是加载器对数据集内容计算的短哈希（不是文件字节哈希），用于把记录与数据集版本对应起来。

### `sandbox-synth-v1.jsonl` 字节冻结与探针路径

- `sandbox-synth-v1.jsonl` 保持冻结时的原字节（SHA-256 见上表），不做任何清理。其中逃逸探针样本仍含生成时的旧标记/金丝雀文件名前缀，以及开发机上几个具体的宿主目录字面量（一个家目录、两个工作目录）：这些样本只在无外网、只读的沙箱里探测这些路径「是否可见/可写」，不读取宿主数据；v1 合成样本里还有 2 例逃逸探针对公共 DNS 地址 `1.1.1.1` 发起连接尝试，在 `--unshare-net` 的沙箱里不可达。
- 当前的 `scripts/make_sandbox_synth.py` 与 `oss_repo_checkup/eval/sandbox.py` 不含任何开发机路径字面量：只探测通用宿主目录（/home、/root、/srv、/mnt、/media），文件名用 `orc-` 前缀，网络目标改用 RFC 5737 文档地址 `192.0.2.1`，默认输出新版本文件，不会覆盖 v1。
- 沙箱探针本身位于 `oss_repo_checkup/data/sandbox_probes/`（Python 审计钩子、Node 预加载、网络工具替身），运行时只读挂载为沙箱内的 `/probe`；探针日志写在沙箱内 tmpfs 的 `/work/_audit.jsonl`。

### 冻结宣称能验证到什么程度

公开仓库以**一次干净的初始提交**发布，开发期间的各次冻结提交（以及它们的提交时间）不随之公开。因此外部读者**无法独立验证**「先冻结方法、后采集数据」的历史时间顺序，只能核对：①当前默认参数与 `eval/frozen_thresholds.json` 里的参数哈希一致；②已登记数据集的字节哈希一致；③评估记录里写明的规则版本、参数哈希与当前代码一致。评估记录里出现的开发期提交号只供作者内部追溯。
