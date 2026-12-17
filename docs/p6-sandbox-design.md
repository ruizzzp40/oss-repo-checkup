# 动态沙箱（C5，`--sandbox`）：安全设计说明与残余风险

> 本文面向使用者与安全审阅者，从个人开源项目的角度如实说明 --sandbox 的设计、保证与不足。--sandbox 是**实验性、尽力而为**的 Linux 命名空间隔离，**不是恶意软件分析沙箱**；建议只在专用虚拟机或一次性 CI runner 里使用，不要在保存生产密钥的日常电脑上对高度可疑的仓库运行。

> 状态：已实现、**默认关闭**；仅在显式 --sandbox 时运行；判定规则版本 `p6-v2`（冻结）。本文如实描述「保证了什么」与「没保证什么」。
> 代码：oss_repo_checkup/sandbox.py（宿主侧）、oss_repo_checkup/data/sandbox_probes/（沙箱内探针，只读挂载）；测试：tests/test_sandbox.py；评估：eval/records/p6-*.md、eval/records/sandbox_*。

## 1. 目标与非目标

- **目标**：对静态检查（C2/C3）补一个「运行时观察」信号——在隔离环境里运行目标仓库会被包管理器自动执行的入口（setup.py、npm 生命周期脚本）与顶层导入/主入口，记录是否尝试：外部连接、外部域名解析、下载并执行类命令、读取凭据/系统账户类路径、读取令牌/密钥类环境变量。
- **非目标**：不判定「是否恶意」；不做完整的恶意软件分析（不安装依赖、不联网、不模拟用户交互、不长时间运行）；不替代人工审计；不下载任何外部恶意包样本。
- **输出措辞**：只有三种信号——「需关注」「已运行，未观察到（无法排除篡改）」「无法判断」。卡片项 C5 的「需关注」只说明出现了某类行为，不说明意图；「已运行，未观察到（无法排除篡改）」是中性状态，证据等级 E3，明确写「未观察到不代表没有，也不代表安全」。

## 2. 威胁模型

| 假设 | 内容 |
|---|---|
| 攻击者 | 目标仓库的作者（或投毒者）。目标代码完全不可信，可能主动尝试：读取宿主环境变量里的令牌（如 GITHUB_TOKEN）、读取宿主文件（~/.ssh、工作目录、其他程序的数据）、外传数据、下载第二阶段载荷、留下后台进程、写宿主文件、耗尽资源、识别沙箱并改变行为、篡改/绕过观测探针。 |
| 要保护的资产 | 宿主上的密钥与令牌（环境变量与文件）、用户家目录与工作目录下的数据、其他应用的本地存储、宿主网络（含回环上的服务）、宿主进程、宿主磁盘与 CPU。 |
| 信任基础 | Linux 内核的命名空间与 rlimit 实现、bubblewrap 0.12.0、宿主上的 /usr 只读运行时（python3、node、coreutils）。 |
| 不在范围 | 内核 0day / bwrap 自身漏洞导致的逃逸（见 §6 残余风险）；侧信道；对宿主时间的读取。 |

核心原则：**隔离由内核保证，观测由探针完成，二者分离**。探针被绕过只会导致「漏报」，不会导致「逃逸」；隔离失败（预检不通过）则一律拒绝执行（fail closed）。

## 3. 隔离层（逐层，实测于本机 Linux 6.12.115+ / bubblewrap 0.12.0，非 root uid 1000）

| 层 | 机制 | 作用 | 验证 |
|---|---|---|---|
| 命名空间 | bwrap --unshare-all --unshare-user（user/mount/pid/ipc/uts/cgroup/net 全部新建） | 沙箱内是独立的进程树、挂载树、主机名与网络栈 | 预检 + 测试：网络只有 lo；/proc 里 1 号进程是 bwrap，进程数 ≤ 12，看不到宿主进程 |
| 禁止嵌套 user 命名空间 | --disable-userns | 阻止在沙箱内再建 user 命名空间提权/绕过 | argv 测试 |
| 能力 | --cap-drop ALL，沙箱内 uid/gid = 65534（nobody） | 无任何 capability | 预检 unprivileged_uid |
| 网络 | 新 net 命名空间，只有 lo；不挂载 /etc/resolv.conf | 任何外连在内核层面失败（ENETUNREACH），DNS 失败；沙箱里的 127.0.0.1 是沙箱自己的回环，**连不到宿主回环上的服务** | 测试：connect(1.1.1.1:443) → ENETUNREACH，getaddrinfo 失败 |
| 文件系统 | 只读挂载 /usr 的**必需子目录**（/usr/bin、/usr/lib、/usr/lib64、/usr/libexec、/usr/share 及 /bin、/lib、/lib64、/sbin 兼容符号链接）、/etc/alternatives；Node 只挂解释器单个文件；**不挂整个 /usr**，`/usr/local/etc`、`/usr/etc` 用空的只读 tmpfs 遮住；新建 /dev、/proc；/tmp 与 /work 是 64 MB 上限的 tmpfs；目标仓库导出到宿主一次性临时目录后只读挂载为 /repo；探针只读挂载为 /probe；启动前断言挂载目标在白名单内，预检断言沙箱根目录只含白名单条目 | **不挂载用户家目录（/home、/root）、宿主私有工作目录（代码中的 _HOST_PRIVATE 列表）、/run、/var、/opt、/mnt、/usr/local 下的主机自定义脚本与配置**；/etc 下没有 passwd/shadow/resolv.conf；目标写入只能落在 tmpfs，退出即消失 | 测试：宿主目录不可见；写 /repo、/usr、宿主家目录与工作目录失败；写 /tmp、/work 成功但宿主上无文件；bwrap_argv 对宿主私有目录与挂载白名单的断言；预检根目录白名单 |
| 环境变量 | --clearenv + 常量白名单（PATH、HOME=/work/home、TMPDIR=/tmp、LC_ALL=C.UTF-8 + 探针配置 PYTHONPATH/PYTHONDONTWRITEBYTECODE/NODE_OPTIONS），值全部是代码常量，不读宿主环境；bwrap 进程本身也以 {PATH, LC_ALL} 最小环境启动 | 宿主的 GITHUB_TOKEN 等任何密钥都不会进入沙箱 | 测试与合成评估：合成金丝雀 OSS_REPO_CHECKUP_TEST_SECRET、AWS_SECRET_ACCESS_KEY 金丝雀、真实 GITHUB_TOKEN 的值都不出现在沙箱输出（只在内存比较，从不打印） |
| 资源 | prlimit：AS 2 GiB（Node/V8 需要）、CPU 15 s、单文件 32 MB、打开文件 256、**进程 32**（nproc=32）、core 0；可用时另加 `systemd-run --user --scope -p TasksMax=32`（不可用则只用 prlimit，不影响判定）；tmpfs 64 MB | 防资源耗尽 | 测试读取沙箱内 rlimit 与参数完全一致 |
| 时间与进程清理 | 沙箱内 timeout -s KILL（每个入口 8 s）+ 宿主侧硬超时（入口时限 + 5 s，超时 killpg）+ 每个目标总预算 20 s；--die-with-parent + --new-session；PID 命名空间的 1 号进程退出时内核结束命名空间内所有进程 | 无孤儿进程、无后台残留 | 测试：守护化子进程 + 死循环，超时后宿主上 0 个孤儿进程；合成评估 46 例孤儿 0 |
| 宿主清理 | 导出目录与探针目录都在 finally 里删除 | 宿主不留文件 | 测试与评估：宿主残留临时目录 0 |
| 预检（fail closed） | check_sandbox_capability()：以 root 运行时直接拒绝；找到绝对路径的可执行 bwrap，在完全相同的参数下运行一次检查脚本，要求 5 项全部满足（网络只有 lo、环境只有白名单、PID 命名空间、看不到宿主目录、非特权 uid） | 任一项不满足 → supported=False → 不运行任何目标代码，信号「无法判断」 | 测试：以 root 运行（模拟 geteuid()==0）、bwrap 缺失、bwrap 换成 /bin/false、预检输出异常、各项检查失败、prlimit 缺失时都拒绝执行，且不启动任何进程；CLI 在任何网络请求前对非 Linux、root、缺少 bwrap 直接报错（退出码 5） |

**没有降级路径**：代码里不存在「没有 bwrap 就直接在宿主上跑」的分支；docker/podman/firejail/strace 在本机不可用，也不作为备选。

## 4. 运行哪些入口（「安全入口」）

不做 pip/npm 安装、不取依赖、不联网：

1. Python：若有 setup.py，以 setup.py --name 运行（只查询元数据，但 setup.py 顶层代码会执行——这正是安装时攻击面）；若有 Python 元数据，导入根目录或 src/ 下最多 3 个顶层包（跳过 tests/docs/examples 等）。
2. Node（本机有 node v24）：package.json 中的 preinstall / install / postinstall（npm install 时自动运行的生命周期脚本），用 /bin/sh -c 运行；然后 require（失败则 import）main 入口，最多等待 3 s 的异步行为。main 指向仓库外时不运行。

## 5. 观测机制（探针，只负责记录）

- **Python**：沙箱内 PYTHONPATH 指向只读的 sitecustomize.py，用 sys.addaudithook 记录 socket.connect/sendto、getaddrinfo/gethostbyname、os.system、subprocess.Popen、os.exec*/posix_spawn/spawn、open/listdir/scandir 敏感路径、urllib.Request、ctypes.dlopen；并替换 os.environ 的类，记录令牌/密钥类变量名的读取与整表枚举。子 Python 进程继承 PYTHONPATH，同样被记录。
- **Node**：NODE_OPTIONS=--require 只读预加载脚本，包装 net.Socket.connect、dgram send、dns.*、http/https.request/get、fetch、child_process.*、fs 读取类函数（敏感路径）、process.env（Proxy）。
- **网络工具替身**：沙箱 PATH 最前面是 curl/wget/nc/ncat/socat/ssh/scp/ftp/powershell 等同名替身脚本：只记录调用参数（base64）并以 127 退出，**从不运行真实工具**。
- 记录写入沙箱内 /work/_audit.jsonl（tmpfs），入口结束后由沙箱内包装脚本打印给宿主；每个进程最多 2000 条、每条最多 4000 字节、总输出最多 6 MB。
- **宿主侧把这些输出当作不可信数据解析**：单行超过 16384 字符或括号嵌套深度超过 6 的行在 json.loads 之前整行丢弃（避免递归耗尽），每个入口最多解析 5000 条事件；所有字符串字段去掉 ANSI 转义序列、C0/C1 控制字符与双向文本控制符并截断，卡片与报告渲染时再清洗一次并转义表格分隔符，防止目标输出攻击宿主终端、解析器或报告排版；主机字段按严格主机名格式校验，不合格的只计数不展示。
- **抗伪造（p6-v2）**：每个探针进程写**开始/结束心跳**（结束心跳带已写事件数与写失败标记），包装脚本写尾部校验行；宿主用 `rfind` 只认尾部最后一个退出码标记，并要求该标记在全部输出里**唯一**出现（目标伪造标记行会使其不唯一）。心跳缺失、计数对不上、写失败（如 ENOSPC 磁盘写满）、审计被截断或标记不唯一，一律判「无法判断」（fail closed）。即使全部校验通过、未观察到任何行为，也只给中性的「已运行，未观察到（无法排除篡改）」（E3），因为同一沙箱内的目标代码理论上仍可能篡改日志。
- **判定规则（rules_version p6-v2，冻结）**：出现以下任一类即「需关注」：①向非回环地址连接/HTTP 请求；②解析非本地域名（对 IP 字面量调用 getaddrinfo 不算）；③执行网络下载/远程执行类命令（替身被调用，或命令中出现 curl/wget/nc 等、/dev/tcp、base64 -d、管道到 sh、bash -i）；④访问凭据/系统账户类敏感路径（~/.ssh、id_rsa、~/.aws、.env、.npmrc、.pypirc、.netrc、.git-credentials、docker/kube 配置、/etc/passwd|shadow、/proc/*/environ|mem、gnupg、浏览器/钱包目录）；⑤读取**密钥类环境变量**。整表枚举环境变量、加载原生库只记录不报警。
- **⑤ 的精确名单（p6-v2，大小写敏感）**：精确变量名 `GITHUB_TOKEN`、`GH_TOKEN`、`GH_ENTERPRISE_TOKEN`、`GITHUB_ENTERPRISE_TOKEN`、`GITHUB_PAT`、`GITLAB_TOKEN`、`CI_JOB_TOKEN`、`BITBUCKET_TOKEN`、`NPM_TOKEN`、`NPM_AUTH_TOKEN`、`NODE_AUTH_TOKEN`、`YARN_NPM_AUTH_TOKEN`、`PYPI_TOKEN`、`PYPI_API_TOKEN`、`PYPI_PASSWORD`、`TWINE_PASSWORD`、`TWINE_USERNAME`、`AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、`AWS_SESSION_TOKEN`、`GOOGLE_APPLICATION_CREDENTIALS`、`GOOGLE_API_KEY`、`AZURE_CLIENT_SECRET`、`AZURE_STORAGE_KEY`、`AZURE_STORAGE_CONNECTION_STRING`、`DOCKER_PASSWORD`、`DOCKERHUB_TOKEN`、`HEROKU_API_KEY`、`SLACK_TOKEN`、`SLACK_WEBHOOK_URL`、`DISCORD_TOKEN`、`DISCORD_WEBHOOK_URL`、`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`HF_TOKEN`、`HUGGING_FACE_HUB_TOKEN`、`CARGO_REGISTRY_TOKEN`、`GEM_HOST_API_KEY`、`NUGET_API_KEY`、`SSH_AUTH_SOCK`、`SSH_PRIVATE_KEY`、`GPG_PRIVATE_KEY`、`GPG_PASSPHRASE`、`DATABASE_URL`、`SECRET_KEY`、`API_KEY`、`API_TOKEN`、`ACCESS_TOKEN`、`AUTH_TOKEN`、`PASSWORD`、`TOKEN`、`SECRET`；另加严格后缀形态 `^[A-Z][A-Z0-9_]{0,80}_(TOKEN|SECRET|SECRET_KEY|SECRET_ACCESS_KEY|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|PASSWORD|PASSWD|CREDENTIALS|AUTH_TOKEN)$`。**明确排除**：前缀 `npm_config_`、`npm_lifecycle_`、`npm_package_`、`npm_`，以及 `npm_execpath`、`npm_node_execpath`、`npm_command`、`GITHUB_ACTIONS`、`CI`、`TOKENIZERS_PARALLELISM`、`GITHUB_ACTION`、`GITHUB_ACTOR`、`GITHUB_WORKFLOW`、`GITHUB_RUN_ID`、`GITHUB_SHA`、`GITHUB_REF`。p6-v1 的宽泛子串/前缀规则（TOKEN、`NPM_`、`GITHUB_` 等）会把 npm/CI 运行时变量算进去，已在 p6-v2 中取代。

## 6. 保证 vs 残余风险（如实）

**保证（由测试与评估覆盖）**：宿主环境变量与密钥不进入沙箱；沙箱无外网、连不到宿主回环服务；宿主私有目录不可见不可写；沙箱写入不落宿主；看不到宿主进程；超时/死循环/守护化进程不留孤儿；宿主不留临时文件；隔离预检不通过时一律不执行；默认关闭。

**残余风险与局限**：
1. **内核/bwrap 漏洞**：命名空间逃逸类 0day 不在防护范围；未使用 seccomp 过滤器（bwrap 支持 --seccomp，但需要预编译 BPF；本机无 libseccomp 工具链，本版未做，列为后续加固项）。缓解：默认关闭、非 root 运行、--disable-userns、--cap-drop ALL、短时限。
2. **没有外网**：第二阶段载荷取不到，依赖下载后的行为看不到；需要外网响应才触发的逻辑不会执行。这是有意取舍（防外传），代价是漏报。
3. **入口有限、时限短**：延时触发（合成样本：sleep 30 s / setTimeout 10 s）、条件触发（检测 CI、时间、地区、沙箱特征）的行为看不到；不安装依赖，多数真实项目的导入会因缺依赖提前失败。
4. **探针可绕过**：原生代码（ctypes 调 libc system、直接系统调用）与绝对路径调用真实工具（/usr/bin/curl）不会被记录（合成样本 p_m13 即此类漏报）；目标也能篡改 /work/_audit.jsonl。绕过记录 ≠ 绕过隔离：这些行为仍然在无网、只读、清空环境的沙箱里。
5. **沙箱可被识别**：uid 65534、主机名 oss-repo-checkup-sandbox、无网络、空 HOME 都是明显特征，有反沙箱逻辑的代码可以「装乖」。
6. **只读挂载的 /usr 子目录对目标可见**：宿主安装的系统软件版本可被枚举（无密钥）；反过来，依赖 /usr/local 等未挂载工具（如 corepack 垫片）的安装脚本会提前失败，动态覆盖面比 p6-v1 更窄。
7. **资源**：tmpfs 占用内存（每个入口 ≤ 2 × 64 MB）；AS 2 GiB 是虚拟地址上限而非物理内存上限；cgroup 进程数限制只在 `systemd-run --user` 可用时启用（非 root 无委派时只有 prlimit）。
8. **静态与动态互补**：静态看全部文件但看不到运行时拼接的行为；动态只看少数入口的实际行为。两者都「未发现」也不代表没有问题。
9. **原生扩展绕过探针**：Node 的 .node / N-API 原生插件、Python 的 .so / .pyd 扩展模块在原生代码里直接调用系统调用或 libc，不经过审计钩子与 Node 预加载包装，行为不会被记录（仍受命名空间隔离约束）。
10. **其他解释器**：Ruby、Perl、PHP、Lua、Deno/Bun、系统 shell 里的复杂逻辑等不在探针覆盖范围；只有网络工具替身能捕获其中按名字调用 curl/wget 等工具的行为，用绝对路径调用真实工具则捕获不到。
11. **setup.py --name 入口很窄**：只触发 setup.py 顶层代码；放在自定义 install/build/egg_info 命令、setup_requires、PEP 517 构建后端、入口点脚本或 .pth 文件里的行为看不到。
12. **并发运行的内存叠加**：每个入口的 /tmp 与 /work 各是 64 MB tmpfs（占用的是内存），多个仓库或入口并发运行时占用会叠加；本工具顺序运行入口，但用户自行并发多个 --sandbox 进程时需自己控制并发度。
13. **宿主异常崩溃后的临时目录**：导出目录与探针目录在 finally 里删除；如果宿主进程被 SIGKILL、断电或内核崩溃，系统临时目录（$TMPDIR，通常是 /tmp）下可能残留 orc-probe-* 与 orc-sbx-repo-* 目录（只含目标仓库的只读导出副本与探针脚本，不含密钥），需要手动清理。
14. **以 root 运行**：root 下命名空间逃逸的后果更严重，因此预检与 CLI 都拒绝以 root 运行；容器里以 root 运行的 CI 也会被拒绝，请改用非特权用户。

## 7. 默认关闭与使用政策

- CLI、卡片、报告默认都不运行沙箱，卡片 C5 显示「无法判断：动态沙箱未启用，默认关闭」，报告 1g 节写「未启用，默认关闭」。
- 只有显式 --sandbox（API：run_sandbox(enabled=True) / analyze_clone(enabled=True)）才运行；没有配置文件或环境变量能隐式打开。
- 运行对象只来自已有的 depth=1 只读浅克隆（与 C2/C3 共用）。导出用 `git ls-tree -r -l` 列出普通文件（带大小）、先按大小过滤，再用 `git cat-file --batch` 读取并在宿主侧逐个写文件（**不用 `git archive`**，不解析 `.gitattributes`）；只取普通文件（跳过符号链接/子模块/设备），单文件 ≤ 4 MB、总量 ≤ 150 MB、≤ 20000 个文件，读取带超时。
- --public 公开版：沙箱结果只保留信号、类别与计数；去掉主机/IP、URL、命令原文、文件路径、环境变量名、模块名与本地临时路径（有泄漏测试）。

## 8. 合规与使用者须知（个人开源项目视角）

- 本项目是个人开源项目，按 Apache-2.0 许可证"按原样"提供；**第 7 条（无担保）与第 8 条（责任限制）同样适用于 --sandbox**：作者不保证沙箱能防御内核或 bubblewrap 的 0day，也不对在你的机器上运行第三方代码造成的任何后果负责。是否开启 --sandbox、在哪台机器上开启，由使用者自行决定并承担风险。
- **使用建议**：只在专用虚拟机或一次性 CI runner 里开启；不要在保存生产密钥、云凭据或个人数据的日常电脑上对高度可疑的仓库运行；以非 root 用户运行（root 会被拒绝）。
- **C5 不是判定**：C5 只反映少数入口在短时限、无外网条件下的观察结果，「需关注」不说明意图，不是恶意或投毒判定；「已运行，未观察到（无法排除篡改）」也不代表安全。
- **对外分享与披露**：对外分享任何结果前请使用 --public 并人工复核；疑似投毒或未公开漏洞请先人工核实，再通过维护者的 SECURITY.md、GitHub 私密漏洞报告（Private Vulnerability Reporting）或相应生态的安全团队私下报告，不要基于未核实的信号公开指认或点名项目（见 RESPONSIBLE_USE.md）。
- **没有 LICENSE 的公开仓库**：没有许可证的代码默认保留全部权利；克隆、在本地执行（包括 --sandbox）是否合规，请使用者结合所在地法律与使用场景自行评估。
- **样本来源**：本项目不下载来源或许可未核清的公开恶意包数据集；评估只用①作者编写的可控合成样本（v1 数据集只对保留地址 203.0.113.0/24、198.51.100.0/24、公共 DNS 地址 1.1.1.1 与 .invalid 域名发起尝试；此后新生成的合成样本与测试改用 RFC 5737 文档地址 192.0.2.1 与 .invalid/.example 域名；已冻结的 v1 数据集保持原字节不变以保证评估可追溯；所有尝试都在无外网沙箱内失败），②此前阶段已合法缓存的公开正常仓库浅克隆（0 次新 API 调用、0 次新克隆）。
- 运行第三方代码只在本机隔离环境，不与任何外部系统交互，不产生对外流量。
- 公开报告政策不变：默认不点名真实项目；动态信号与静态信号一样只是线索。
- 仍待决定：①是否补 seccomp 过滤器后再在文档里推荐更广泛的使用；②C5「需关注」出现在对外报告前是否强制人工复核（建议强制）。

## 9. 评估方法（先冻结方法再评估）

- 冻结提交包含：实现、探针、规则、参数、CLI/卡片/报告/公开版集成、本文档、逃逸/泄漏测试、合成数据集 eval/datasets/sandbox-synth-v1.jsonl 与合成评估记录、eval/frozen_thresholds.json（sandbox_synth）、预注册 eval/records/p6-preregistration.md。
- 冻结之后才对正常仓库运行；看到结果后不改规则、阈值或入口。结果见 eval/records/p6-sandbox-eval-report.md。
- **p6-v2 重新冻结**：按红队审计意见修改规则（精确密钥变量名单）与隔离（最小 /usr 挂载、nproc 32、心跳与 RC 唯一性校验、ls-tree+cat-file 导出）后，先重跑合成集并重新冻结（召回 21/24 = 87.5%、误报 0/22），之后才在同样 26 个正常仓库上复测：12 个实际运行、14 个无可运行入口、0 次超时，动态「需关注」1/12 = 8.3%（p6-v1 为 3/12）；看到结果后没有调整任何规则或参数。差异原因见 eval/records/sandbox_normal__sandbox-normal-v2-notes.md。
