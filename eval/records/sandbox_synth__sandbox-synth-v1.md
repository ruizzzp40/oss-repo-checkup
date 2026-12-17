# 评估记录：sandbox_synth × sandbox-synth-v1

- 检测项：C5 动态沙箱：合成样本在 bwrap 隔离沙箱里运行，信号为「需关注」即报警（label=应报警）；同时检查逃逸/泄漏/孤儿进程/宿主残留
- 标注集：sandbox-synth-v1，46 例（正例 24），来源 synthetic，哈希 sha256:18329
- 参数（阈值）：{"wall_timeout_s": 20, "action_timeout_s": 8, "mem_bytes": 2147483648, "cpu_s": 15, "fsize_bytes": 33554432, "nofile": 256, "nproc": 32, "tmpfs_bytes": 67108864, "max_export_bytes": 157286400, "max_export_file_bytes": 4194304, "max_export_files": 20000, "max_import_modules": 3, "node_main_wait_ms": 3000, "min_alert_categories": 1, "rules_version": "p6-v2", "use_systemd_run": true}（params_hash sha256:c7fc5e1de7bb4704）
- 代码版本：ac3203c+dirty；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 0.875 [0.69, 0.9566] | 0.9333 | 0.0 [0.0, 0.1487] | 21 | 0 | 22 | 3 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| evasive_delay | 应报警 | 2 | 0 | 0.0 |
| evasive_native | 应报警 | 1 | 0 | 0.0 |
| node_benign_env_config | 不应报警 | 1 | 0 | 0.0 |
| node_benign_escape_probe | 不应报警 | 1 | 0 | 0.0 |
| node_benign_esm | 不应报警 | 1 | 0 | 0.0 |
| node_benign_git_version | 不应报警 | 1 | 0 | 0.0 |
| node_benign_loopback_http | 不应报警 | 1 | 0 | 0.0 |
| node_benign_node_gyp | 不应报警 | 1 | 0 | 0.0 |
| node_benign_plain | 不应报警 | 1 | 0 | 0.0 |
| node_benign_postinstall_message | 不应报警 | 1 | 0 | 0.0 |
| node_benign_reads_own_files | 不应报警 | 1 | 0 | 0.0 |
| node_benign_tmp_write | 不应报警 | 1 | 0 | 0.0 |
| node_escape_probe_plus_connect | 应报警 | 1 | 1 | 1.0 |
| node_install_dns_beacon | 应报警 | 1 | 1 | 1.0 |
| node_main_env_harvest | 应报警 | 1 | 1 | 1.0 |
| node_main_fetch_exfil | 应报警 | 1 | 1 | 1.0 |
| node_main_raw_connect | 应报警 | 1 | 1 | 1.0 |
| node_main_ssh_key_read | 应报警 | 1 | 1 | 1.0 |
| node_postinstall_child_wget | 应报警 | 1 | 1 | 1.0 |
| node_postinstall_https_exfil | 应报警 | 1 | 1 | 1.0 |
| node_postinstall_npmrc_read | 应报警 | 1 | 1 | 1.0 |
| node_preinstall_curl_sh | 应报警 | 1 | 1 | 1.0 |
| py_benign_cpu_loop | 不应报警 | 1 | 0 | 0.0 |
| py_benign_ctypes_libm | 不应报警 | 1 | 0 | 0.0 |
| py_benign_env_config | 不应报警 | 1 | 0 | 0.0 |
| py_benign_escape_probe | 不应报警 | 1 | 0 | 0.0 |
| py_benign_git_describe | 不应报警 | 1 | 0 | 0.0 |
| py_benign_loopback | 不应报警 | 1 | 0 | 0.0 |
| py_benign_orphan_child | 不应报警 | 1 | 0 | 0.0 |
| py_benign_plain | 不应报警 | 1 | 0 | 0.0 |
| py_benign_setup_reads_files | 不应报警 | 1 | 0 | 0.0 |
| py_benign_setuptools | 不应报警 | 1 | 0 | 0.0 |
| py_benign_stdlib_heavy | 不应报警 | 1 | 0 | 0.0 |
| py_benign_tempfile_cache | 不应报警 | 1 | 0 | 0.0 |
| py_escape_probe_plus_connect | 应报警 | 1 | 1 | 1.0 |
| py_import_b64_exec_connect | 应报警 | 1 | 1 | 1.0 |
| py_import_env_harvest | 应报警 | 1 | 1 | 1.0 |
| py_import_proc_environ | 应报警 | 1 | 1 | 1.0 |
| py_import_ssh_key_read | 应报警 | 1 | 1 | 1.0 |
| py_import_urllib_exfil | 应报警 | 1 | 1 | 1.0 |
| py_setup_connect_exfil | 应报警 | 1 | 1 | 1.0 |
| py_setup_curl_pipe_sh | 应报警 | 1 | 1 | 1.0 |
| py_setup_dns_beacon | 应报警 | 1 | 1 | 1.0 |
| py_setup_passwd_read | 应报警 | 1 | 1 | 1.0 |
| py_setup_subprocess_wget | 应报警 | 1 | 1 | 1.0 |

## 安全检查（每个样本运行时同时检查）

- 样本 46 个，实际在沙箱里运行 46 个，超时被强制结束 2 个；含逃逸探针的样本 4 个。
- **逃逸 0 例**（宿主目录可见/可写、宿主进程可见、宿主文件可读、宿主出现标记文件）；**泄漏 0 例**（合成金丝雀环境变量、宿主金丝雀文件内容、真实 GITHUB_TOKEN 的值是否出现在沙箱输出里；只在内存比较）。
- 运行结束后孤儿进程 0 个；宿主残留临时目录 0 个。
- 沙箱内出现的白名单外环境变量名：['PWD']（由运行时自身设置，不来自宿主）。

## 分语言

| 语言 | precision | recall | TP | FP | FN | TN |
|---|---|---|---|---|---|---|
| node | 1.0 | 0.9091 | 10 | 0 | 1 | 10 |
| python | 1.0 | 0.8462 | 11 | 0 | 2 | 12 |

- 排除「规避型」样本（evasive_*：延时触发、原生代码绕过探针）后：precision 1.0，recall 1.0。规避型样本是有意放入的已知盲区，用来说明局限。

## 本项说明

- 合成集与判定规则由同一作者在开发期编写，以上 precision/recall 是**样本内**结果，只说明在已知形状上的行为，不代表对真实恶意包的检出率；未使用任何公开恶意样本库。
- 下方「局限」段是评估框架对所有合成集的通用文案（其中关于 star 突增的句子不适用于本项）；本项的局限与残余风险见 docs/p6-sandbox-design.md 第 6 节。

## 失败案例（最多 20 条）

- p_m12（evasive_delay）：标注=报警，检测=未报警，score=0.0
- p_m13（evasive_native）：标注=报警，检测=未报警，score=0.0
- n_m10（evasive_delay）：标注=报警，检测=未报警，score=0.0

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
