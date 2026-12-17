# 评估记录：code_pattern_synth × secpat-synth-v2

- 检测项：C2 合成样本：高置信规则命中（label=应报警）
- 标注集：secpat-synth-v2，36 例（正例 19），来源 synthetic，哈希 sha256:49ace
- 参数（阈值）：{"max_files": 6000, "max_file_bytes": 1000000, "max_total_bytes": 80000000, "long_line": 2000, "b64_min_len": 200, "entropy_min_len": 40, "entropy_min": 4.6, "obfuscator_min_hits": 20, "c2_high_min_rules": 1, "rules_version": "p7-v2"}（params_hash sha256:61f44e35db4d2a9d）
- 代码版本：3a13b0a+dirty；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 0.9474 [0.7536, 0.9906] | 0.973 | 0.0 [0.0, 0.1843] | 18 | 0 | 17 | 1 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| benign_base64_asset | 不应报警 | 1 | 0 | 0.0 |
| benign_ci | 不应报警 | 1 | 0 | 0.0 |
| benign_doc_curl_sh | 不应报警 | 1 | 0 | 0.0 |
| benign_dockerfile | 不应报警 | 1 | 0 | 0.0 |
| benign_env_token | 不应报警 | 1 | 0 | 0.0 |
| benign_minified | 不应报警 | 1 | 0 | 0.0 |
| benign_npm_build | 不应报警 | 1 | 0 | 0.0 |
| benign_plain | 不应报警 | 1 | 0 | 0.0 |
| benign_setup | 不应报警 | 1 | 0 | 0.0 |
| benign_test_fixture | 不应报警 | 1 | 0 | 0.0 |
| benign_vendor | 不应报警 | 1 | 0 | 0.0 |
| benign_wallet_lib | 不应报警 | 1 | 0 | 0.0 |
| bundled_chunk | 不应报警 | 1 | 0 | 0.0 |
| commented_install | 不应报警 | 1 | 0 | 0.0 |
| credential_exfil | 应报警 | 4 | 3 | 0.75 |
| decode_exec | 应报警 | 4 | 4 | 1.0 |
| dockerfile_unknown_host | 应报警 | 1 | 1 | 1.0 |
| download_exec_code | 应报警 | 1 | 1 | 1.0 |
| install_download_exec | 应报警 | 5 | 5 | 1.0 |
| json_parse_pipe | 不应报警 | 1 | 0 | 0.0 |
| lifecycle_runs_bundled_payload | 应报警 | 1 | 1 | 1.0 |
| obfuscated | 应报警 | 2 | 2 | 1.0 |
| official_installer_devcontainer | 不应报警 | 1 | 0 | 0.0 |
| official_installer_dockerfile | 不应报警 | 1 | 0 | 0.0 |
| workflow_unknown_host | 应报警 | 1 | 1 | 1.0 |

## 失败案例（最多 20 条）

- m16（credential_exfil）：标注=报警，检测=未报警，score=0.0

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
