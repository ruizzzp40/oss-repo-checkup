# 评估记录：privacy_synth × privacy-synth-v2

- 检测项：C4 v2 合成：项目自身隐私声明（PRIVACY 文件或文档里以隐私为题、且有数据处理措辞的段落）
- 标注集：privacy-synth-v2，8 例（正例 3），来源 synthetic，哈希 sha256:7e018
- 参数（阈值）：{"max_files": 6000, "max_file_bytes": 1000000, "max_total_bytes": 80000000, "long_line": 2000, "b64_min_len": 200, "entropy_min_len": 40, "entropy_min": 4.6, "obfuscator_min_hits": 20, "c2_high_min_rules": 1, "rules_version": "p7-v2"}（params_hash sha256:61f44e35db4d2a9d）
- 代码版本：3a13b0a+dirty；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 1.0 [0.4385, 1.0] | 1.0 | 0.0 [0.0, 0.4345] | 3 | 0 | 5 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| api_heading | 不应报警 | 1 | 0 | 0.0 |
| changelog_privacy | 不应报警 | 1 | 0 | 0.0 |
| design_doc_privacy_middleware | 不应报警 | 1 | 0 | 0.0 |
| docs_telemetry_privacy | 应报警 | 1 | 1 | 1.0 |
| no_privacy | 不应报警 | 1 | 0 | 0.0 |
| privacy_file | 应报警 | 1 | 1 | 1.0 |
| readme_privacy_section | 应报警 | 1 | 1 | 1.0 |
| rfc_data_collection | 不应报警 | 1 | 0 | 0.0 |

## 失败案例（最多 20 条）

- 无

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
