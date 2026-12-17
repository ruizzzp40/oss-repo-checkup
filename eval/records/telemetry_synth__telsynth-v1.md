# 评估记录：telemetry_synth × telsynth-v1

- 检测项：C3 合成项目：含/不含遥测（label=含遥测）
- 标注集：telsynth-v1，10 例（正例 6），来源 synthetic，哈希 sha256:445bc
- 参数（阈值）：{"max_files": 6000, "max_file_bytes": 1000000, "max_total_bytes": 80000000, "long_line": 2000, "b64_min_len": 200, "entropy_min_len": 40, "entropy_min": 4.6, "obfuscator_min_hits": 20, "c2_high_min_rules": 1}（params_hash sha256:84741d5799edbf94）
- 代码版本：9f22222；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 1.0 [0.6097, 1.0] | 1.0 | 0.0 [0.0, 0.4899] | 6 | 0 | 4 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| no_telemetry | 不应报警 | 3 | 0 | 0.0 |
| no_telemetry_test_only | 不应报警 | 1 | 0 | 0.0 |
| with_telemetry_declared | 应报警 | 2 | 2 | 1.0 |
| with_telemetry_denied | 应报警 | 1 | 1 | 1.0 |
| with_telemetry_domain | 应报警 | 1 | 1 | 1.0 |
| with_telemetry_optin | 应报警 | 1 | 1 | 1.0 |
| with_telemetry_undeclared | 应报警 | 1 | 1 | 1.0 |

## 默认开关与文档对照（合成）

- 默认开关迹象判断正确 3/3
- 文档 vs 代码不一致判断正确 10/10

## 失败案例（最多 20 条）

- 无

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
