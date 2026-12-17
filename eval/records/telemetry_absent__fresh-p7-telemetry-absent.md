# 评估记录：telemetry_absent × fresh-p7-telemetry-absent

- 检测项：C3 无遥测项目：静态发现遥测证据即为误报（label 全为不报警）
- 标注集：fresh-p7-telemetry-absent，25 例（正例 0），来源 manual，哈希 sha256:151b0
- 参数（阈值）：{"max_files": 6000, "max_file_bytes": 1000000, "max_total_bytes": 80000000, "long_line": 2000, "b64_min_len": 200, "entropy_min_len": 40, "entropy_min": 4.6, "obfuscator_min_hits": 20, "c2_high_min_rules": 1, "rules_version": "p7-v2"}（params_hash sha256:61f44e35db4d2a9d）
- 代码版本：fa339b0；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.0 | None None | None | 0.12 [0.0417, 0.2996] | 0 | 3 | 22 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| no_telemetry_declaration | 不应报警 | 25 | 3 | 0.12 |

## 失败案例（最多 20 条）

- f008（no_telemetry_declaration）：标注=不报警，检测=报警，score=1.0
- f013（no_telemetry_declaration）：标注=不报警，检测=报警，score=2.0
- f024（no_telemetry_declaration）：标注=不报警，检测=报警，score=2.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
