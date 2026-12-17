# 评估记录：privacy_statement × privacy-v1-p7v2

- 检测项：C4 隐私声明存在性（PRIVACY 文件或文档隐私段落）vs 人工标注
- 标注集：privacy-v1-p7v2，30 例（正例 3），来源 manual，哈希 sha256:74c07
- 参数（阈值）：{"max_files": 6000, "max_file_bytes": 1000000, "max_total_bytes": 80000000, "long_line": 2000, "b64_min_len": 200, "entropy_min_len": 40, "entropy_min": 4.6, "obfuscator_min_hits": 20, "c2_high_min_rules": 1, "rules_version": "p7-v2"}（params_hash sha256:61f44e35db4d2a9d）
- 代码版本：3a13b0a+dirty；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.5 | 0.6667 [0.2077, 0.9385] | 0.5714 | 0.0741 [0.0206, 0.2337] | 2 | 2 | 25 | 1 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| has_privacy_statement | 应报警 | 3 | 2 | 0.6667 |
| no_privacy_statement | 不应报警 | 27 | 2 | 0.0741 |

## 失败案例（最多 20 条）

- r010（no_privacy_statement）：标注=不报警，检测=报警，score=1.0
- r011（no_privacy_statement）：标注=不报警，检测=报警，score=1.0
- r020（has_privacy_statement）：标注=报警，检测=未报警，score=0.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
