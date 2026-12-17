# 评估记录：code_similarity × codesim-v1

- 检测项：A1 代码指纹相似度（winnowing 包含度）：改名/重排/删注释/标识符重命名/子集拷贝 vs 独立实现
- 标注集：codesim-v1，114 例（正例 48），来源 public-known, synthetic，哈希 sha256:70742
- 参数（阈值）：{"k": 16, "w": 10, "min_shared": 100, "contain_min": 0.5, "max_files": 400, "max_file_bytes": 200000, "min_file_bytes": 200, "max_total_bytes": 8000000, "import_days": 30, "same_ts_share": 0.5, "min_commits": 3}（params_hash sha256:35f809bac6777904）
- 代码版本：00f29c7；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 0.7292 [0.59, 0.8343] | 0.8434 | 0.0 [0.0, 0.055] | 35 | 0 | 66 | 13 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| copy-moved-renamed | 应报警 | 12 | 12 | 1.0 |
| copy-obfuscated | 应报警 | 12 | 12 | 1.0 |
| mix-half | 应报警 | 12 | 8 | 0.6667 |
| mix-third | 应报警 | 12 | 3 | 0.25 |
| neg-cross-lang | 不应报警 | 53 | 0 | 0.0 |
| neg-same-lang | 不应报警 | 13 | 0 | 0.0 |

## 失败案例（最多 20 条）

- cs-003（mix-half）：标注=报警，检测=未报警，score=0.35
- cs-004（mix-third）：标注=报警，检测=未报警，score=0.2
- cs-008（mix-third）：标注=报警，检测=未报警，score=0.41
- cs-016（mix-third）：标注=报警，检测=未报警，score=0.39
- cs-019（mix-half）：标注=报警，检测=未报警，score=0.44
- cs-020（mix-third）：标注=报警，检测=未报警，score=0.33
- cs-027（mix-half）：标注=报警，检测=未报警，score=0.43
- cs-028（mix-third）：标注=报警，检测=未报警，score=0.36
- cs-032（mix-third）：标注=报警，检测=未报警，score=0.35
- cs-036（mix-third）：标注=报警，检测=未报警，score=0.35
- cs-040（mix-third）：标注=报警，检测=未报警，score=0.38
- cs-043（mix-half）：标注=报警，检测=未报警，score=0.48
- cs-044（mix-third）：标注=报警，检测=未报警，score=0.31

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
