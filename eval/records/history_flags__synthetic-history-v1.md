# 评估记录：history_flags × synthetic-history-v1

- 检测项：A1 历史特征：压缩成单提交 / 导入式历史 / 大批相同时间戳（只说明「有此特征」，不说明动机）
- 标注集：synthetic-history-v1，400 例（正例 175），来源 synthetic，哈希 sha256:3e99e
- 参数（阈值）：{"k": 16, "w": 10, "min_shared": 100, "contain_min": 0.5, "max_files": 400, "max_file_bytes": 200000, "min_file_bytes": 200, "max_total_bytes": 8000000, "import_days": 30, "same_ts_share": 0.5, "min_commits": 3}（params_hash sha256:35f809bac6777904）
- 代码版本：00f29c7；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 1.0 [0.9785, 1.0] | 1.0 | 0.0 [0.0, 0.0168] | 175 | 0 | 225 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| imported | 应报警 | 69 | 69 | 1.0 |
| mass-same-ts | 应报警 | 47 | 47 | 1.0 |
| organic | 不应报警 | 188 | 0 | 0.0 |
| squashed | 应报警 | 59 | 59 | 1.0 |
| young-normal | 不应报警 | 37 | 0 | 0.0 |

## 失败案例（最多 20 条）

- 无

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
