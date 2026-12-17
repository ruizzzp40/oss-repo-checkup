# 评估记录：name_alike × synthetic-names-v1

- 检测项：A3 名称近似/仿冒式命名（分隔符/同形字符/编辑距离/诱导词）
- 标注集：synthetic-names-v1，400 例（正例 188），来源 synthetic，哈希 sha256:ca81d
- 参数（阈值）：{"edit1_min_len": 4, "edit2_min_len": 9, "recent_push_days": 90, "dormant_days": 365, "active_min_days_after_create": 30, "new_candidate_days": 180}（params_hash sha256:7df54b74614404e4）
- 代码版本：855711d；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.8393 | 1.0 [0.98, 1.0] | 0.9126 | 0.1698 [0.1253, 0.2261] | 188 | 36 | 176 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| legit-ecosystem | 不应报警 | 91 | 0 | 0.0 |
| legit-near-name | 不应报警 | 44 | 36 | 0.8182 |
| squat-edit1 | 应报警 | 35 | 35 | 1.0 |
| squat-homoglyph | 应报警 | 51 | 51 | 1.0 |
| squat-lure | 应报警 | 48 | 48 | 1.0 |
| squat-separator | 应报警 | 54 | 54 | 1.0 |
| unrelated | 不应报警 | 77 | 0 | 0.0 |

## 失败案例（最多 20 条）

- nm-0002（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0009（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0025（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0030（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0032（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0042（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0044（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0065（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0084（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0098（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0115（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0120（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0158（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0190（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0231（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0232（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0244（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0246（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0254（legit-near-name）：标注=不报警，检测=报警，score=1.0
- nm-0258（legit-near-name）：标注=不报警，检测=报警，score=1.0

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
