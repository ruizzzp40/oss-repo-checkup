# 评估记录：fork_class × synthetic-forks-v1

- 检测项：A3 fork/候选分类（元数据；>= 2 个独立指示项且含名称近似才算 可疑）
- 标注集：synthetic-forks-v1，400 例（正例 180），来源 synthetic，哈希 sha256:73531
- 参数（阈值）：{"edit1_min_len": 4, "edit2_min_len": 9, "recent_push_days": 90, "dormant_days": 365, "active_min_days_after_create": 30, "new_candidate_days": 180}（params_hash sha256:7df54b74614404e4）
- 代码版本：855711d；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 0.7222 [0.6527, 0.7825] | 0.8387 | 0.0 [0.0, 0.0172] | 130 | 0 | 220 | 50 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| fork-active | 不应报警 | 67 | 0 | 0.0 |
| fork-dormant | 不应报警 | 90 | 0 | 0.0 |
| legit-near-name | 不应报警 | 33 | 0 | 0.0 |
| legit-new-near-name | 不应报警 | 30 | 0 | 0.0 |
| squat-new-popular | 应报警 | 96 | 96 | 1.0 |
| squat-stale-target | 应报警 | 84 | 34 | 0.4048 |

## 各类别的分类分布

- fork-active：{"活跃改版": 67}
- fork-dormant：{"休眠": 90}
- legit-near-name：{"无法判断": 33}
- legit-new-near-name：{"无法判断": 30}
- squat-new-popular：{"可疑": 96}
- squat-stale-target：{"可疑": 34, "无法判断": 50}

## 失败案例（最多 20 条）

- fk-0017（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0072（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0074（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0078（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0094（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0099（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0109（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0115（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0124（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0131（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0132（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0133（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0135（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0141（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0146（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0149（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0161（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0162（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0164（squat-stale-target）：标注=报警，检测=未报警，score=2.0
- fk-0166（squat-stale-target）：标注=报警，检测=未报警，score=2.0

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
