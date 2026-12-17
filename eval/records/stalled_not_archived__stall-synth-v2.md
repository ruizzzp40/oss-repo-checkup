# 评估记录：stalled_not_archived × stall-synth-v2

- 检测项：D4 v2：未归档项目的维护状态提示（维护者在 README 开头/简介里的弃用或维护模式声明，或最后提交距今 > stale_days）
- 标注集：stall-synth-v2，12 例（正例 6），来源 synthetic，哈希 sha256:f88b3
- 参数（阈值）：{"notice_head_chars": 3000, "notice_version": "p7-v3", "stale_days": 365}（params_hash sha256:43aaeafd7a3243a7）
- 代码版本：ac3203c+dirty；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 1.0 [0.6097, 1.0] | 1.0 | 0.0 [0.0, 0.3903] | 6 | 0 | 6 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| declared_deprecated | 应报警 | 3 | 3 | 1.0 |
| declared_maintenance | 应报警 | 2 | 2 | 1.0 |
| healthy | 不应报警 | 6 | 0 | 0.0 |
| inactive_no_notice | 应报警 | 1 | 1 | 1.0 |

## 失败案例（最多 20 条）

- 无

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
