# 评估记录：stalled_not_archived × fresh-stall-p7

- 检测项：D4 v2：未归档项目的维护状态提示（维护者在 README 开头/简介里的弃用或维护模式声明，或最后提交距今 > stale_days）
- 标注集：fresh-stall-p7，65 例（正例 25），来源 manual，哈希 sha256:04ed6
- 参数（阈值）：{"notice_head_chars": 3000, "notice_version": "p7-v3", "stale_days": 365}（params_hash sha256:43aaeafd7a3243a7）
- 代码版本：ac3203c+dirty；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.9259 | 1.0 [0.8668, 1.0] | 0.9615 | 0.05 [0.0138, 0.165] | 25 | 2 | 38 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| active_random | 不应报警 | 25 | 1 | 0.04 |
| active_readme_mentions_deprecated | 不应报警 | 15 | 1 | 0.0667 |
| status_topic_not_archived | 应报警 | 25 | 25 | 1.0 |

## 失败案例（最多 20 条）

- p7s037（active_random）：标注=不报警，检测=报警，score=1.0
- p7s064（active_readme_mentions_deprecated）：标注=不报警，检测=报警，score=1.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
