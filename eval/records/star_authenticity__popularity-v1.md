# 评估记录：star_authenticity × popularity-v1

- 检测项：A4 热度真实性：star 时间线突增/集中度 + fork、watcher 比例（>= 2 个指示项才报警；不看账号）
- 标注集：popularity-v1，41 例（正例 9），来源 public-known，哈希 sha256:ed213
- 参数（阈值）：{"spike_window": 14, "spike_thr": 3.5, "spike_min_count": 20, "min_visible_stars": 500, "min_visible_days": 90, "spike_share_min": 0.25, "top7_share_min": 0.4, "min_stars_ratio": 1000, "fork_per_star_max": 0.02, "watch_per_star_max": 0.002}（params_hash sha256:c6d6e629ea0d3326）
- 代码版本：855711d；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.3333 | 0.1111 [0.0199, 0.435] | 0.1666 | 0.0625 [0.0173, 0.2015] | 1 | 2 | 30 | 8 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| boosted-documented | 应报警 | 1 | 0 | 0.0 |
| boosted-suspected | 应报警 | 8 | 1 | 0.125 |
| organic-control | 不应报警 | 12 | 0 | 0.0 |
| organic-sampled | 不应报警 | 16 | 1 | 0.0625 |
| organic-viral | 不应报警 | 4 | 1 | 0.25 |

## 按拆分（dev / heldout；阈值在采集前冻结，两个拆分都未用于调参）

| 拆分 | 例数 | TP | FP | TN | FN | precision | recall |
|---|---|---|---|---|---|---|---|
| dev | 21 | 0 | 0 | 16 | 5 | None | 0.0 |
| heldout | 20 | 1 | 2 | 14 | 3 | 0.3333 | 0.25 |

放宽到 >= 1 个指示项：TP 3 FP 7 TN 25 FN 6（precision 0.3，recall 0.3333）

## 各指示项在正例/负例中的命中

| 指示项 | 正例命中 | 负例命中 |
|---|---|---|
| R1 | 3/9 | 7/32 |
| R2 | 1/9 | 1/32 |
| R3 | 0/9 | 1/32 |
| R4 | 0/9 | 0/32 |

## 失败案例（最多 20 条）

- pop-005（boosted-suspected）：标注=报警，检测=未报警，score=0.0
- pop-015（organic-sampled）：标注=不报警，检测=报警，score=2.0
- pop-022（boosted-suspected）：标注=报警，检测=未报警，score=0.0
- pop-032（boosted-suspected）：标注=报警，检测=未报警，score=0.0
- pop-033（boosted-documented）：标注=报警，检测=未报警，score=0.0
- pop-034（boosted-suspected）：标注=报警，检测=未报警，score=0.0
- pop-036（boosted-suspected）：标注=报警，检测=未报警，score=0.0
- pop-038（organic-viral）：标注=不报警，检测=报警，score=2.0
- pop-040（boosted-suspected）：标注=报警，检测=未报警，score=1.0
- pop-041（boosted-suspected）：标注=报警，检测=未报警，score=1.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
