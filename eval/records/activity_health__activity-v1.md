# 评估记录：activity_health × activity-v1

- 检测项：D 块：活动判定（最后人类提交距今>365 天 → 停更/弃坑）与健康评分排序；输入是 activity.inputs 聚合特征
- 标注集：activity-v1，39 例（正例 13），来源 public-known，哈希 sha256:f078c
- 参数（阈值）：{"recency_full_days": 30, "recency_zero_days": 730, "consistency_full_weeks": 26, "bus_full": 3, "authors90_full": 3, "resp_fast_days": 3, "resp_slow_days": 60, "resp_min_n": 8, "release_full_days": 90, "release_zero_days": 1095, "w_recency": 0.3, "w_consistency": 0.2, "w_breadth": 0.15, "w_response": 0.25, "w_release": 0.1, "min_weight_covered": 0.5, "slow_days": 120, "stale_days": 365, "abandoned_days": 730}（params_hash sha256:ec43d5efccf7f5f8）
- 代码版本：60e1252；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 1.0 [0.7719, 1.0] | 1.0 | 0.0 [0.0, 0.1611] | 13 | 0 | 20 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| abandoned_archived | 应报警 | 12 | 12 | 1.0 |
| abandoned_notice | 应报警 | 1 | 1 | 1.0 |
| healthy | 不应报警 | 20 | 0 | 0.0 |
| stalled_notice | 不应报警 | 6 | 0 | 0.0 |

## 排序一致性（健康分 vs 人工类别：健康=2 / 停更=1 / 弃坑=0）

- 参与排序 39 个（未能计分 0 个）；**Spearman ρ = 0.8256**（95% 自助法区间 [0.6756, 0.8935]）；暂定标准 ρ ≥ 0.7
- 随机取一个健康项目与一个弃坑项目，前者得分更高的概率 1.0
- 各类别得分中位数：{'0': 16.3, '1': 65.7, '2': 93.7}

## git log 与 API 交叉核对

- 近 52 周提交数（git vs stats/participation）：39/39 个仓库在容差内（±max(3, 5%)）；差值绝对值中位 1；周序列相关系数中位 0.25
- 默认分支总提交数（git rev-list vs API 分页）：39/39 个仓库在容差内（±max(2, 1%)）；差值绝对值中位 0
- 不一致的主要来源：participation 是 GitHub 后台缓存值可能滞后；采集的两个时刻不同（克隆在先、API 在后，期间有新提交）；git 侧含合并提交与机器人提交（API 亦含）。
- 标注集构成：{'healthy': 20, 'stalled_notice': 6, 'abandoned_archived': 12, 'abandoned_notice': 1}

## 失败案例（最多 20 条）

- 无

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
