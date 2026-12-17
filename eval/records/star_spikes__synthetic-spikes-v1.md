# 评估记录：star_spikes × synthetic-spikes-v1

- 检测项：A4.1 star 日增量突增（滚动中位数 + MAD 稳健 z）
- 标注集：synthetic-spikes-v1，400 例（正例 100），来源 synthetic，哈希 sha256:eb250
- 参数（阈值）：{"window": 14, "thr": 3.5, "min_count": 20}（params_hash sha256:ab744b630b242a16）
- 代码版本：a749456；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.5 | 1.0 [0.963, 1.0] | 0.6667 | 0.3333 [0.2824, 0.3885] | 100 | 100 | 200 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| injected_burst | 应报警 | 100 | 100 | 1.0 |
| organic_growth | 不应报警 | 100 | 0 | 0.0 |
| organic_steady | 不应报警 | 100 | 0 | 0.0 |
| organic_viral | 不应报警 | 100 | 100 | 1.0 |

## 失败案例（最多 20 条）

- syn-0003（organic_viral）：标注=不报警，检测=报警，score=124.0
- syn-0007（organic_viral）：标注=不报警，检测=报警，score=59.3
- syn-0011（organic_viral）：标注=不报警，检测=报警，score=72.7
- syn-0015（organic_viral）：标注=不报警，检测=报警，score=61.5
- syn-0019（organic_viral）：标注=不报警，检测=报警，score=120.8
- syn-0023（organic_viral）：标注=不报警，检测=报警，score=133.4
- syn-0027（organic_viral）：标注=不报警，检测=报警，score=29.3
- syn-0031（organic_viral）：标注=不报警，检测=报警，score=65.1
- syn-0035（organic_viral）：标注=不报警，检测=报警，score=122.3
- syn-0039（organic_viral）：标注=不报警，检测=报警，score=35.4
- syn-0043（organic_viral）：标注=不报警，检测=报警，score=196.2
- syn-0047（organic_viral）：标注=不报警，检测=报警，score=54.2
- syn-0051（organic_viral）：标注=不报警，检测=报警，score=91.1
- syn-0055（organic_viral）：标注=不报警，检测=报警，score=26.0
- syn-0059（organic_viral）：标注=不报警，检测=报警，score=102.6
- syn-0063（organic_viral）：标注=不报警，检测=报警，score=74.2
- syn-0067（organic_viral）：标注=不报警，检测=报警，score=132.4
- syn-0071（organic_viral）：标注=不报警，检测=报警，score=13.8
- syn-0075（organic_viral）：标注=不报警，检测=报警，score=128.3
- syn-0079（organic_viral）：标注=不报警，检测=报警，score=27.0

## 局限
- 合成数据只能验证“检测器在已知形状上的行为”，不能代替真实标注集；真实标注与公开已知案例在 v2 评估中补充。
- 自然爆款（organic_viral）按定义为负例，但单仓库时间曲线无法与人为突增区分，报警率反映的是已知局限。
