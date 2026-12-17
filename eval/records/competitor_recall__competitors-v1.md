# 评估记录：competitor_recall × competitors-v1

- 检测项：A2 竞品召回@k：公认竞品是否出现在前 k 个（搜索候选 + README TF-IDF/主题/描述/语言排序）
- 标注集：competitors-v1，55 例（正例 55），来源 manual，哈希 sha256:6682f
- 参数（阈值）：{"k": 10, "topic_queries": 2, "keyword_queries": 1, "per_page": 30, "readme_fetch": 25, "keywords": 4, "w_readme": 0.5, "w_topic": 0.25, "w_desc": 0.15, "w_lang": 0.1}（params_hash sha256:0f0a9ac17d6aab39）
- 代码版本：00f29c7；生成时间 2026-12-13

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 0.0545 [0.0187, 0.1485] | 0.1034 | None None | 3 | 0 | 0 | 52 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| recognized-competitor | 应报警 | 55 | 3 | 0.0545 |

## 覆盖与分目标召回

- 公认竞品中出现在搜索候选池里的：6/55（候选池没覆盖到的，排序再好也找不到——这是官方搜索 API 的覆盖限制）

| 目标 | 清单竞品数 | 在候选池 | 召回@k |
|---|---|---|---|
| apache/airflow | 5 | 0 | 0 |
| burntsushi/ripgrep | 3 | 0 | 0 |
| expressjs/express | 5 | 1 | 0 |
| facebook/react | 5 | 0 | 0 |
| ggml-org/llama.cpp | 4 | 0 | 0 |
| hashicorp/terraform | 5 | 0 | 0 |
| pallets/flask | 8 | 0 | 0 |
| prometheus/prometheus | 5 | 2 | 1 |
| psf/black | 3 | 1 | 1 |
| psf/requests | 4 | 1 | 1 |
| redis/redis | 4 | 1 | 0 |
| yt-dlp/yt-dlp | 4 | 0 | 0 |

## 失败案例（最多 20 条）

- cr-01-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-2（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-5（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-6（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-7（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-01-8（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-02-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-02-2（recognized-competitor）：标注=报警，检测=未报警，score=0.02
- cr-02-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-02-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-02-5（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-03-2（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-03-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-03-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-04-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-04-2（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-04-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr-04-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
