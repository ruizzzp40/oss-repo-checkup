# 评估记录：competitor_recall_v2 × fresh-competitors-p7

- 检测项：A2 v2 竞品召回@k：替代品/对比/类别查询 + 排除同名封装/镜像 + README/主题/描述/语言/自述替代/人气排序
- 标注集：fresh-competitors-p7，54 例（正例 54），来源 manual，哈希 sha256:de09f
- 参数（阈值）：{"version": "p7-v2", "k": 10, "per_page": 30, "readme_fetch": 25, "keywords": 3, "category_topics": 4, "min_stars_topic": 500, "min_stars_alt": 100, "w_readme": 0.25, "w_topic": 0.15, "w_desc": 0.1, "w_lang": 0.05, "w_alt": 0.15, "w_pop": 0.3}（params_hash sha256:3251921e723ac12c）
- 代码版本：fa339b0；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 1.0 | 0.1852 [0.1038, 0.3084] | 0.3125 | None None | 10 | 0 | 0 | 44 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| recognized-competitor | 应报警 | 54 | 10 | 0.1852 |

## 覆盖与分目标召回（v2）

- 公认竞品出现在搜索候选池里的：16/54

| 目标 | 清单竞品数 | 在候选池 | 被排除规则误删 | 召回@k |
|---|---|---|---|---|
| t01 | 3 | 1 | 0 | 1 |
| t02 | 6 | 2 | 1 | 1 |
| t03 | 6 | 4 | 0 | 3 |
| t04 | 4 | 0 | 0 | 0 |
| t05 | 3 | 0 | 0 | 0 |
| t06 | 6 | 2 | 0 | 2 |
| t07 | 5 | 1 | 0 | 1 |
| t08 | 3 | 1 | 0 | 0 |
| t09 | 5 | 3 | 0 | 0 |
| t10 | 4 | 0 | 0 | 0 |
| t11 | 5 | 2 | 0 | 2 |
| t12 | 4 | 0 | 0 | 0 |

## 失败案例（最多 20 条）

- cr2fresh-01-2（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-01-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-02-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-02-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-02-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-02-5（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-02-6（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-03-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-03-5（recognized-competitor）：标注=报警，检测=未报警，score=0.04
- cr2fresh-03-6（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-04-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-04-2（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-04-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-04-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-05-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-05-2（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-05-3（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-06-1（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-06-4（recognized-competitor）：标注=报警，检测=未报警，score=0.0
- cr2fresh-06-5（recognized-competitor）：标注=报警，检测=未报警，score=0.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
