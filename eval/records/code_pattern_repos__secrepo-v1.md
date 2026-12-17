# 评估记录：code_pattern_repos × secrepo-v1

- 检测项：C2 正常仓库负样本：高置信规则命中即为高置信告警（label 全为不报警）
- 标注集：secrepo-v1，30 例（正例 0），来源 public-known，哈希 sha256:95a9c
- 参数（阈值）：{"max_files": 6000, "max_file_bytes": 1000000, "max_total_bytes": 80000000, "long_line": 2000, "b64_min_len": 200, "entropy_min_len": 40, "entropy_min": 4.6, "obfuscator_min_hits": 20, "c2_high_min_rules": 1}（params_hash sha256:84741d5799edbf94）
- 代码版本：9f22222；生成时间 2026-12-17

## 指标

| precision | recall (95% CI) | F1 | FPR (95% CI) | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|
| 0.0 | None None | None | 0.3 [0.1666, 0.4788] | 0 | 9 | 21 | 0 |

## 分类别报警率

| 类别 | 标注 | 例数 | 报警数 | 报警率 |
|---|---|---|---|---|
| normal_repo | 不应报警 | 30 | 9 | 0.3 |

## 每 100 个正常仓库的高置信告警

- 仓库数 30；有高置信告警的仓库 9；折合每 100 个 30.0（暂定目标 ≤2）
- 有中置信发现的仓库 11；高置信规则分布 {"decode_then_exec": 1, "download_exec": 8}

## 失败案例（最多 20 条）

- r003（normal_repo）：标注=不报警，检测=报警，score=2.0
- r007（normal_repo）：标注=不报警，检测=报警，score=1.0
- r008（normal_repo）：标注=不报警，检测=报警，score=1.0
- r009（normal_repo）：标注=不报警，检测=报警，score=5.0
- r010（normal_repo）：标注=不报警，检测=报警，score=4.0
- r015（normal_repo）：标注=不报警，检测=报警，score=2.0
- r018（normal_repo）：标注=不报警，检测=报警，score=3.0
- r020（normal_repo）：标注=不报警，检测=报警，score=1.0
- r022（normal_repo）：标注=不报警，检测=报警，score=4.0

## 局限
- 标注来源是公开事实（archived 标记、README 顶部声明、基金会/大厂托管的主流项目），样本量小、由作者挑选，存在选择偏差；结果只能说明方向，不是总体精度。
- “健康”类别未用活动数据筛选，因此其中可能混有实际已冷清的项目（会拉低 ρ，也是真实的误差来源）。
- 活动判定只看 GitHub 提交活动；活动发生在别处的项目会被误判。
