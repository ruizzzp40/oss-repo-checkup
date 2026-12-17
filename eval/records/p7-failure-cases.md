# v2 评估失败案例库（结构化版本：eval/records/p7-failure-cases.json）

只含序号（tNN、fNNN、p7sNNN、prof-NNN）与盲审编号（A-/B/C-），不含真实仓库名。共 120 条。

## 类型说明

| failure_type | 含义 |
|---|---|
| not_in_candidate_pool | A2：公认竞品没有进入搜索候选池 |
| ranked_below_k | A2：在候选池内但排在前 10 之外 |
| excluded_by_rule | A2：被排除规则误删 |
| blind_review_disagreement | 检测器与 复核员 B 盲审判定不一致 |
| rubric_ambiguity | 盲审标准未定义或有歧义的边界 |
| insufficient_evidence | 材料不足，无法定性 |
| v1_false_high_fixed_in_v2 | C2：v1 高置信误报，v2 已降级 |
| high_alert_on_normal_install | C2：v2 仍对正常官方安装写法给高置信 |
| unauditable_bundle | 前端打包产物，人工无法细审 |
| false_positive_high / false_positive_code_evidence / false_positive_notice | 新集上的误报 |
| false_negative / false_negative_synth / partial_copy_miss | 漏报 |
| label_boundary_excluded | 标签边界，按规则剔除，不计入指标 |
| regression_on_dev | 开发集上 v2 相对 v1 退步 |
| v1_miss_recovered_by_v2 | D4：v1 漏报、v2 补回 |
| detector_vs_reviewer_b_disagreement | Pack C 检测器与 复核员 B 不一致 |
| misclassification | 块 B 画像分类错误 |
| observation | 记录，不计入失败 |

## 计数

| 块 | 检测项 | 条数 |
|---|---|---|
| A | A1 | 9 |
| A | A2 | 44 |
| B | B 画像分类 | 7 |
| C | C2 | 30 |
| C | C3 | 5 |
| C | C3-code | 6 |
| C | C3-docs | 8 |
| C | C4 | 5 |
| D | D4 | 6 |

## 明细

| case_id | 块 | 检测项 | 来源 | 编号 | 类型 | 说明 |
|---|---|---|---|---|---|---|
| P7F-001 | A | A2 | fresh-competitors-p7 | cr2fresh-01-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-002 | A | A2 | fresh-competitors-p7 | cr2fresh-01-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-003 | A | A2 | fresh-competitors-p7 | cr2fresh-02-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-004 | A | A2 | fresh-competitors-p7 | cr2fresh-02-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-005 | A | A2 | fresh-competitors-p7 | cr2fresh-02-4 | excluded_by_rule | 进入候选池但被排除规则删除（mirror） |
| P7F-006 | A | A2 | fresh-competitors-p7 | cr2fresh-02-5 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-007 | A | A2 | fresh-competitors-p7 | cr2fresh-02-6 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-008 | A | A2 | fresh-competitors-p7 | cr2fresh-03-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-009 | A | A2 | fresh-competitors-p7 | cr2fresh-03-5 | ranked_below_k | 在候选池内但排在第 26 名，未进前 10（排序问题） |
| P7F-010 | A | A2 | fresh-competitors-p7 | cr2fresh-03-6 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-011 | A | A2 | fresh-competitors-p7 | cr2fresh-04-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-012 | A | A2 | fresh-competitors-p7 | cr2fresh-04-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-013 | A | A2 | fresh-competitors-p7 | cr2fresh-04-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-014 | A | A2 | fresh-competitors-p7 | cr2fresh-04-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-015 | A | A2 | fresh-competitors-p7 | cr2fresh-05-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-016 | A | A2 | fresh-competitors-p7 | cr2fresh-05-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-017 | A | A2 | fresh-competitors-p7 | cr2fresh-05-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-018 | A | A2 | fresh-competitors-p7 | cr2fresh-06-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-019 | A | A2 | fresh-competitors-p7 | cr2fresh-06-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-020 | A | A2 | fresh-competitors-p7 | cr2fresh-06-5 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-021 | A | A2 | fresh-competitors-p7 | cr2fresh-06-6 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-022 | A | A2 | fresh-competitors-p7 | cr2fresh-07-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-023 | A | A2 | fresh-competitors-p7 | cr2fresh-07-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-024 | A | A2 | fresh-competitors-p7 | cr2fresh-07-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-025 | A | A2 | fresh-competitors-p7 | cr2fresh-07-5 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-026 | A | A2 | fresh-competitors-p7 | cr2fresh-08-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-027 | A | A2 | fresh-competitors-p7 | cr2fresh-08-2 | ranked_below_k | 在候选池内但排在第 40 名，未进前 10（排序问题） |
| P7F-028 | A | A2 | fresh-competitors-p7 | cr2fresh-08-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-029 | A | A2 | fresh-competitors-p7 | cr2fresh-09-1 | ranked_below_k | 在候选池内但排在第 14 名，未进前 10（排序问题） |
| P7F-030 | A | A2 | fresh-competitors-p7 | cr2fresh-09-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-031 | A | A2 | fresh-competitors-p7 | cr2fresh-09-3 | ranked_below_k | 在候选池内但排在第 31 名，未进前 10（排序问题） |
| P7F-032 | A | A2 | fresh-competitors-p7 | cr2fresh-09-4 | ranked_below_k | 在候选池内但排在第 32 名，未进前 10（排序问题） |
| P7F-033 | A | A2 | fresh-competitors-p7 | cr2fresh-09-5 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-034 | A | A2 | fresh-competitors-p7 | cr2fresh-10-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-035 | A | A2 | fresh-competitors-p7 | cr2fresh-10-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-036 | A | A2 | fresh-competitors-p7 | cr2fresh-10-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-037 | A | A2 | fresh-competitors-p7 | cr2fresh-10-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-038 | A | A2 | fresh-competitors-p7 | cr2fresh-11-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-039 | A | A2 | fresh-competitors-p7 | cr2fresh-11-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-040 | A | A2 | fresh-competitors-p7 | cr2fresh-11-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-041 | A | A2 | fresh-competitors-p7 | cr2fresh-12-1 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-042 | A | A2 | fresh-competitors-p7 | cr2fresh-12-2 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-043 | A | A2 | fresh-competitors-p7 | cr2fresh-12-3 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-044 | A | A2 | fresh-competitors-p7 | cr2fresh-12-4 | not_in_candidate_pool | 公认竞品未进入搜索候选池（候选生成/官方搜索覆盖不足） |
| P7F-045 | A | A1 | blind-review Pack A | A-04 | blind_review_disagreement | 复核员 B 判复制或再发布（279 个文件逐字节相同的快照再上传）；A1 不相似（shared 7982，包含度 0.15/0.12）：两侧仓库都大，包含度被稀释 |
| P7F-046 | A | A1 | blind-review Pack A | A-13 | blind_review_disagreement | 复核员 B 判共同来源或官方关联（共同上游打包历史）；A1 不相似（shared 42）。仅主口径分歧 |
| P7F-047 | A | A1 | blind-review Pack A | A-34 | rubric_ambiguity | 非官方中文文档翻译；复核员 B 判部分复制或衍生，A1 不相似（候选无源码文件）。标准只定义官方翻译；A1 不比对文档 |
| P7F-048 | A | A1 | blind-review Pack A | A-35 | rubric_ambiguity | 发行产物打包再分发（vendoring）；复核员 B 判部分复制或衍生，A1 不相似（包含度 <0.01） |
| P7F-049 | A | A1 | blind-review Pack A | A-50 | blind_review_disagreement | 早期版本连同历史再上传，上游后来重写，当前内容无重合；A1 不相似（包含度 0.03/0.16）。需历史比对 |
| P7F-050 | A | A1 | blind-review Pack A | A-38 | rubric_ambiguity | 一方自述源自闭源产品；复核员 B 无法判断，需比对官方发行包（不在允许数据范围） |
| P7F-051 | A | A1 | blind-review Pack A | A-32 | insufficient_evidence | 两侧无可读 README 或源码；复核员 B 无法判断 |
| P7F-052 | A | A1 | blind-review Pack A | A-23 | observation | 镜像的再镜像且许可由 Apache-2.0 改为 MIT；A1 与 复核员 B 一致判相似，但 A1 不输出许可差异 |
| P7F-053 | A | A1 | codesim-v1 | codesim-v1 部分拷贝类 | partial_copy_miss | 拷贝 50% 文件 8/12、拷贝 30% 3/12；任一方向包含度 <0.5 的部分拷贝漏报（A1 v1 记录） |
| P7F-054 | C | C2 | blind-review Pack B (v2 rescan) | B04 | high_alert_on_normal_install | v2 仍为高置信；复核员 B 判正常的安装或构建写法（关注程度低）。CI 中按官方地址安装 CLI |
| P7F-055 | C | C2 | blind-review Pack B (v2 rescan) | B13 | high_alert_on_normal_install | v2 仍为高置信；复核员 B 判正常的安装或构建写法（关注程度低）。devcontainer 中官方快速安装 |
| P7F-056 | C | C2 | blind-review Pack B (v2 rescan) | B22 | high_alert_on_normal_install | v2 仍为高置信；复核员 B 判正常的安装或构建写法（关注程度低）。同 B04 文件 |
| P7F-057 | C | C2 | blind-review Pack B (v2 rescan) | B23 | high_alert_on_normal_install | v2 仍为高置信；复核员 B 判正常的安装或构建写法（关注程度低）。devcontainer 下载官方固定版本安装脚本并执行 |
| P7F-058 | C | C2 | blind-review Pack B (v2 rescan) | B24 | high_alert_on_normal_install | v2 仍为高置信；复核员 B 判正常的安装或构建写法（关注程度低）。从第三方 GitHub Release 下载固定版本脚本配置开发环境 |
| P7F-059 | C | C2 | blind-review Pack B | B01 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-060 | C | C2 | blind-review Pack B | B02 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-061 | C | C2 | blind-review Pack B | B03 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-062 | C | C2 | blind-review Pack B | B05 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-063 | C | C2 | blind-review Pack B | B06 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-064 | C | C2 | blind-review Pack B | B08 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-065 | C | C2 | blind-review Pack B | B09 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-066 | C | C2 | blind-review Pack B | B10 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-067 | C | C2 | blind-review Pack B | B11 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-068 | C | C2 | blind-review Pack B | B12 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-069 | C | C2 | blind-review Pack B | B15 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-070 | C | C2 | blind-review Pack B | B17 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-071 | C | C2 | blind-review Pack B | B19 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-072 | C | C2 | blind-review Pack B | B20 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-073 | C | C2 | blind-review Pack B | B21 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-074 | C | C2 | blind-review Pack B | B25 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-075 | C | C2 | blind-review Pack B | B26 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-076 | C | C2 | blind-review Pack B | B27 | v1_false_high_fixed_in_v2 | v1 高置信，复核员 B 不认为值得关注；v2 已降级或不再命中 |
| P7F-077 | C | C2 | blind-review Pack B | B19 | rubric_ambiguity | 标出行是注释，下一行才是执行行；v2 降为低 |
| P7F-078 | C | C2 | blind-review Pack B | B07 | observation | 测试数据内嵌 base64 PNG；v1/v2 均为低，复核员 B 判无关 |
| P7F-079 | C | C2 | blind-review Pack B | B21 | unauditable_bundle | 前端打包产物，人工无法细审；v2 降为低，报告应写明「打包产物未细审」 |
| P7F-080 | C | C2 | blind-review Pack B | B27 | unauditable_bundle | 前端打包产物，人工无法细审；v2 降为低，报告应写明「打包产物未细审」 |
| P7F-081 | C | C2 | fresh-p7-secrepo | f009 | false_positive_high | 正常仓库高置信告警 download_exec（1 条） |
| P7F-082 | C | C2 | fresh-p7-secrepo | f027 | false_positive_high | 正常仓库高置信告警 download_exec（2 条），另有中置信 download_exec、long_base64 |
| P7F-083 | C | C2 | secpat-synth-v2 | secpat-synth-v2 漏报 1 例 | false_negative_synth | 合成集召回 18/19 |
| P7F-084 | C | C3 | fresh-p7-telemetry-absent | f008 | false_positive_code_evidence | 文档未声明遥测的仓库出现代码遥测证据：google_analytics SDK；文档 doc_claim=denies |
| P7F-085 | C | C3 | fresh-p7-telemetry-absent | f013 | false_positive_code_evidence | 文档未声明遥测的仓库出现代码遥测证据：vercel_analytics + 1 个遥测域名；doc_claim=declares |
| P7F-086 | C | C3 | fresh-p7-telemetry-absent | f024 | false_positive_code_evidence | 文档未声明遥测的仓库出现代码遥测证据：2 个遥测域名；doc_claim=denies |
| P7F-087 | C | C3 | fresh normal labels | f007,f009,f010,f012,f027 | label_boundary_excluded | 新集 5 个遥测边界（产品自含遥测组件、changelog 单句、可选追踪导出 ×2、文档在仓库外），剔除后 declared=0，C3 新集召回无法测量 |
| P7F-088 | C | C3 | telemetry-declared-v1-p7v2 | 开发集 3 例 | regression_on_dev | C3 v2 在开发集声明遥测召回从 7/7 降到 4/7（结构化匹配更严格） |
| P7F-089 | C | C3-docs | blind-review Pack C | C-01 | detector_vs_reviewer_b_disagreement | doc_claim=declares，复核员 B 否：telemetry 出现在迁移说明与 API 产品功能中 |
| P7F-090 | C | C3-docs | blind-review Pack C | C-03 | detector_vs_reviewer_b_disagreement | doc_claim=declares，复核员 B 否：插桩 SPI 属产品功能 |
| P7F-091 | C | C3-docs | blind-review Pack C | C-07 | detector_vs_reviewer_b_disagreement | doc_claim=denies，复核员 B 是：changelog 单句声明默认开启遥测及关闭方式（人与人分歧） |
| P7F-092 | C | C3-docs | blind-review Pack C | C-08 | detector_vs_reviewer_b_disagreement | doc_claim=declares，复核员 B 否：产品本身是错误追踪工具 |
| P7F-093 | C | C3-docs | blind-review Pack C | C-09 | detector_vs_reviewer_b_disagreement | doc_claim=declares，复核员 B 否：CI 构建扫描徽章 |
| P7F-094 | C | C3-docs | blind-review Pack C | C-15 | detector_vs_reviewer_b_disagreement | doc_claim=declares，复核员 B 否 |
| P7F-095 | C | C3-docs | blind-review Pack C | C-17 | detector_vs_reviewer_b_disagreement | doc_claim=declares，复核员 B 否 |
| P7F-096 | C | C3-code | blind-review Pack C | C-03 | detector_vs_reviewer_b_disagreement | 检测器有代码证据，复核员 B 否：插桩 SPI |
| P7F-097 | C | C3-code | blind-review Pack C | C-10 | detector_vs_reviewer_b_disagreement | 检测器 rollbar，复核员 B 否；依赖清单缺失 |
| P7F-098 | C | C3-code | blind-review Pack C | C-17 | detector_vs_reviewer_b_disagreement | 检测器有代码证据，复核员 B 否 |
| P7F-099 | C | C3-code | blind-review Pack C | C-04 | rubric_ambiguity | 依赖清单缺失或非主语言清单未读取，复核员 B 选无法判断；「否」与「无法判断」界线未统一 |
| P7F-100 | C | C3-code | blind-review Pack C | C-07 | rubric_ambiguity | 依赖清单缺失或非主语言清单未读取，复核员 B 选无法判断；「否」与「无法判断」界线未统一 |
| P7F-101 | C | C3-code | blind-review Pack C | C-15 | rubric_ambiguity | 依赖清单缺失或非主语言清单未读取，复核员 B 选无法判断；「否」与「无法判断」界线未统一 |
| P7F-102 | C | C3-docs | blind-review Pack C | C-11 | rubric_ambiguity | 无根 README，复核员 B 文档声明与隐私均选无法判断；代码有自研遥测模块 |
| P7F-103 | C | C4 | fresh-p7-privacy | f026 | false_negative | 标注有隐私说明，检测未发现 |
| P7F-104 | C | C4 | blind-review Pack C | C-05 | detector_vs_reviewer_b_disagreement | 协议/TLS 隐私讨论被检测器当作隐私声明 |
| P7F-105 | C | C4 | blind-review Pack C | C-15 | detector_vs_reviewer_b_disagreement | 检测器判有，复核员 B 否 |
| P7F-106 | C | C4 | blind-review Pack C | C-16 | detector_vs_reviewer_b_disagreement | 检测器判有，复核员 B 否 |
| P7F-107 | C | C4 | fresh normal labels | f011 | label_boundary_excluded | 隐私政策只针对网站，不针对软件本身 |
| P7F-108 | D | D4 | fresh-stall-p7 | p7s037 | false_positive_notice | 随机活跃仓库，README 中文字被识别为 deprecated 声明 |
| P7F-109 | D | D4 | fresh-stall-p7 | p7s064 | false_positive_notice | README 提及 deprecated 的活跃仓库，被识别为 deprecated 声明 |
| P7F-110 | D | D4 | fresh-stall-p7 | p7s002 | v1_miss_recovered_by_v2 | 正例最近仍有提交（v1 漏报），v2 靠维护者声明检出 |
| P7F-111 | D | D4 | fresh-stall-p7 | p7s008 | v1_miss_recovered_by_v2 | 正例最近仍有提交（v1 漏报），v2 靠维护者声明检出 |
| P7F-112 | D | D4 | fresh-stall-p7 | p7s011 | v1_miss_recovered_by_v2 | 正例最近仍有提交（v1 漏报），v2 靠维护者声明检出 |
| P7F-113 | D | D4 | fresh-stall-p7 | p7s018 | v1_miss_recovered_by_v2 | 正例最近仍有提交（v1 漏报），v2 靠维护者声明检出 |
| P7F-114 | B | B 画像分类 | profile-v1 | prof-004 | misclassification | open → custom：许可文本无法识别 |
| P7F-115 | B | B 画像分类 | profile-v1 | prof-014 | misclassification | source_available → open |
| P7F-116 | B | B 画像分类 | profile-v1 | prof-016 | misclassification | source_available → custom：许可文本无法识别 |
| P7F-117 | B | B 画像分类 | profile-v1 | prof-022 | misclassification | open_core_cloud → open |
| P7F-118 | B | B 画像分类 | profile-v1 | prof-025 | misclassification | closed_binary → custom：许可文本无法识别 |
| P7F-119 | B | B 画像分类 | profile-v1 | prof-026 | misclassification | closed_binary → open |
| P7F-120 | B | B 画像分类 | profile-v1 | prof-027 | misclassification | closed_binary → custom：许可文本无法识别 |
