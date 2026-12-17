# 评估记录：profile_class × profile-v1

- 检测项：B 块：画像分类（open / source_available / open_core_cloud / closed_binary / no_license / custom），输入是许可与树的聚合特征
- 标注集：profile-v1，30 例，哈希 sha256:a2ec98f305aa
- 参数（阈值）：{"closed_bin_min_files": 3, "opencore_min_files": 5, "opencore_max_depth": 4, "cloud_vendor_key_min": 1, "license_read_bytes": 120000, "header_sample_files": 300, "header_read_bytes": 4096, "magic_read_bytes": 1024, "max_heads": 20000, "max_manifests": 25, "max_cli_files": 12, "max_text_bytes": 1000000}（params_hash sha256:542a129c7e9761e4）
- 代码版本：5bc5213+dirty；生成时间 2026-12-13
- 整体准确率：0.7667

## 混淆矩阵（行=人工标签，列=检测器预测）

| 标签＼预测 | open | source_available | open_core_cloud | closed_binary | no_license | custom | unknown |
|---|---|---|---|---|---|---|---|
| open | 7 | 0 | 0 | 0 | 0 | 1 | 0 |
| source_available | 1 | 6 | 0 | 0 | 0 | 1 | 0 |
| open_core_cloud | 1 | 0 | 6 | 0 | 0 | 0 | 0 |
| closed_binary | 1 | 0 | 0 | 4 | 0 | 2 | 0 |

## 分类别精确率 / 召回率

| 类别 | 例数 | TP | FN | FP | precision | recall |
|---|---|---|---|---|---|---|
| open | 8 | 7 | 1 | 3 | 0.7 | 0.875 |
| source_available | 8 | 6 | 2 | 0 | 1.0 | 0.75 |
| open_core_cloud | 7 | 6 | 1 | 0 | 1.0 | 0.8571 |
| closed_binary | 7 | 4 | 3 | 0 | 1.0 | 0.5714 |

## 许可识别与 API license 字段一致率（本标注集内，仅统计 API 给出明确 SPDX 的仓库）

- 8/8 = 1.0

## 证据支持率（证据指针有效：文件存在/行内容匹配/计数一致；不等于语义正确，语义抽查见另文）

- 功能列表：174/174 = 1.0
- 优缺点：171/171 = 1.0

## 误分类案例

- curl/curl：标签 open → 预测 custom（许可文本无法识别，需人工）
- directus/directus：标签 source_available → 预测 open（OSI/开放许可，未触发 open-core、二进制或云依赖规则）
- Unity-Technologies/UnityCsReference：标签 source_available → 预测 custom（许可文本无法识别，需人工）
- openai/openai-python：标签 open_core_cloud → 预测 open（OSI/开放许可，未触发 open-core、二进制或云依赖规则）
- github/copilot-cli：标签 closed_binary → 预测 custom（许可文本无法识别，需人工）
- mapbox/mapbox-gl-js：标签 closed_binary → 预测 open（OSI/开放许可，未触发 open-core、二进制或云依赖规则）
- TypingMind/typingmind：标签 closed_binary → 预测 custom（许可文本无法识别，需人工）

## 局限
- 30 个项目由作者按公开事实挑选，存在选择偏差，类别各 7–8 个，单类别的精确率/召回率误差很大，只能说明方向。
- 标签来自许可文本与项目自述；「开放度」本身有争议（如 Directus、Unity 的许可）。
- 许可一致率里的 API 字段对自定义许可常为 NOASSERTION，这类仓库不计入分母。
- 检测器规则与阈值在采集前已提交（见 git 历史），采集后未再调整。
