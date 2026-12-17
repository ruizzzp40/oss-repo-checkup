# 预注册：动态沙箱方法冻结与正常仓库评估方案（冻结提交前写定）

本文件随动态沙箱冻结提交一起提交。冻结提交之后才对正常公开仓库运行沙箱；看到结果后**不改任何规则、参数、入口选择或判定类别**（先冻结方法再评估，不回头调参）。

## 1. 冻结内容

- 方法：oss_repo_checkup/sandbox.py（rules_version p6-v1，DEFAULT_PARAMS 的 params_hash 见 eval/frozen_thresholds.json 的 sandbox_synth）、oss_repo_checkup/data/sandbox_probes/（Python 审计钩子、Node 预加载、包装脚本、网络工具替身）。
- 判定：5 类（outbound / dns / exec_suspicious / sensitive_fs / env_secret），≥1 类即「需关注」。
- 合成集：eval/datasets/sandbox-synth-v1.jsonl（46 例：Python 13 正 12 负、Node 11 正 10 负；含 3 个有意放入的规避型正例与 4 个逃逸探针样本）。注意：合成集与规则由同一作者在开发期间编写，合成指标是**样本内**结果，只说明「在已知形状上的行为」。

## 2. 正常仓库评估（冻结后执行）

- **来源**：本机已缓存、此前阶段合法取得的公开仓库 depth=1 bare 浅克隆：cache-p3/clones（块 B 画像集）与 samples-p7/v2-eval/clones（v2 全新正常仓库集），共 61 个。不使用 cache-p2/clones（tree:0 部分克隆，没有文件内容）与 samples-p7/cache/clones（A1 候选，含仿冒/投毒候选，不属于「正常仓库」）。
- **选择规则**：上述目录中 HEAD 根目录含 setup.py / pyproject.toml / setup.cfg 或 package.json 的全部仓库；按目录顺序、名称排序，重名取第一个；不抽样、不按结果筛选（oss_repo_checkup/eval/sandbox.py 的 select_clones）。
- **0 次 API 调用、0 次新克隆**；仓库名与完整动态结果只写入 gitignored 的 samples-p6/；入库标注集 eval/datasets/sandbox-normal-v1.jsonl 只存序号与特征。
- **标签**：全部按「正常」（负例）处理——它们是公开知名项目，但未逐个人工核实。

## 3. 预注册指标

1. 合成：precision、recall（总体、分语言、排除规避型）；逃逸 = 0、泄漏 = 0、孤儿进程 = 0、宿主残留 = 0。
2. 正常仓库：动态「需关注」率（= 误报率上界估计，含 95% Wilson 区间）、按类别分布；超时率；无法运行率（无可运行入口）。
3. **静态 vs 动态一致率**（预注册验收项，只算实际运行且静态可用的仓库）：
   - 主指标：静态（卡片 C2 需关注 = C2 高或中置信命中 ≥1，或 C3 有遥测/外联代码证据）vs 动态「需关注」：一致率（含 95% 区间）与 Cohen κ、2×2 表。
   - 辅助：C2 需关注 vs 动态需关注；C3 证据 vs 动态外连或外部 DNS。
4. 不设通过/不通过门槛（正常仓库无真实正例，无法算召回）；按 C2 的先例，若动态误报率高，卡片 C5 最高只给「需关注」（本来就不会给「可疑信号」）。

## 4. 不做的事

- 不下载任何公开恶意包样本集；不联网。
