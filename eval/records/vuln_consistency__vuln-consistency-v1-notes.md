# vuln_consistency 备注（诚实解读）
- 样本：从 31 个浅克隆的真实锁文件共 13505 个唯一包版本中，按固定种子抽 150 个（npm 133 / Go 10 / crates.io 5 / Maven 2；PyPI、RubyGems 等未抽到——抽样随机，结果如实呈现）。
- **只有 6 个（4%）在 OSV 里有公告**，所以一致率主要由「三源都说没有」贡献。「有公告是否一致」138/138（OSV vs deps.dev）、149/150（OSV vs GHSA API）都 ≥95%，但**正例只有 6–7 个，不足以证明对有漏洞的版本也 ≥95% 一致**；暂定目标「≥95%」在可比样本上数值达到，但统计上不能当作验证。
- GHSA id 集合完全相等：OSV vs deps.dev 6/6；OSV vs GHSA API 5/7；deps.dev vs GHSA API 5/6。两处差异：
  - vc-012（Go）：GHSA 有一条 GHSA-29qp-…，OSV 没返回——可能是 Go 伪版本/版本范围匹配差异或 OSV 滞后，**未做进一步核实**。
  - vc-058（npm）：GHSA API 比 OSV/deps.dev 多一条 GHSA-fc5q-…；原因未核实（可能是范围解释不同）。
- **方法缺陷（事后发现）**：deps.dev 对 Go 的版本需要带前缀 v（如 v0.3.0），本次采集发送的是无前缀版本，10 个 Go 样本全部 404（计 dd=None，已从 deps.dev 对比中排除，所以 deps.dev 的可比数是 138 而非 150）。另 2 个 npm 也无法查询（可能是包版本在 deps.dev 无记录）。已在 oss_repo_checkup/vulndb.py 修复（Go 加 v 前缀；用 golang.org/x/text v0.3.0 单点验证可返回公告），**未重采集、未据此改动评估集**，本记录保持原样。
- 本集不是召回率评估：三个库同时漏报无法发现。「与 osv-scanner / pip-audit / npm audit 对比」未做（工具/主机不在批准范围），以三源互比代替，见 vulns-README。
- 报告里的「局限」段是评估器通用样板，对本集不适用，以本备注为准。
