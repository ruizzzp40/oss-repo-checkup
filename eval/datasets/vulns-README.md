# C1 漏洞线索评估集

## 冻结声明（2026-12-13，先于任何数据采集）
方法与参数在采集前冻结于开发期提交：解析器（oss_repo_checkup/deps.py）、OSV querybatch（batch_size=1000，max_packages=2000，详情上限 300）、
deps.dev / GHSA 交叉核对（oss_repo_checkup/vulndb.py）、检测器 vuln_regression / vuln_consistency（oss_repo_checkup/eval/vulns.py）、
回归真值文件 eval/datasets/vuln-regression-cases.json。采集后不据结果调参、不增删真值。

## 两个集合
1. **vuln-regression-v1**（21 条，6 个生态）：作者凭公开知识写定「已知含漏洞的包版本 → 应命中的 CVE/GHSA/RUSTSEC id」，
   渲染成各生态的真实锁文件/manifest 文本（requirements.txt / poetry.lock / Pipfile.lock / package-lock.json / yarn.lock / pnpm-lock.yaml / go.mod / Cargo.lock / Gemfile.lock / pom.xml），
   走「解析 → OSV」全链路，预期 id 须出现在 OSV 返回的 id 或别名里。目标 100%。真值若有误会拉低命中率，如实报告。
2. **vuln-consistency-v1**（约 150 条）：从块 B 评估已缓存的 31 个浅克隆的真实锁文件里按固定种子（20261213）抽取包版本，
   比较 OSV、deps.dev、GitHub Advisory 三源按 GHSA id 集合的一致程度。样本只含生态/包版本/公告 id，不含仓库名与个人信息，且不引用具体仓库。

## 与 ROADMAP 的差异（如实披露）
ROADMAP 写「与 osv-scanner / pip-audit / npm audit 的一致率 ≥95%（暂定）」。这三个工具需要二进制或非批准的主机（pip-audit 走 PyPI JSON，npm audit 走 registry.npmjs.org），
本项目只允许 OSV.dev、deps.dev、GitHub Advisory 三个官方数据源，故改为「三源互相核对」。osv-scanner 与 OSV 同源，其一致率本就近似 100%，不构成独立验证；这点不作为准确性证据。
一致率只说明数据源之间是否一致，**不是**召回率或漏洞真实性的证明；三个库同时漏报则无法发现。

## 局限
- 只看锁定版本；没有锁文件、动态依赖、vendored 副本、子模块、C/系统库都列入「未覆盖」，不会写成"干净"。
- 漏洞库有滞后；未命中不等于没有漏洞。不判断可达性/可利用性。
- 回归真值由单人写定，未经第二人复核。
