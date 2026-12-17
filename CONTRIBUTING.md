# 贡献指南 / Contributing

感谢关注 oss-repo-checkup！/ Thanks for your interest in oss-repo-checkup!

## 报告问题 / Reporting bugs

- 用法提问与 bug：在 [GitHub Issues](https://github.com/ruizzzp40/oss-repo-checkup/issues) 使用 **Bug 报告** 模板。请勿粘贴令牌、个人信息或未公开漏洞细节。
- **本工具自身的安全漏洞不要公开提交**，按 [SECURITY.md](SECURITY.md) 使用 GitHub 私有漏洞报告。
- 对仓库中引用内容的异议或移除请求：使用 **异议与下架** 模板（见 README「异议与下架」）。

Usage questions and bugs go to GitHub Issues (Bug report template). Security vulnerabilities in this tool must be reported privately via [SECURITY.md](SECURITY.md). Disputes/takedowns use the dedicated template.

## 提交 PR / Pull requests

1. Fork 后在分支上修改；保持改动聚焦，一个 PR 解决一个问题。
2. 新行为必须附测试；测试全部离线（使用 `tests/conftest.py` 里的 FakeNet / 合成仓库），不得访问真实网络或真实第三方仓库。
3. 不引入新的外部请求主机；确需新增时先改 `oss_repo_checkup/hosts.py` 并在 PR 中说明理由（CI 会静态扫描）。
4. 按 PR 模板勾选检查清单。所有变更（尤其 `.github/workflows/`）需经 CODEOWNERS 评审。

## 本地运行 CI / Running CI locally

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
bash scripts/ci.sh   # ruff、pytest + 覆盖率(>=93%)、文档命令、阈值冻结与数据集哈希检查、gitleaks（工作区 + 历史）
```

需要 Python ≥ 3.12、git、[gitleaks](https://github.com/gitleaks/gitleaks)；沙箱相关的真实隔离测试需要 Linux + bubblewrap（没有时会跳过，fail-closed 行为仍有测试覆盖）。
Requires Python ≥ 3.12, git and gitleaks; real-isolation sandbox tests need Linux + bubblewrap (skipped otherwise).

## 冻结的阈值与规则 / Frozen thresholds and rules

信号阈值与判定规则（`eval/` 下登记的冻结版本与数据集哈希）是经过评估后冻结的，**不得随意修改**。确需调整时：

1. 开 issue 说明动机；
2. 以新规则版本号实现（不覆盖旧版本），在登记的数据集上**重新评估**，不得事后按结果调参；
3. **重新冻结**并更新评估记录与 `python -m oss_repo_checkup.eval check` 的哈希。

`eval/datasets/sandbox-synth-v1.jsonl` 等已冻结数据集必须保持原字节不变。

Signal thresholds and rules are frozen after evaluation. Do not change them casually: introduce a new rules version, re-evaluate on the registered datasets without post-hoc tuning, then re-freeze and update the records and hashes.

## 许可与署名 / Licensing

- 本项目采用 [Apache-2.0](LICENSE)。依据 Apache-2.0 **第 5 条**，你提交的贡献默认以相同许可证授权（inbound = outbound）。
- **不需要签署 CLA。**
- 可选 DCO：欢迎在提交信息中加 `Signed-off-by: 姓名 <邮箱>`（`git commit -s`），表示你有权提交该贡献（[Developer Certificate of Origin](https://developercertificate.org/)）；可使用 GitHub 的 noreply 邮箱。

Contributions are licensed under Apache-2.0 per §5 (inbound = outbound). No CLA is required. A DCO `Signed-off-by` line is optional and welcome.

## 行为准则 / Code of conduct

参与本项目即表示同意遵守 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。/ By participating you agree to abide by the Code of Conduct.
