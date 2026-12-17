## 变更说明 / Summary

<!-- 做了什么、为什么 / What and why -->

## 检查清单 / Checklist

- [ ] 本地 `bash scripts/ci.sh` 全部通过（ruff、pytest + 覆盖率、文档命令、阈值冻结检查、gitleaks）/ `bash scripts/ci.sh` passes locally
- [ ] 新行为附带测试 / New behaviour is covered by tests
- [ ] 未改动冻结的阈值/规则；如确需改动，已重新评估并重新冻结（见 CONTRIBUTING.md）/ Frozen thresholds/rules untouched, or re-evaluated and re-frozen
- [ ] 未新增外部请求主机（如需新增，已改 `oss_repo_checkup/hosts.py` 并说明理由）/ No new outbound hosts (or `hosts.py` updated with justification)
- [ ] 不含令牌、个人信息或真实第三方仓库的未公开数据 / No tokens, personal data or non-public third-party data
- [ ] 同意按 Apache-2.0 第 5 条以本项目许可证贡献（inbound = outbound）/ I contribute under Apache-2.0 §5 (inbound = outbound)
