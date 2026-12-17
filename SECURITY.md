# Security Policy / 安全策略

## Reporting a vulnerability in oss-repo-checkup / 报告本工具自身的漏洞

**Please do not open a public issue, discussion or pull request for security problems.**
Report them privately through **GitHub Private Vulnerability Reporting**: open <https://github.com/ruizzzp40/oss-repo-checkup/security/advisories/new> (or this repository's **Security** tab → **Advisories** → **Report a vulnerability**). Only the maintainers can see the report.

**请不要通过公开 issue、讨论区或 PR 报告安全问题。** 请使用 **GitHub 私有漏洞报告（Private Vulnerability Reporting）**：直达链接 <https://github.com/ruizzzp40/oss-repo-checkup/security/advisories/new>（或本仓库 **Security** 页 → **Advisories** → **Report a vulnerability**）。报告只有维护者可见。

Please include / 请尽量提供：

- affected version or commit, OS / kernel and bubblewrap version (for sandbox issues) / 受影响的版本或提交，沙箱问题请附操作系统、内核与 bubblewrap 版本；
- steps to reproduce, ideally with a **synthetic** test repository (please do not send live malware) / 复现步骤，最好附**合成**的测试仓库（请勿发送真实恶意样本）；
- impact you observed / 实际观察到的影响。

## Scope / 范围

In scope / 属于本策略范围：

- escape from the optional `--sandbox` (filesystem, network, process, environment-variable or resource-limit isolation) / 可选 `--sandbox` 的隔离被突破（文件系统、网络、进程、环境变量或资源限额）；
- leakage of `GITHUB_TOKEN` or other host secrets into logs, reports, caches or the sandbox / `GITHUB_TOKEN` 等宿主密钥泄漏到日志、报告、缓存或沙箱；
- `--public` output revealing real repository names, URLs, e-mail addresses or local paths it is supposed to remove / `--public` 输出泄漏本应清洗的真实名称、URL、邮箱或本地路径；
- unsafe cloning or parsing (path traversal, git hooks/filters executed on the host, crafted repository content causing code execution) / 克隆或解析不安全（路径穿越、在宿主上执行 git hooks/filter、恶意仓库内容导致代码执行）。

Out of scope / 不属于本策略范围：suspected vulnerabilities or malicious code **in third-party projects** found with this tool — please report those to the affected project's maintainers or ecosystem security team as described in [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md). Known residual risks of the sandbox (e.g. kernel or bubblewrap 0-days) are documented in [docs/p6-sandbox-design.md](docs/p6-sandbox-design.md); new practical exploits are still welcome.

使用本工具发现的**第三方项目**疑似漏洞或恶意代码，请按 [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) 向对应维护者或生态安全团队私下报告。沙箱的已知残余风险（如内核或 bubblewrap 0day）见 [docs/p6-sandbox-design.md](docs/p6-sandbox-design.md)；仍欢迎报告新的可利用问题。

## Supported versions / 支持的版本

| Version / 版本 | Supported / 是否支持 |
|---|---|
| default branch `main` / 默认分支 `main` | ✅ |
| anything else (forks, older commits) / 其他（fork、旧提交） | ❌ |

There is no formal release yet; security fixes land on the default branch `main` only. / 目前尚无正式发布版本，安全修复只在默认分支 `main` 上进行。

## Response times / 响应时限

We aim to **acknowledge receipt within 7 days** and to share an initial assessment within 14 days. This is a volunteer-maintained project, so fix timelines depend on severity and complexity; we will keep you updated in the private advisory. / 我们承诺 **7 天内确认收到**报告，并争取 14 天内给出初步评估；本项目由志愿者维护，修复时间视严重程度与复杂度而定，进展会在私有安全公告中同步。

## Disclosure / 披露

We follow coordinated disclosure: we will acknowledge the report, work on a fix, and publish a GitHub Security Advisory crediting the reporter (unless anonymity is requested) once a fix is available. / 我们遵循协调披露：确认收到、修复后发布 GitHub 安全公告，并致谢报告者（如不希望署名请注明）。
