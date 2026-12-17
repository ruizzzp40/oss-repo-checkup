# 负责任使用与漏洞披露（RESPONSIBLE_USE）

[English summary below]

oss-repo-checkup 输出的是**信号**——附证据、方法与置信度的线索，**不是判决**。正常的爆发式传播、合法的镜像与翻译、安装脚本里的常规联网、测试数据里的 base64，都可能触发信号。请按下面的原则使用。

## 1. 先核实，再下结论

- 把每条「可疑信号」「需关注」当作**需要人工复核的线索**：打开报告里给出的证据指针（文件、行、计数、API 字段），亲自确认它们存在且含义如你所想。
- 留意置信度与样本量：样本少时置信度被封顶；「无法判断」表示数据不可得或方法未达发布门槛，不要把它当作"有问题"或"没问题"。
- C5 动态沙箱的「需关注」只说明在少数入口、短时限、无外网条件下观察到某类行为，**不说明意图**，更不是恶意或投毒判定。

## 2. 疑似投毒或未公开漏洞：私下报告

在人工核实后仍怀疑存在供应链投毒、恶意代码或未公开漏洞时：

1. **不要公开**：不要在公开 issue、社交媒体、博客或公开报告里描述细节或点名项目。
2. **优先通过维护者的私密渠道报告**：
   - 仓库的 SECURITY.md（安全策略）里写明的联系方式；
   - GitHub 私密漏洞报告（仓库 Security 页 → Report a vulnerability，若维护者已开启 Private Vulnerability Reporting）；
   - 相应生态的安全团队：例如 npm（npm 官方安全报告渠道）、PyPI（PyPI 安全团队 / 恶意包举报）、RubyGems、crates.io 等，或 GitHub 安全团队（针对托管在 GitHub 上的恶意仓库）。
3. **报告内容**：说明你观察到的事实与复现步骤，附上证据；注明这些线索来自自动化工具、经过了哪些人工核实，以及哪些部分仍不确定。
4. **给对方合理的响应时间**，遵循协调披露（coordinated disclosure）惯例；在问题修复或维护者同意前不要公开细节。

## 3. 对外分享报告

- 对外分享前**始终使用 --public**（compare 用 compare --public），并人工复核输出里没有可识别的名称、路径、域名。
- **假名化 ≠ 匿名化**：star/fork 数与日期可能让熟悉领域的人推断出项目。
- **永远不要基于未核实的信号公开指认、点名或指控任何项目或个人**（例如"某项目刷星""某包是恶意的"）。如确需引用，先人工复核并给被提及方回应的机会。

## 4. 运行第三方代码（--sandbox）

- --sandbox 默认关闭，是实验性、尽力而为的隔离，不是恶意软件分析沙箱；只在专用虚拟机或一次性 CI runner 里使用，不要以 root 运行，不要在保存生产密钥的日常电脑上对高度可疑的仓库运行。
- 对没有 LICENSE 的公开仓库，克隆与本地执行是否合规，请自行评估。
- 不要用本工具去获取、传播或测试真实恶意样本；本项目自身也不下载来源或许可未核清的恶意包数据集。

## 5. 合规使用 API

只用一个令牌或不认证、顺序请求、遵守限流；**不要用多出口 IP、多令牌或代理轮换绕过限流**。本工具只读取公开数据。

## 6. 本项目自身的安全问题

发现 oss-repo-checkup 自身的安全问题（例如沙箱逃逸、令牌泄漏、--public 泄漏真实名称）时，请不要公开 issue，请通过 **GitHub 私有漏洞报告（Private Vulnerability Reporting）** 提交：本仓库 Security 页 → Advisories → Report a vulnerability。详见 [SECURITY.md](SECURITY.md)。

## 7. 免责声明

本工具及其报告依据 Apache License 2.0 第 7 条（无担保）与第 8 条（责任限制）"按原样"提供。输出是附证据、方法与置信度的信号，不构成对任何项目或个人的认定，也不是法律或安全审计意见；`--sandbox` 不保证能防御内核或 bubblewrap 的 0day；对没有 LICENSE 的公开仓库，克隆与本地执行（包括 `--sandbox`）是否合规由使用者自行评估并承担责任。完整措辞见 [README](README.md#免责声明)。

## 8. 异议与下架（移除请求）

如果任何开源项目或其维护者对本仓库中的引用内容、评估数据或示例有异议，请在本仓库提交 **GitHub Issue**：https://github.com/ruizzzp40/oss-repo-checkup/issues ，注明涉及的文件路径或条目及理由（无需提供或查找任何邮箱；公开 issue 里请勿附敏感信息）。我们会核实并尽快移除、匿名化或更正相关内容。涉及个人隐私时，公开 issue 里只写「请维护者联系我」（不附任何细节），维护者会跟进；也可以直接走 GitHub 官方的[私人信息移除政策（Private Information Removal Policy）](https://docs.github.com/en/site-policy/content-removal-policies/github-private-information-removal-policy)或 [DMCA 下架政策](https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy)流程。**从默认分支当前版本移除；涉及个人隐私时会视情况改写历史并联系 GitHub Support 清除缓存；已有 fork 与第三方镜像无法保证清除。**

本工具自身的安全漏洞不要走公开 issue，请按 [SECURITY.md](SECURITY.md) 通过 GitHub 私有漏洞报告提交。

---

## English summary

oss-repo-checkup reports **signals with evidence, method and confidence — never verdicts**.

- **Verify manually first.** Treat every signal as a lead; check the cited evidence yourself. "Cannot determine" is neither good nor bad. A C5 sandbox "needs attention" says nothing about intent and is not a malware/poisoning verdict.
- **Report privately.** If, after manual verification, you still suspect poisoning, malicious code or an undisclosed vulnerability, report it privately via the maintainer's SECURITY.md, GitHub Private Vulnerability Reporting, or the relevant ecosystem security team (npm, PyPI, RubyGems, crates.io, GitHub). Follow coordinated disclosure and give maintainers reasonable time.
- **Never publicly accuse or name projects based on unverified signals.** Use --public plus manual review before sharing anything; pseudonymisation is not anonymisation.
- **--sandbox** is off by default, experimental and best-effort — not a malware-analysis sandbox. Use a dedicated VM or ephemeral CI runner, never root, never a daily-driver machine with production secrets. For public repositories without a LICENSE, evaluate local-execution compliance yourself.
- **Respect API limits**: one identity, sequential requests, no IP/token/proxy rotation.
- Security issues in oss-repo-checkup itself: please do not open a public issue; use **GitHub Private Vulnerability Reporting** (this repository's Security tab → Advisories → Report a vulnerability), see [SECURITY.md](SECURITY.md).
- **Dispute & takedown:** if any open-source project or maintainer objects to a reference, evaluation data or example in this repository, please open a GitHub Issue at https://github.com/ruizzzp40/oss-repo-checkup/issues (no e-mail required; do not put sensitive details in a public issue). Security vulnerabilities in this tool go through [SECURITY.md](SECURITY.md) (GitHub Private Vulnerability Reporting). For privacy-sensitive matters, open a public issue that only asks the maintainer to follow up (no details), or use GitHub's official [Private Information Removal Policy](https://docs.github.com/en/site-policy/content-removal-policies/github-private-information-removal-policy) or [DMCA Takedown Policy](https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy) process directly. Content is removed from the current version of the default branch; where personal privacy is involved we will, as appropriate, rewrite history and contact GitHub Support to purge cached views. We cannot guarantee removal from existing forks or third-party mirrors.

The software and its reports are provided "AS IS" under Sections 7 (Disclaimer of Warranty) and 8 (Limitation of Liability) of the Apache License 2.0: signals with evidence, method and confidence, never verdicts; no guarantee against kernel or bubblewrap 0-days; for repositories without a LICENSE, you are responsible for evaluating whether local execution is permitted. Full wording: [README.en.md](README.en.md#disclaimer).
