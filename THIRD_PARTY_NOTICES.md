# Third-Party Notices / 第三方开源项目与数据源引用清单

oss-repo-checkup is Copyright 2026 kuma (GitHub @ruizzzp40) and licensed under the Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
This file lists the third-party software, external tools and public data sources that the project depends on, invokes or references, with their licenses and the conditions we follow. Licenses below were read from the installed package metadata of the pinned versions (`requirements-lock.txt` / `requirements-dev.txt`) and from the upstream projects' own license statements. **None of these third-party components are vendored or redistributed in this repository**; Python packages are installed by the user from PyPI, system tools come from the user's operating system.

本文件列出本项目依赖、调用或引用的第三方软件、外部工具与公开数据源，以及对应许可证和我们遵守的使用条件。本仓库**不内置、不再分发**任何第三方组件：Python 依赖由使用者从 PyPI 安装，系统工具来自使用者的操作系统。

## 1. Python runtime dependencies (direct + transitive, `requirements-lock.txt`)

| Package | Version | License (SPDX, from package metadata) | Upstream |
|---|---|---|---|
| requests (direct) | 2.34.2 | Apache-2.0 | https://github.com/psf/requests |
| numpy (direct) | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | https://numpy.org |
| matplotlib (direct) | 3.11.2 | Matplotlib License (PSF-based, BSD-compatible) | https://matplotlib.org |
| certifi | 2026.11.20 | MPL-2.0 | https://github.com/certifi/python-certifi |
| charset-normalizer | 3.5.3 | MIT | https://github.com/jawah/charset_normalizer |
| idna | 3.22 | BSD-3-Clause | https://github.com/kjd/idna |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3 |
| contourpy | 1.4.0 | BSD-3-Clause | https://github.com/contourpy/contourpy |
| cycler | 0.12.1 | BSD-3-Clause | https://matplotlib.org/cycler/ |
| fonttools | 4.69.1 | MIT | https://github.com/fonttools/fonttools |
| kiwisolver | 1.5.1 | BSD-3-Clause | https://github.com/nucleic/kiwi |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | https://github.com/pypa/packaging |
| pillow | 13.0.0 | MIT-CMU | https://github.com/python-pillow/Pillow |
| pyparsing | 3.3.3 | MIT | https://github.com/pyparsing/pyparsing |
| python-dateutil | 4.0.0 | BSD-3-Clause (metadata; upstream also documents Apache-2.0 for newer contributions) | https://github.com/dateutil/dateutil |
| tzdata | 2026.6 | Apache-2.0 | https://github.com/python/tzdata |

certifi (MPL-2.0) is used unmodified as an installed dependency; MPL-2.0 file-level copyleft therefore imposes no obligation on this project's own code.

## 2. Python development / test dependencies (`requirements-dev.txt`, not needed at run time)

| Package | Version | License | Upstream |
|---|---|---|---|
| pytest | 9.2.0 | MIT | https://github.com/pytest-dev/pytest |
| pytest-cov | 7.1.0 | MIT | https://github.com/pytest-dev/pytest-cov |
| coverage | 7.18.0 | Apache-2.0 | https://github.com/coveragepy/coveragepy |
| ruff | 0.17.7 | MIT | https://github.com/astral-sh/ruff |
| iniconfig | 2.3.1 | MIT | https://github.com/pytest-dev/iniconfig |
| pluggy | 1.7.0 | MIT | https://github.com/pytest-dev/pluggy |
| Pygments | 2.21.0 | BSD-2-Clause | https://pygments.org |
| setuptools (build backend) | >= 68 | MIT | https://github.com/pypa/setuptools |

## 3. External tools invoked as separate processes (not linked, not distributed)

| Tool | Tested version | License | How it is used |
|---|---|---|---|
| Python | 3.12+ (CI: 3.12, 3.13) | PSF-2.0 | Interpreter; `/usr/bin/python3` also runs the sandbox capability pre-check |
| git | 2.47 | GPL-2.0-only | Read-only partial/shallow clones of the target repository (`gitclone.py`), executed as a subprocess |
| bubblewrap (`bwrap`) | 0.12 | LGPL-2.0-or-later | Optional `--sandbox` only: namespace isolation, executed as a subprocess |
| util-linux `prlimit` | 2.41 | GPL-2.0-or-later | Optional `--sandbox` only: resource limits inside the sandbox |
| coreutils `timeout` | system | GPL-3.0-or-later | Optional `--sandbox` only: per-action kill timeout inside the sandbox |
| Node.js | 24 (optional) | MIT | Optional `--sandbox` only: runs npm lifecycle entry points of the target inside the sandbox |
| gitleaks | 8.x (CI only) | MIT | Secret scanning in `scripts/ci.sh`; not used by the tool itself |

Invoking these programs as separate executables does not make this project a derivative work of them; their licenses apply to the copies installed on the user's system.

## 4. Public data sources queried at run time

The tool only calls the official APIs below, sequentially, with at most one user-supplied token, honouring rate limits; it does not scrape web pages. Results are shown in the user's local report and cached locally (gitignored `cache*/`); the project does not publish or redistribute any of these databases.

| Source | Endpoint | Data license / terms | Our use and compliance notes |
|---|---|---|---|
| GitHub REST & GraphQL API | api.github.com | [GitHub Terms of Service](https://docs.github.com/site-policy/github-terms/github-terms-of-service) and API terms; content belongs to the respective repository owners | Live queries for the repository being checked using the user's own token (or anonymous). No scraping, no token/IP rotation. |
| OSV.dev | api.osv.dev | Each record keeps the license of its upstream source (mostly CC-BY-4.0, some CC0-1.0 / CC-BY-SA-4.0, and **some upstream sources use CC-BY-NC-ND-4.0**; see https://google.github.io/osv.dev/data/) | On-demand queries for the locked dependency versions of the repository being checked only. **No bulk download and no redistribution of the OSV database**; because some upstream records are CC-BY-NC-ND-4.0, this project never bundles, mirrors or republishes OSV records — reports only cite advisory IDs and short summaries for the user's own local use. Reports cite advisory IDs and name OSV.dev (and the upstream-license note) as the data source in the report header. |
| GitHub Advisory Database (GHSA) | via OSV.dev / GitHub API | CC-BY-4.0 (https://github.com/github/advisory-database/blob/main/LICENSE.md) | Used for advisory IDs/summaries (mostly reached through OSV.dev) and for cross-checks via the GitHub API. Attribution (report header + this file): "GitHub Advisory Database, © GitHub, Inc., CC-BY-4.0". |
| deps.dev (Open Source Insights) | api.deps.dev | Generated data CC-BY-4.0; use subject to the Google APIs Terms of Service; caching expressly permitted (https://docs.deps.dev/api/v3/) | On-demand cross-check of advisories / linked packages. Attribution (report header + this file): "Data from deps.dev (Open Source Insights), CC-BY-4.0". |
| OpenSSF Scorecard REST API | api.securityscorecards.dev | Data licensed under CDLA-Permissive-2.0 (Scorecard project README); the Scorecard software is Apache-2.0 | Scorecard results are shown side-by-side (never merged into our own scores) with attribution "OpenSSF Scorecard" and the data license in the report header. |

## 5. Data files shipped in this repository

| File | Provenance | License |
|---|---|---|
| `oss_repo_checkup/data/spdx_licenses.json` | Derived from the SPDX License List 3.29.0 (`licenses.json` from https://github.com/spdx/license-list-data); only identifiers plus `isOsiApproved` / `isDeprecated` flags are kept, no license texts | SPDX License List data; the upstream repository declares CC0-1.0 (older releases referenced CC-BY-3.0). We attribute SPDX in either case (see NOTICE): "SPDX License List, © the SPDX contributors / The Linux Foundation". |
| `oss_repo_checkup/data/telemetry_sdks.json` | Compiled by the author from public package / module names and script host names in each SDK's official documentation and package registries (identifiers only, no copied documentation text) | Part of this project, Apache-2.0 |
| `oss_repo_checkup/data/official_installers.json` | Compiled by the author from install commands published in each tool's official documentation (host names / URL prefixes only) | Part of this project, Apache-2.0 |
| `oss_repo_checkup/data/sandbox_probes/*` | Original code written for this project | Apache-2.0 |
| `tests/fixtures/license_texts.json` | Standard license texts (MIT, BSD-2-Clause, Apache-2.0, …) used only as test fixtures for license detection | Each text is under its own terms (license texts are generally freely redistributable verbatim) |
| `eval/datasets/*`, `eval/records/*` | Evaluation datasets and results produced by this project. Mostly synthetic or pseudonymised (`r000`, `f001`, `pop-001` …); some neutral classification datasets (license/profile, activity, competitor lists) name well-known public projects and record only public facts (license, archived status, public counts) | Apache-2.0 for our own annotations; facts about third-party projects belong to their owners. See the dispute & takedown channel in README / RESPONSIBLE_USE.md |

Names of third-party projects, registries and services are used only to identify them; all trademarks belong to their respective owners, and no endorsement is implied.

## 6. No affiliation / 无官方关联

oss-repo-checkup is an independent project. It is **not affiliated with, sponsored by or endorsed by GitHub, Google (deps.dev / OSV), the OpenSSF or PyPI**. 本项目与 GitHub、Google（deps.dev / OSV）、OpenSSF、PyPI 无官方关联、未获认可。

## 7. Dispute & takedown / 异议与下架

If any open-source project or maintainer objects to a reference, evaluation data or example in this repository, please open a GitHub Issue at https://github.com/ruizzzp40/oss-repo-checkup/issues (no e-mail needed; please do not include sensitive details in a public issue — security vulnerabilities in this tool go through [SECURITY.md](SECURITY.md) / GitHub Private Vulnerability Reporting). For privacy-sensitive matters, open a public issue that only asks the maintainer to follow up (no details), or use GitHub's official [Private Information Removal Policy](https://docs.github.com/en/site-policy/content-removal-policies/github-private-information-removal-policy) or [DMCA Takedown Policy](https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy) process directly. Content is removed from the current version of the default branch; where personal privacy is involved we will, as appropriate, rewrite history and contact GitHub Support to purge cached views. We cannot guarantee removal from existing forks or third-party mirrors.

如任何开源项目或维护者对本仓库中的引用内容、评估数据或示例有异议，请在 https://github.com/ruizzzp40/oss-repo-checkup/issues 提交 GitHub Issue（无需邮件；本工具自身的安全漏洞请按 [SECURITY.md](SECURITY.md) 走 GitHub 私有漏洞报告）。涉及个人隐私时，公开 issue 里只写「请维护者联系我」（不附任何细节），维护者会跟进；也可以直接走 GitHub 官方的[私人信息移除政策（Private Information Removal Policy）](https://docs.github.com/en/site-policy/content-removal-policies/github-private-information-removal-policy)或 [DMCA 下架政策](https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy)流程。从默认分支当前版本移除；涉及个人隐私时会视情况改写历史并联系 GitHub Support 清除缓存；已有 fork 与第三方镜像无法保证清除。
