# git log 与 API participation 周序列交叉核对：对齐修正

- 现象：块 D v1 评估记录的周序列相关系数中位 0.25，而 52 周总数吻合。
- 原因（我方 bug）：GitHub stats/participation 的最后一个元素是「上一个完整周」（周日 00:00 UTC 起），进行中的当前周不在其中；旧实现把末位当作当前周，git 侧整体错位一周。
- 排除的其他原因：周界（周日 vs 周一：周一对齐相关系数 0.94–0.99，但不是 1；周日对齐 + 末位前移一周后 26/26 个仓库逐周完全一致）；作者时间 vs 提交者时间（API 用作者时间，UTC）；合并提交与机器人提交（API 都计入，排除后与 API 不再一致）；默认分支（API 只统计默认分支）。
- 证据：commit_activity 接口带有每周起始时间戳，末位为 2026-12-06（当时已是 2026-12-13 UTC），与 participation 一致；coredns/kafka/svelte 在 12-13 当周已有 git 提交，API 全新读取的末位仍是 12-06 当周的数值。
- 局限：只在一天（周日凌晨，新一周刚开始 5 小时）观察。无法区分「结构性排除当前周」与「周界后统计缓存尚未翻新」；因此 crosscheck 同时计算两种对齐（末位=上一个完整周 / 含当前周），取逐周绝对差之和最小者并写明采用哪种。周中再次复核可进一步区分。

## 复算（离线，复用块 D v1 评估的缓存与部分克隆；scripts/recheck_crosscheck.py）

| 仓库 | API 52 周合计 | 旧对齐相关系数 | 新对齐相关系数 | 逐周完全一致周数 | 采用的窗口 |
|---|---|---|---|---|---|
| django/django | 1008 | -0.0094 | 1.0 | 52 | 上一个完整周为末位 |
| pallets/flask | 89 | 0.0242 | 1.0 | 52 | 上一个完整周为末位 |
| pallets/click | 466 | 0.5537 | 1.0 | 52 | 上一个完整周为末位 |
| psf/requests | 117 | 0.1827 | 1.0 | 52 | 上一个完整周为末位 |
| pytest-dev/pytest | 891 | 0.2105 | 1.0 | 52 | 上一个完整周为末位 |
| psf/black | 467 | 0.2009 | 1.0 | 52 | 上一个完整周为末位 |
| rails/rails | 5137 | 0.6285 | 1.0 | 52 | 上一个完整周为末位 |
| prometheus/prometheus | 2936 | 0.186 | 1.0 | 52 | 上一个完整周为末位 |
| etcd-io/etcd | 1383 | 0.3055 | 1.0 | 52 | 上一个完整周为末位 |
| helm/helm | 853 | 0.2141 | 1.0 | 52 | 上一个完整周为末位 |
| containerd/containerd | 1758 | 0.2463 | 1.0 | 52 | 上一个完整周为末位 |
| coredns/coredns | 807 | 0.4815 | 1.0 | 52 | 上一个完整周为末位 |
| caddyserver/caddy | 488 | 0.4921 | 1.0 | 52 | 上一个完整周为末位 |
| expressjs/express | 81 | -0.0233 | 1.0 | 52 | 上一个完整周为末位 |
| tokio-rs/tokio | 607 | 0.4134 | 1.0 | 52 | 上一个完整周为末位 |
| apache/kafka | 2172 | 0.3716 | 1.0 | 52 | 上一个完整周为末位 |
| vuejs/core | 512 | -0.3307 | 1.0 | 52 | 上一个完整周为末位 |
| sveltejs/svelte | 871 | 0.5553 | 1.0 | 52 | 上一个完整周为末位 |
| cli/cli | 2164 | 0.382 | 1.0 | 52 | 上一个完整周为末位 |
| hashicorp/terraform | 1335 | 0.376 | 1.0 | 52 | 上一个完整周为末位 |
| moment/moment | 68 | 0.4614 | 1.0 | 52 | 上一个完整周为末位 |
| Netflix/Hystrix | 2 | — | 1.0 | 52 | 上一个完整周为末位 |
| Netflix/ribbon | 2 | — | 1.0 | 52 | 上一个完整周为末位 |
| google/gson | 139 | 0.2044 | 1.0 | 52 | 上一个完整周为末位 |
| JodaOrg/joda-time | 29 | -0.0353 | 1.0 | 52 | 上一个完整周为末位 |
| jquery/jquery-ui | 17 | 0.2049 | 1.0 | 52 | 上一个完整周为末位 |
| angular/angular.js | 0 | — | — | — | — |
| atom/atom | 0 | — | — | — | — |
| request/request | 0 | — | — | — | — |
| facebookarchive/flux | 0 | — | — | — | — |
| spotify/docker-maven-plugin | 0 | — | — | — | — |
| square/otto | 0 | — | — | — | — |
| microsoft/vscode-chrome-debug | 0 | — | — | — | — |
| microsoft/vscode-node-debug | 0 | — | — | — | — |
| mozilla/DeepSpeech | 0 | — | — | — | — |
| uber/go-torch | 0 | — | — | — | — |
| atom/teletype | 0 | — | — | — | — |
| docker-archive/classicswarm | 0 | — | — | — | — |
| kubernetes-retired/heapster | 0 | — | — | — | — |

API 52 周合计>0 的仓库 26 个（其余 13 个全为 0，相关系数无定义）；旧对齐下 2 个因 git 侧整列为 0 而无定义
相关系数中位：旧 0.230（24 个有定义）→ 新 1.000（26 个）；最小：旧 -0.331 → 新 1.000
逐周完全一致（52/52 周）：新对齐下 26/26 个仓库；复算时间 2026-12-13
