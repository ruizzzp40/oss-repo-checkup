"""测试公共件：假 Session（FakeNet）按路由返回 tests/fixtures/github 下的原始形状响应，不访问网络。"""
import json
import os
import re
from collections import defaultdict
from datetime import UTC, datetime
from urllib.parse import urlparse

import pytest

import oss_repo_checkup.client as client_mod

T0 = 1_800_000_000  # 假的“现在”无关紧要，仅用于 reset 数值
FIX = os.path.join(os.path.dirname(__file__), "fixtures", "github")
OWNER, REPO = "acme-labs", "zeta-lib"
TOKEN = "test-token-not-real"
PII_MARKERS = ["pii-", "PII Dev", "PII Alice", "PIICorp", "PIIville", "PII bio", "PII title", "PII body", "example.invalid/pii"]


def fx(name, owner=OWNER, repo=REPO):
    """读取 fixture 文本并把示例 owner/repo 换成指定值。.json 返回对象，其余返回 str。"""
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        t = f.read().replace(OWNER, owner).replace(REPO, repo)
    return json.loads(t) if name.endswith(".json") else t


class FakeResp:
    def __init__(self, status, body, headers=None):
        self.status_code = status
        self._body = body
        self.headers = {k.lower(): str(v) for k, v in (headers or {}).items()}
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not json")
        return self._body


class FakeNet:
    """按正则路由；GitHub 响应附带限流头：
    - /user/{id} 与 /repos/{o}/{r}（恰好两段）走“影子”计数序列（实测与 /rate_limit 不一致，reset 差 1 秒）；
    - 其它 core 端点走“真实”序列；/search 走 search 资源。"""

    def __init__(self):
        self.routes = []
        self.calls = []        # (url, params, headers)
        self.n = {"phantom": 0, "real": 0, "search": 0}
        self.auth_by_host = defaultdict(set)

    @property
    def tokens_seen(self):
        return self.auth_by_host.get("api.github.com", set())

    def add(self, pattern, handler):
        self.routes.append((re.compile(pattern), handler))

    def rate_headers(self, url):
        path = url.replace("https://api.github.com", "")
        p = path.split("?")[0]
        if p.startswith("/search/"):
            k, res, lim, rst = "search", "search", 30, T0 + 60
        elif re.fullmatch(r"/user/\d+", p) or re.fullmatch(r"/repos/[^/]+/[^/]+", p):
            k, res, lim, rst = "phantom", "core", 5000, T0 + 3599
        else:
            k, res, lim, rst = "real", "core", 5000, T0 + 3600
        return k, {"x-ratelimit-resource": res, "x-ratelimit-limit": lim, "x-ratelimit-reset": rst}, lim

    def session(self):
        net = self

        class S:
            def __init__(self):
                self.headers = {}

            def post(self, url, json=None, headers=None, timeout=None, allow_redirects=True):
                return self.get(url, params={"_json": json}, headers=headers, timeout=timeout, allow_redirects=allow_redirects)

            def get(self, url, params=None, headers=None, timeout=None, allow_redirects=True):
                assert allow_redirects is False, "客户端必须禁用自动重定向（逐跳校验白名单）"
                net.calls.append((url, dict(params or {}), dict(headers or {})))
                host = urlparse(url).hostname
                merged = {**self.headers, **(headers or {})}
                if merged.get("Authorization"):
                    net.auth_by_host[host].add(merged["Authorization"])
                if url.endswith("/rate_limit"):
                    res = {k: {"limit": 5000, "used": net.n["real"], "remaining": 5000 - net.n["real"], "reset": T0 + 3600}
                           for k in ("core", "graphql")}
                    res["search"] = {"limit": 30, "used": net.n["search"], "remaining": 30 - net.n["search"], "reset": T0 + 60}
                    return FakeResp(200, {"resources": res})
                for rx, h in net.routes:
                    if rx.search(url):
                        out = h(url, params or {}, headers or {}) if callable(h) else h
                        status, body = out[0], out[1]
                        hd = dict(out[2]) if len(out) > 2 else {}
                        parsed = urlparse(url)
                        if parsed.scheme == "https" and parsed.hostname == "api.github.com":
                            k, rh, lim = net.rate_headers(url)
                            if status != 304:
                                net.n[k] += 1
                            hd.update(rh)
                            hd["x-ratelimit-used"] = net.n[k]
                            hd["x-ratelimit-remaining"] = lim - net.n[k]
                        return FakeResp(status, body, hd)
                return FakeResp(404, {"message": "Not Found"}, {})
        return S()


@pytest.fixture
def net(monkeypatch):
    n = FakeNet()
    monkeypatch.setattr(client_mod.requests, "Session", n.session)
    monkeypatch.setattr(client_mod.time, "sleep", lambda s: None)
    return n


def weeks_fixture():
    return fx("history_weeks.json")


def _link(path, last):
    return {"link": f'<https://api.github.com{path}?page={last}>; rel="last"'}


def install_repo(net, stars_status=403, history=True, forks=True, owner=OWNER, repo=REPO, candidates=True):
    """给 net 装上 owner/repo 的路由。stars_status: 403/200/401。返回 repo 元数据（原始形状）。"""
    f = lambda n: fx(n, owner, repo)  # noqa: E731
    base = f"/repos/{re.escape(owner)}/{re.escape(repo)}"
    meta = f("repo.json")
    total = meta["stargazers_count"]
    weeks = weeks_fixture()
    net.add(rf"{base}$", (200, meta, {"etag": '"m"'}))
    net.add(rf"{base}/stargazers/count", (200, {"count": total}))
    if history:
        def hist(url, params, headers):
            p = int(params.get("page", 1))
            chunk = weeks[::-1][(p - 1) * 30:p * 30]  # 最新周在前
            return 200, chunk, _link(f"/repos/{owner}/{repo}/stargazers/history", 1) if p == 1 else {}
        net.add(rf"{base}/stargazers/history", hist)
    else:
        net.add(rf"{base}/stargazers/history", (404, {"message": "Not Found"}))
    if stars_status == 403:
        net.add(rf"{base}/stargazers$", (403, {"message": "Resource not accessible by personal access token",
                                              "documentation_url": "https://docs.github.com/rest"}))
    elif stars_status == 401:
        net.add(rf"{base}/stargazers$", (401, {"message": "Requires authentication"}))
    elif stars_status == 200:
        net.add(rf"{base}/stargazers$", (200, f("stargazers_ok.json")))
    if forks:
        net.add(rf"{base}/forks$", lambda u, p, h: (200, f("forks.json") if int(p.get("page", 1)) == 1 else []))
    net.add(r"/user/(\d+)$", lambda u, p, h: (200, dict(f("user.json"), id=int(u.rsplit("/", 1)[1]))))
    # 健康度
    net.add(rf"{base}/releases$", (200, f("releases_target.json")))
    net.add(rf"{base}/stats/participation", (200, f("participation.json")))
    net.add(rf"{base}/contributors$", (200, [{"id": 1}], _link(f"/repos/{owner}/{repo}/contributors", 5)))
    net.add(rf"{base}/commits$", (200, [{"sha": "a"}], _link(f"/repos/{owner}/{repo}/commits", 321)))
    net.add(rf"{base}/issues$", (200, f("issues.json")))
    net.add(rf"{base}/pulls$", (200, f("pulls.json")))
    net.add(rf"{base}/readme$", (200, f("readme_target.md")))
    # 搜索
    def search_issues(u, p, h):
        if "created:<" in p.get("q", ""):  # issue 响应抽样：每 3 个 issue 里 1 个无评论，其余有评论
            items = [dict(x, comments=(2 if x["number"] % 3 else 0)) for x in f("issues.json")]
            return 200, {"total_count": len(items), "items": items}
        return 200, f("search_count.json")
    net.add(r"/search/issues", search_issues)

    def comments(u, p, h):
        n = int(u.rstrip("/").split("/")[-2])
        author = 7000 + n - 1
        day = f("issues.json")[n - 1]["created_at"][:10]
        d0 = int(day[-2:])
        return 200, [{"user": {"id": author, "login": "pii-issuer", "type": "User", "email": "pii-c@example.invalid"}, "author_association": "NONE", "body": "PII body",
                      "created_at": f"2026-11-{d0:02d}T01:00:00Z"},
                     {"user": {"id": 99, "login": "pii-maint", "type": "User"}, "author_association": "MEMBER", "body": "PII body", "created_at": f"2026-11-{d0 + 2:02d}T01:00:00Z"}]
    net.add(rf"{base}/issues/\d+/comments$", comments)
    net.add(r"/search/repositories", lambda u, p, h: (200, f("search_top.json") if "stars:>" in p.get("q", "") else (f("search_repos.json") if candidates else {"total_count": 0, "items": []})))
    readmes = {"1001": "readme_clone.md", "1002": "readme_clone.md", "1003": "readme_other.md"}
    net.add(r"/repositories/(\d+)/readme$", lambda u, p, h: (200, f(readmes[u.split("/")[-2]])))
    net.add(r"/repositories/1001/releases$", (200, f("releases_squatter.json")))
    net.add(r"/repositories/\d+/releases$", (200, []))
    net.add(r"/repositories/1001/contents$", (200, f("contents_squatter.json")))
    net.add(r"/repositories/\d+/contents$", (200, [{"name": "README.md", "type": "file", "size": 1}]))
    # 外部官方 API
    net.add(r"api\.securityscorecards\.dev/", (200, f("scorecard.json")))
    net.add(r"api\.deps\.dev/v3/projects/[^:]+$", (200, f("depsdev_project.json")))
    return meta


NOW_DT = datetime(2026, 12, 13, 4, 0, tzinfo=UTC)
NOW_TS = NOW_DT.timestamp()


class FixedDT(datetime):
    """让 cli 里的“现在”固定，快照与时间相关的指标才可复现。"""
    @classmethod
    def now(cls, tz=None):
        return NOW_DT.astimezone(tz) if tz else NOW_DT.replace(tzinfo=None)


def run_cli(tmp_path, monkeypatch, net, token=True, extra=(), owner=OWNER, repo=REPO, no_clone=True):
    """跑一次完整 CLI（FakeNet 提供数据），返回 (退出码, report.md 文本, metrics dict, 输出目录)。"""
    from oss_repo_checkup import cli, util, vulndb
    monkeypatch.setattr(cli, "datetime", FixedDT)
    monkeypatch.setattr(util, "datetime", FixedDT)
    monkeypatch.setattr(vulndb, "datetime", FixedDT)
    if token:
        monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    else:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    out = tmp_path / "out"
    code = cli.main([f"https://github.com/{owner}/{repo}", "--out", str(out), "--cache", str(tmp_path / "cache"), "--no-wait", *(["--no-clone"] if no_clone else []), *extra])
    d = [p for p in out.iterdir() if p.is_dir()][0]
    return code, (d / "report.md").read_text(encoding="utf-8"), json.loads((d / "metrics.json").read_text(encoding="utf-8")), d


def make_history_repo(dest, now_ts, spec):
    """用真实 git 造一个 bare 仓库作为“克隆”：spec = [(几天前, 作者键, 是否机器人)]。作者姓名/邮箱含故意植入的假个人信息。
    源仓库开启 uploadpack.allowFilter 以便测试部分克隆。"""
    import subprocess
    import tempfile
    env_base = {"PATH": os.environ["PATH"], "HOME": str(dest), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    with tempfile.TemporaryDirectory() as w:
        def git(*a, env=None):
            subprocess.run(["git", *a], cwd=w, env={**env_base, **(env or {})}, check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        git("config", "uploadpack.allowFilter", "true")
        git("config", "uploadpack.allowAnySHA1InWant", "true")
        for days, who, bot in sorted(spec, key=lambda x: -x[0]):
            t = int(now_ts - days * 86400)
            name, mail = (("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com") if bot else (f"PII Dev {who}", f"pii-dev-{who}@example.invalid"))
            git("commit", "-q", "--allow-empty", "-m", f"c {days} {who}", env={"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": mail, "GIT_COMMITTER_NAME": name,
                                                                                  "GIT_COMMITTER_EMAIL": mail, "GIT_AUTHOR_DATE": f"{t} +0000", "GIT_COMMITTER_DATE": f"{t} +0000"})
        subprocess.run(["git", "clone", "-q", "--bare", w, str(dest)], env=env_base, check=True, capture_output=True)
    subprocess.run(["git", f"--git-dir={dest}", "config", "uploadpack.allowFilter", "true"], env=env_base, check=True, capture_output=True)
    return str(dest)
