"""采集器：所有数据仅来自 GitHub 官方 REST API、OpenSSF Scorecard API、deps.dev API。
写入缓存前脱敏：不保存 login / email / 姓名 / 头像，只保留数值 id 与聚合所需字段。"""
import random
from datetime import datetime, timedelta
from urllib.parse import quote

from .client import BudgetExhausted, QuotaInconsistent


def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


STAR_ACCEPT = "application/vnd.github.star+json"
EXEC_EXT = (".exe", ".dll", ".msi", ".scr", ".bat", ".ps1", ".zip", ".cmd", ".vbs", ".jar", ".apk", ".dmg", ".pkg", ".7z", ".rar")
MAX_PAGE = 400  # GitHub 列表分页上限（per_page=100 时约 4 万条）


# ---------- sanitizers ----------
def s_repo(b):
    if not isinstance(b, dict):
        return b
    keep = ["id", "name", "full_name", "description", "created_at", "pushed_at", "updated_at", "size",
            "stargazers_count", "forks_count", "subscribers_count", "open_issues_count", "archived",
            "disabled", "fork", "default_branch", "has_issues", "homepage", "topics", "language"]
    out = {k: b.get(k) for k in keep}
    out["license"] = (b.get("license") or {}).get("spdx_id")
    out["owner_type"] = (b.get("owner") or {}).get("type")
    out["parent"] = (b.get("parent") or {}).get("full_name")
    return out


def s_forks(b):
    return [{"id": x.get("id"), "owner_id": (x.get("owner") or {}).get("id"),
             "owner_type": (x.get("owner") or {}).get("type"), "created_at": x.get("created_at"),
             "pushed_at": x.get("pushed_at"), "size": x.get("size"), "name": x.get("name"),
             "stargazers_count": x.get("stargazers_count")} for x in (b or [])]


def s_user(b):
    if not isinstance(b, dict):
        return None
    return {"id": b.get("id"), "type": b.get("type"), "created_at": b.get("created_at"),
            "public_repos": b.get("public_repos"), "public_gists": b.get("public_gists"),
            "followers": b.get("followers"), "following": b.get("following"),
            "has_bio": bool(b.get("bio")), "has_blog": bool(b.get("blog")),
            "has_company": bool(b.get("company")), "has_location": bool(b.get("location")),
            "has_name": bool(b.get("name")), "has_twitter": bool(b.get("twitter_username"))}


def s_search_repos(b):
    items = []
    for x in (b or {}).get("items", []):
        items.append({"id": x.get("id"), "name": x.get("name"), "full_name": x.get("full_name"), "description": x.get("description"),
                      "topics": x.get("topics") or [], "language": x.get("language"), "archived": x.get("archived"),
                      "license": (x.get("license") or {}).get("spdx_id"),
                      "owner_id": (x.get("owner") or {}).get("id"), "owner_type": (x.get("owner") or {}).get("type"),
                      "fork": x.get("fork"), "stargazers_count": x.get("stargazers_count"),
                      "forks_count": x.get("forks_count"), "created_at": x.get("created_at"),
                      "pushed_at": x.get("pushed_at"), "size": x.get("size")})
    return {"total_count": (b or {}).get("total_count"), "items": items}


def s_count(b):
    return {"total_count": (b or {}).get("total_count")}


def s_issues(b):
    return [{"is_pr": "pull_request" in x, "state": x.get("state"), "created_at": x.get("created_at"),
             "closed_at": x.get("closed_at"), "comments": x.get("comments"),
             "assoc": x.get("author_association"), "user_type": (x.get("user") or {}).get("type")} for x in (b or [])]


def s_pulls(b):
    return [{"state": x.get("state"), "created_at": x.get("created_at"), "closed_at": x.get("closed_at"),
             "merged_at": x.get("merged_at"), "assoc": x.get("author_association")} for x in (b or [])]


def s_releases(b):
    return [{"tag": x.get("tag_name"), "published_at": x.get("published_at"), "prerelease": x.get("prerelease"),
             "draft": x.get("draft"), "assets": [{"name": a.get("name"), "size": a.get("size"),
                                                  "download_count": a.get("download_count")} for a in x.get("assets", [])]}
            for x in (b or [])]


def s_contents(b):
    return [{"name": x.get("name"), "type": x.get("type"), "size": x.get("size")} for x in (b or [])] if isinstance(b, list) else []


def s_comments(b):
    """issue 评论：只留数值 id/类型/关联身份/时间（用于首次回复时长），不留 login 与正文。"""
    return [{"user_id": (x.get("user") or {}).get("id"), "user_type": (x.get("user") or {}).get("type"),
             "assoc": x.get("author_association"), "created_at": x.get("created_at")} for x in (b or [])]


def s_search_issues(b):
    items = []
    for x in (b or {}).get("items", []):
        items.append({"number": x.get("number"), "is_pr": "pull_request" in x, "state": x.get("state"), "created_at": x.get("created_at"),
                      "closed_at": x.get("closed_at"), "comments": x.get("comments"), "user_id": (x.get("user") or {}).get("id"),
                      "user_type": (x.get("user") or {}).get("type")})
    return {"total_count": (b or {}).get("total_count"), "items": items}


def s_empty(b):
    return []


def s_history(b):
    """/stargazers/history：只含周起点时间戳与每日计数（聚合，无个人数据）。"""
    out = []
    for x in (b or []):
        if isinstance(x, dict) and "week" in x:
            out.append({"week": x.get("week"), "total": x.get("total"), "days": x.get("days")})
    return out


def s_scount(b):
    return {"count": (b or {}).get("count")} if isinstance(b, dict) else None


class Collector:
    def __init__(self, client, owner, repo, plan, log=print, seed=20261213):
        self.c = client
        self.o, self.r = owner, repo
        self.base = f"/repos/{owner}/{repo}"
        self.plan = plan
        self.log = log
        self.rng = random.Random(seed)
        self.notes = []

    def _safe(self, name, fn, default=None):
        try:
            return fn()
        except QuotaInconsistent:
            raise
        except BudgetExhausted as e:
            self.notes.append(f"{name}：因调用预算/限流未完成（{e}）")
            self.log(f"[预算] {name} 中止：{e}")
            return default

    # ---- repo ----
    def meta(self):
        r = self.c.get(self.base, sanitize=s_repo)
        if r.status != 200:
            raise RuntimeError(f"无法读取仓库元数据（HTTP {r.status}）")
        return r.body

    # ---- stars ----
    def stargazers(self, total_stars):
        """第三方仓库的 stargazer 账号列表在 2026-12-13 用 fine-grained PAT 实测对非协作者返回 403（classic token/OAuth 未测）：**不请求**，直接返回「策略性不可用」。
        A4.2（账号画像）因此固定为「无法判断」；A4 只用 /stargazers/history 曲线与计数。"""
        return {"pages": {}, "accessible_pages": 0, "total_pages": max(1, -(-total_stars // 100)), "spike_pages": [],
                "access": {"state": "policy_blocked", "status": 403, "message": None, "requested": False}}

    # ---- star history（公开聚合端点，第三方公开仓库可读，实测 2026-12-13） ----
    def star_history(self, max_pages):
        """GET /stargazers/count + /stargazers/history（每页 30 周，最新周在前）。只存周聚合计数。"""
        out = {"available": False, "status": None, "message": None, "weeks": [], "pages_fetched": 0,
               "last_page": None, "truncated": False, "count": None}

        def run():
            r = self.c.get(self.base + "/stargazers/count", sanitize=s_scount)
            if r.status == 200 and r.body:
                out["count"] = r.body.get("count")
            p = 1
            last = None
            while p <= max_pages:
                r = self.c.get(self.base + "/stargazers/history", params={"per_page": 30, "page": p}, sanitize=s_history)
                if p == 1:
                    out["status"], out["message"] = r.status, r.message
                    if r.status != 200:
                        return
                    out["available"] = True
                    last = r.last_page()
                    out["last_page"] = last
                if r.status != 200 or not r.body:
                    break
                out["weeks"].extend(r.body)
                out["pages_fetched"] = p
                if len(r.body) < 30 or (last and p >= last):
                    break
                p += 1
            else:
                out["truncated"] = True
            if last and out["pages_fetched"] < last and out["pages_fetched"] >= max_pages:
                out["truncated"] = True
        self._safe("star 历史（/stargazers/history）", run)
        if out["available"]:
            out["weeks"] = sorted(out["weeks"], key=lambda w: w["week"])
        if out["truncated"]:
            self.notes.append(f"star 历史按调用上限只读了最近 {out['pages_fetched']} 页（每页 30 周），更早的周未读取")
        if not out["available"]:
            self.notes.append(f"star 历史不可用：HTTP {out['status']} {out['message'] or ''}")
        return out

    # ---- forks ----
    def forks(self, total_forks, spread_pages, newest_pages):
        """按 created_at 正序（oldest）均匀抽页 + 倒序（newest）取最新页。"""
        out = {"oldest": {}, "newest": {}, "accessible_pages": None, "total_pages": max(1, -(-total_forks // 100))}

        def fetch(sort, p):
            return self.c.get(self.base + "/forks", params={"per_page": 100, "page": p, "sort": sort}, sanitize=s_forks)

        def run():
            r = fetch("oldest", 1)
            if r.status != 200:
                return
            out["oldest"][1] = r.body
            out["list_last_page"] = r.last_page() or 1
            cap = min(out["list_last_page"], MAX_PAGE)
            out["accessible_pages"] = cap
            k = spread_pages
            for p in sorted(set(max(1, round(1 + i * (cap - 1) / max(1, k - 1))) for i in range(k))):
                if p in out["oldest"]:
                    continue
                r = fetch("oldest", p)
                if r.status == 200 and r.body:
                    out["oldest"][p] = r.body
            for p in range(1, newest_pages + 1):
                r = fetch("newest", p)
                if r.status == 200 and r.body:
                    out["newest"][p] = r.body
        self._safe("fork 分页采样", run)
        return out

    # ---- users ----
    def users(self, ids, label):
        res = {}

        def run():
            for uid in ids:
                r = self.c.get(f"/user/{uid}", sanitize=s_user)
                if r.status == 200 and r.body:
                    res[uid] = r.body
                else:
                    res[uid] = {"id": uid, "missing": True, "status": r.status}
        self._safe(f"{label} 账号抽样", run)
        return res

    # ---- health ----
    def health(self, search=True, external=True):
        h = {}

        def run():
            r = self.c.get(self.base + "/releases", params={"per_page": 30}, sanitize=s_releases)
            h["releases"] = r.body if r.status == 200 else None
            r = self.c.get(self.base + "/stats/participation")
            h["participation"] = r.body if r.status == 200 else None
            r = self.c.get(self.base + "/contributors", params={"per_page": 1, "anon": "true"}, sanitize=s_empty)
            h["contributors_count"] = (r.last_page() or (1 if r.status == 200 else None))
            h["contributors_status"] = r.status
            r = self.c.get(self.base + "/commits", params={"per_page": 1}, sanitize=s_empty)
            h["commits_count"] = r.last_page()
            r = self.c.get(self.base + "/issues", params={"state": "all", "per_page": 100, "sort": "created", "direction": "desc"}, sanitize=s_issues)
            h["recent_issues"] = r.body if r.status == 200 else None
            r = self.c.get(self.base + "/pulls", params={"state": "closed", "per_page": 50, "sort": "updated", "direction": "desc"}, sanitize=s_pulls)
            h["recent_closed_pulls"] = r.body if r.status == 200 else None
        self._safe("维护健康度（GitHub）", run)

        def run_search():
            q = f"repo:{self.o}/{self.r}"
            for k, extra in (("open_issues", "is:issue is:open"), ("open_prs", "is:pr is:open")):
                r = self.c.get("/search/issues", params={"q": f"{q} {extra}", "per_page": 1}, sanitize=s_count)
                h["search_" + k] = (r.body or {}).get("total_count") if r.status == 200 else None
        if search:
            self._safe("维护健康度（search 计数）", run_search)
        if not external:
            return h
        # 外部官方免费 API（不消耗 GitHub 配额）
        r = self.c.get(f"https://api.securityscorecards.dev/projects/github.com/{self.o}/{self.r}", ttl=86400)
        h["scorecard"] = r.body if r.status == 200 else {"_status": r.status}
        pid = quote(f"github.com/{self.o}/{self.r}", safe="")
        r = self.c.get(f"https://api.deps.dev/v3/projects/{pid}", ttl=86400)
        h["depsdev_project"] = r.body if r.status == 200 else {"_status": r.status}
        r = self.c.get(f"https://api.deps.dev/v3alpha/projects/{pid}:packageversions", ttl=86400)
        h["depsdev_packageversions"] = r.body if r.status == 200 else {"_status": r.status}
        return h

    def response_sample(self, now, n=24, min_age_days=14, meta=None):
        """issue 首次回复时长抽样：取「创建于 >=14 天前」的 issue（避免还没来得及回复造成偏差），等距抽 n 个；
        有评论的才查评论（1 次请求/个）。返回 [{created_at, state, first_response_days, maint}]；无法取得返回 None。"""
        if meta is not None and meta.get("has_issues") is False:
            return []
        out = []
        cutoff = (now - timedelta(days=min_age_days)).strftime("%Y-%m-%d")

        def run():
            r = self.c.get("/search/issues", params={"q": f"repo:{self.o}/{self.r} is:issue created:<{cutoff}", "sort": "created", "order": "desc", "per_page": 100},
                           sanitize=s_search_issues)
            if r.status != 200:
                self.notes.append(f"issue 响应抽样：search 返回 HTTP {r.status}")
                return None
            items = [x for x in (r.body or {}).get("items", []) if not x.get("is_pr")]
            if not items:
                return []
            k = min(n, len(items))
            picks = [items[int(i * len(items) / k)] for i in range(k)]
            for it in picks:
                row = {"created_at": it["created_at"], "state": it["state"], "first_response_days": None, "maint": None}
                if it.get("comments"):
                    cr = self.c.get(f"{self.base}/issues/{it['number']}/comments", params={"per_page": 10}, sanitize=s_comments)
                    for c in (cr.body or []) if cr.status == 200 else []:
                        if c["user_id"] != it["user_id"] and c["user_type"] != "Bot" and c["created_at"]:
                            row["first_response_days"] = round(max(0.0, (_ts(c["created_at"]) - _ts(it["created_at"])).total_seconds() / 86400), 3)
                            row["maint"] = c["assoc"] in ("OWNER", "MEMBER", "COLLABORATOR")
                            break
                out.append(row)
            return out
        res = self._safe("issue 响应抽样", run, default=None)
        return res if res is not None else (out or None)

    # ---- impersonation ----
    def readme(self, repo_path):
        r = self.c.get(repo_path + "/readme", accept="application/vnd.github.raw+json", raw_text=True)
        return r.body if r.status == 200 else None

    def competitor_candidates(self, meta, params=None):
        """A2：按主题/关键词查官方搜索 API（每个查询 1 次），合并去重；再给预排名靠前的候选取 README（受 readme_fetch 限制）。"""
        from . import competitors as CP
        p = {**CP.DEFAULT_PARAMS, **(params or {})}
        pool, qs = {}, CP.build_queries(meta, p)

        def run():
            for label, q in qs:
                r = self.c.get("/search/repositories", params={"q": q, "sort": "stars", "order": "desc", "per_page": p["per_page"]}, sanitize=s_search_repos)
                for it in (r.body or {}).get("items", []) if r.status == 200 else []:
                    if it["id"] != meta["id"]:
                        pool.setdefault(it["id"], dict(it, via=label))
        self._safe("竞品候选搜索", run)
        cands = list(pool.values())
        cands.sort(key=lambda c: -CP.pre_score(meta, c, p))
        readmes = {}

        def run_readme():
            for c in cands[: p["readme_fetch"]]:
                readmes[c["id"]] = self.readme(f"/repositories/{c['id']}")
        self._safe("竞品 README", run_readme)
        return {"queries": [q for _, q in qs], "pool_size": len(cands), "cands": cands, "readmes": readmes}

    def competitor_candidates_v2(self, meta, params=None, pause=0.0):
        """A2 v2（P7）：替代品/对比/类别查询（每个查询 1 次搜索请求，按 stars 排序），合并去重并记录来源；排除项在排序时处理；给预排名靠前的候选取 README。"""
        from . import competitors as CP
        p = {**CP.PARAMS_V2, **(params or {})}
        pool, qs, per_q = {}, CP.build_queries_v2(meta, p), {}

        def run():
            for label, q in qs:
                r = self.c.get("/search/repositories", params={"q": q, "sort": "stars", "order": "desc", "per_page": p["per_page"]}, sanitize=s_search_repos)
                items = (r.body or {}).get("items", []) if r.status == 200 else []
                per_q[label] = len(items) if r.status == 200 else f"HTTP {r.status}"
                for it in items:
                    if it["id"] != meta["id"]:
                        c = pool.setdefault(it["id"], dict(it, via=label, via_alt=False))
                        c["via_alt"] = c["via_alt"] or label.startswith("alt_")
                if pause:
                    __import__("time").sleep(pause)
        self._safe("竞品候选搜索 v2", run)
        cands = list(pool.values())
        cands.sort(key=lambda c: -CP.pre_score_v2(meta, c, p))
        readmes = {}

        def run_readme():
            for c in [c for c in cands if not CP.is_derivative(meta, c)][: p["readme_fetch"]]:
                readmes[c["id"]] = self.readme(f"/repositories/{c['id']}")
        self._safe("竞品 README v2", run_readme)
        return {"queries": [q for _, q in qs], "per_query": per_q, "pool_size": len(cands), "cands": cands, "readmes": readmes}

    def impersonation_candidates(self, meta):
        res = {"searches": {}, "baseline_top": None}

        def run():
            qs = {"name": f"{self.r} in:name"}
            desc = (meta.get("description") or "")
            words = [w for w in __import__("re").findall(r"[A-Za-z][A-Za-z\-]{3,}", desc)][:4]
            if words:
                qs["description"] = " ".join(words) + " in:description"
            for k, q in qs.items():
                r = self.c.get("/search/repositories", params={"q": q, "sort": "stars", "order": "desc", "per_page": 50},
                               sanitize=s_search_repos)
                res["searches"][k] = r.body if r.status == 200 else None
        self._safe("仿冒候选搜索", run)

        def run_base():
            r = self.c.get("/search/repositories", params={"q": "stars:>10000", "sort": "stars", "order": "desc", "per_page": 100},
                           sanitize=s_search_repos, ttl=30 * 86400)
            res["baseline_top"] = r.body if r.status == 200 else None
        self._safe("基线（高星仓库 fork/star 比）", run_base)
        return res

    def candidate_details(self, cands):
        out = {}

        def run():
            for cd in cands:
                rid = cd["id"]
                d = {"readme": self.readme(f"/repositories/{rid}")}
                r = self.c.get(f"/repositories/{rid}/releases", params={"per_page": 10}, sanitize=s_releases)
                d["releases"] = r.body if r.status == 200 else None
                if self.plan.get("candidate_tree", True):
                    r = self.c.get(f"/repositories/{rid}/contents", sanitize=s_contents)
                    d["root"] = r.body if r.status == 200 else None
                out[rid] = d
        self._safe("仿冒候选详情", run)
        return out
