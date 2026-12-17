"""GitHub 官方 REST API 客户端：单 token、限流感知、退避、磁盘缓存（缓存只存脱敏后的字段）。

配额记账（P0 修订，依据 livetest-2026-12-13 与 -r2 实测）：
- 每个 GitHub 响应都把 x-ratelimit-resource/limit/used/remaining/reset 记入 ledger；
- 实测 /user/{id} 与 /repos/{o}/{r} 返回的 x-ratelimit-used 属于一条与 /rate_limit 不一致的计数序列，
  其 reset 也与其它端点相差 1 秒。因此配额一致性检查按 (resource, 端点类别) 分序列独立进行，
  只有「同一序列内」出现 limit 变化、同窗口 used 回退/remaining 回升，才视为异常（可能是多出口/多身份）；
- 判断是否需要等待时取各序列中最紧的 remaining（保守，不绕过任何一条计数）；
- 运行开始与结束各读一次 /rate_limit（该接口不计入配额），在报告中并列给出 /rate_limit 增量与按响应头统计的请求数。
"""
import hashlib
import json
import os
import re
import time
from urllib.parse import urljoin, urlparse

import requests

from .hosts import ALLOWED_API_HOSTS, DisallowedHost, check_http_url

API = "https://api.github.com"
UA = "oss-repo-checkup/0.2 (+official API only; single identity)"
RESET_TOL = 2  # 秒：同一窗口 reset 的容差


class QuotaInconsistent(Exception):
    """同一序列内的限流头出现矛盾：同一窗口内 used 回退/剩余配额上升，或 limit 变化。
    可能意味着请求经由不同出口 IP 或不同身份计费，为避免无意中绕过限流而停止。"""


class BudgetExhausted(Exception):
    """本次运行设定的 API 调用预算用完，或限流且不允许等待。"""


class Resp:
    def __init__(self, status, body, link=None, from_cache=False, message=None, doc_url=None):
        self.status = status
        self.body = body
        self.link = link or ""
        self.from_cache = from_cache
        self.message = message      # GitHub 返回的错误信息（非 200 时），原样保存（该文本不含个人信息）
        self.doc_url = doc_url

    def last_page(self):
        m = re.search(r'[?&]page=(\d+)[^>]*>;\s*rel="last"', self.link)
        return int(m.group(1)) if m else None


MAX_REDIRECTS = 5
_REDIRECT_CODES = (301, 302, 303, 307, 308)


class RedirectRefused(Exception):
    """重定向目标不在白名单内（或跳数超限）：拒绝跟随。"""


def _now():
    return time.time()


def _err_fields(r):
    """从非 200 的 GitHub 响应里取 message / documentation_url（截断，且只取这两个字段）。"""
    try:
        j = r.json()
        if isinstance(j, dict):
            m = j.get("message")
            d = j.get("documentation_url")
            return (str(m)[:300] if m else None), (str(d)[:200] if d else None)
    except ValueError:
        pass
    return None, None


class Client:
    def __init__(self, cache_dir, token=None, max_core_calls=None, max_search_calls=None,
                 wait=True, max_wait_s=4000, reserve=1, ttl=7 * 86400, log=print, api=None, allowed_hosts=None):
        self.cache_dir = os.path.join(cache_dir, "http")
        os.makedirs(self.cache_dir, exist_ok=True)
        self.s = requests.Session()
        self.s.headers.update({"User-Agent": UA})
        self._authed = bool(token)
        self._token = token  # 不打印、不写盘；只会随请求发给 GitHub API 主机（见 _gh_headers）
        self.api = api or API  # 仅测试（本地 mock server）会改；运行时恒为官方地址
        self.allowed_hosts = frozenset(allowed_hosts) if allowed_hosts else ALLOWED_API_HOSTS
        self.max_core = max_core_calls
        self.max_search = max_search_calls
        self.wait = wait
        self.max_wait_s = max_wait_s
        self.reserve = reserve
        self.ttl = ttl
        self.log = log
        self.stats = {"core_calls": 0, "search_calls": 0, "external_calls": 0, "cache_hits": 0,
                      "not_modified_304": 0, "rate_limit_waits": 0, "secondary_limit_backoffs": 0,
                      "errors": 0}
        self.endpoints = {}
        self.rate = {}            # resource -> (remaining, reset)，仅在尚无响应头序列时由 /rate_limit 提供
        self.series = {}          # (resource, tag) -> {limit, used, remaining, reset, n}
        self.ledger = []          # 每个 GitHub 响应一条（仅聚合信息，无个人数据）
        self.rl_start = None      # 运行开始时 /rate_limit 快照
        self.rl_end = None
        self.quota_anomalies = []
        self.error_log = []       # 非 200 响应的 (端点类别, 状态码, message)，去重
        self._last_req = 0.0

    def _gh_headers(self):
        """仅发往 GitHub API 的请求头。token 绝不发给 Scorecard/deps.dev 等第三方主机。"""
        h = {"X-GitHub-Api-Version": "2022-11-28"}
        if self._token:
            h["Authorization"] = "Bearer " + self._token
        return h

    @property
    def authed(self):
        return self._authed

    # ---------- cache ----------
    def _key(self, url, params, accept):
        raw = url + "?" + json.dumps(params or {}, sort_keys=True) + "|" + (accept or "")
        return hashlib.sha256(raw.encode()).hexdigest()

    def _cpath(self, key):
        return os.path.join(self.cache_dir, key[:2], key + ".json")

    def _cread(self, key):
        p = self._cpath(key)
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        return None

    def _cwrite(self, key, obj):
        p = self._cpath(key)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = f"{p}.{os.getpid()}.tmp"      # 原子写：先写临时文件再替换，避免并发/中断留下半个 JSON（P3 实测过一次）
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, p)

    # ---------- rate limit ----------
    def _record_headers(self, r, resource, tag, conditional):
        h = r.headers
        res = h.get("x-ratelimit-resource", resource)
        lim, used, rem, rst = (h.get("x-ratelimit-limit"), h.get("x-ratelimit-used"),
                               h.get("x-ratelimit-remaining"), h.get("x-ratelimit-reset"))
        if rem is None or rst is None:
            return
        lim = int(lim) if lim is not None else None
        used = int(used) if used is not None else None
        rem, rst = int(rem), int(rst)
        self.ledger.append({"t": int(_now()), "tag": tag, "status": r.status_code, "resource": res,
                            "limit": lim, "used": used, "remaining": rem, "reset": rst,
                            "conditional": bool(conditional)})
        key = (res, tag)
        prev = self.series.get(key)
        self.series[key] = {"limit": lim, "used": used, "remaining": rem, "reset": rst,
                            "n": (prev["n"] + 1) if prev else 1}
        if not prev:
            return
        why = None
        same_window = abs(rst - prev["reset"]) <= RESET_TOL
        if prev["limit"] is not None and lim is not None and prev["limit"] != lim:
            why = f"X-RateLimit-Limit 变化 {prev['limit']} → {lim}"
        elif same_window and rem > prev["remaining"]:
            why = f"同一窗口（reset≈{rst}）内剩余配额上升 {prev['remaining']} → {rem}"
        elif same_window and used is not None and prev["used"] is not None and used < prev["used"]:
            why = f"同一窗口内 used 回退 {prev['used']} → {used}"
        if why:
            msg = f"{res}/{tag}：{why}"
            self.quota_anomalies.append(msg)
            self.log("[配额异常] " + msg + "；可能经由不同出口 IP/身份计费，按合规规则停止本次运行")
            raise QuotaInconsistent(msg)

    def _effective_remaining(self, resource):
        """各序列里最紧的 (remaining, reset)；无序列时退回 /rate_limit 快照。"""
        now = _now()
        cand = [(s["remaining"], s["reset"]) for (res, _t), s in self.series.items()
                if res == resource and s["reset"] > now]
        if cand:
            return min(cand)
        return self.rate.get(resource)

    def _endpoint_tag(self, url):
        if not url.startswith(self.api):
            m = re.match(r"https?://([^/]+)", url)
            return "外部:" + (m.group(1) if m else "?")
        u = url[len(self.api):]
        u = re.sub(r"/repos/[^/]+/[^/]+", "/repos/{o}/{r}", u)
        u = re.sub(r"/repositories/\d+", "/repositories/{id}", u)
        u = re.sub(r"/user/\d+", "/user/{id}", u)
        u = re.sub(r"/(issues|pulls)/\d+", r"/\1/{n}", u)
        return u

    def _sleep_until(self, reset, why):
        wait_s = max(0, reset - _now()) + 3
        if not self.wait or wait_s > self.max_wait_s:
            raise BudgetExhausted(f"{why}；需等待 {int(wait_s)} 秒（未允许等待或超过上限）")
        self.stats["rate_limit_waits"] += 1
        self.log(f"[限流] {why}，按 X-RateLimit-Reset 等待 {int(wait_s)} 秒 …")
        time.sleep(wait_s)

    def _pre_check(self, resource):
        if resource == "core" and self.max_core is not None and self.stats["core_calls"] >= self.max_core:
            raise BudgetExhausted("core 调用预算已用完")
        if resource == "search" and self.max_search is not None and self.stats["search_calls"] >= self.max_search:
            raise BudgetExhausted("search 调用预算已用完")
        rem = self._effective_remaining(resource)
        if rem and rem[0] is not None and rem[0] <= self.reserve and rem[1] > _now():
            self._sleep_until(rem[1], f"{resource} 剩余配额 {rem[0]}")
        # 串行 + 最小间隔，避免触发二级限流
        gap = 2.2 if resource == "search" else 0.8
        dt = _now() - self._last_req
        if dt < gap:
            time.sleep(gap - dt)

    def snapshot_rate(self):
        """读 /rate_limit（该接口不计入配额），返回 {resource: {used, remaining, limit, reset}}。"""
        r = self.s.get(self.api + "/rate_limit", headers=self._gh_headers(), timeout=30, allow_redirects=False)  # 不跟随重定向
        snap = {}
        if r.status_code == 200:
            for k, v in r.json().get("resources", {}).items():
                snap[k] = {"used": v.get("used"), "remaining": v.get("remaining"),
                           "limit": v.get("limit"), "reset": v.get("reset")}
        return snap

    def refresh_rate(self):
        """运行开始时调用：记录快照，并在尚无响应头序列时用于等待判断。"""
        snap = self.snapshot_rate()
        self.rl_start = {"t": int(_now()), "resources": {k: snap[k] for k in ("core", "search", "graphql") if k in snap}}
        for k, v in snap.items():
            self.rate[k] = (v["remaining"], v["reset"])
        return {k: self.rate.get(k) for k in ("core", "search", "graphql")}

    def finish(self):
        """运行结束时调用：再读一次 /rate_limit，并汇总两种口径。"""
        snap = self.snapshot_rate()
        self.rl_end = {"t": int(_now()), "resources": {k: snap[k] for k in ("core", "search", "graphql") if k in snap}}
        return self.usage_summary()

    def usage_summary(self):
        out = {"requests_sent": {"core": self.stats["core_calls"], "search": self.stats["search_calls"],
                                 "external": self.stats["external_calls"]},
               "cache_hits": self.stats["cache_hits"], "not_modified_304": self.stats["not_modified_304"]}
        res = {}
        if self.rl_start and self.rl_end:
            for k in self.rl_start["resources"]:
                a, b = self.rl_start["resources"][k], self.rl_end["resources"].get(k)
                if b and a["reset"] == b["reset"] and a["used"] is not None and b["used"] is not None:
                    res[k] = {"used_start": a["used"], "used_end": b["used"], "delta": b["used"] - a["used"],
                              "same_window": True}
                elif b:
                    res[k] = {"used_start": a["used"], "used_end": b["used"], "delta": None, "same_window": False}
        out["rate_limit_endpoint"] = res
        by = {}
        for e in self.ledger:
            d = by.setdefault((e["resource"], e["tag"]), {"resource": e["resource"], "tag": e["tag"], "n": 0,
                                                          "n_304": 0, "used_first": e["used"], "used_last": e["used"],
                                                          "reset": e["reset"]})
            d["n"] += 1
            d["n_304"] += 1 if e["status"] == 304 else 0
            d["used_last"] = e["used"]
        out["header_series"] = sorted(by.values(), key=lambda d: (d["resource"], d["tag"]))
        # 按响应头统计：同一 (resource, reset) 内 used 最大值与最小值之差（跨序列取各序列跨度之和不可靠，故逐序列给出）
        core_sent = self.stats["core_calls"] - self.stats["not_modified_304"]
        d = res.get("core", {}).get("delta")
        out["core_non304_requests"] = core_sent
        out["core_unaccounted"] = (core_sent - d) if d is not None else None
        out["quota_anomalies"] = list(self.quota_anomalies)
        out["errors_seen"] = list(self.error_log)
        return out

    # ---------- main ----------
    def _send(self, url, params, headers, post_json):
        """发请求但**不自动跟随重定向**：每一跳的 Location 都先过 check_http_url 白名单（https + 白名单主机 + 无内嵌凭据），
        跨主机时去掉 Authorization（令牌只发给原主机）；303 或 301/302 上的 POST 改为不带请求体的 GET；最多 MAX_REDIRECTS 跳。"""
        origin = (urlparse(url).hostname or "").lower()
        cur, hdrs, body, prm = url, dict(headers), post_json, params
        for _hop in range(MAX_REDIRECTS + 1):
            if body is None:
                r = self.s.get(cur, params=prm, headers=hdrs, timeout=60, allow_redirects=False)
            else:
                r = self.s.post(cur, json=body, headers=hdrs, timeout=60, allow_redirects=False)
            if r.status_code not in _REDIRECT_CODES:
                return r
            loc = r.headers.get("location") or r.headers.get("Location")
            if not loc:
                return r
            nxt = urljoin(cur, loc)
            try:
                check_http_url(nxt, self.allowed_hosts)
            except DisallowedHost as e:
                raise RedirectRefused(f"{r.status_code} → {(urlparse(nxt).hostname or '?')[:100]}：{e}") from None
            if (urlparse(nxt).hostname or "").lower() != origin:
                hdrs = {k: v for k, v in hdrs.items() if k.lower() not in ("authorization", "cookie")}
            if r.status_code == 303 or (r.status_code in (301, 302) and body is not None):
                body = None
            cur, prm = nxt, None
        raise RedirectRefused(f"重定向超过 {MAX_REDIRECTS} 跳")

    def get(self, path, params=None, accept=None, resource=None, sanitize=None,
            ttl=None, raw_text=False, ok=(200,), post_json=None):
        url = path if path.startswith("http") else self.api + path
        check_http_url(url, self.allowed_hosts)  # 白名单之外一律拒绝，不发请求
        is_github = urlparse(url).netloc.lower() == urlparse(self.api).netloc.lower()  # 精确比较主机:端口，不用前缀匹配
        resource = resource or ("search" if "/search/" in url else ("core" if is_github else "external"))
        if post_json is not None and is_github:
            raise ValueError("POST 只用于只读查询类外部 API（OSV），不得发往 GitHub")
        key = self._key(url, params if post_json is None else {"_post": json.dumps(post_json, sort_keys=True)}, accept)
        cached = self._cread(key)
        ttl = self.ttl if ttl is None else ttl
        if cached and _now() - cached["ts"] < ttl:
            self.stats["cache_hits"] += 1
            return Resp(cached["status"], cached["body"], cached.get("link"), True, cached.get("msg"))

        headers = self._gh_headers() if is_github else {}
        if accept:
            headers["Accept"] = accept
        if cached and cached.get("etag") and is_github:
            headers["If-None-Match"] = cached["etag"]

        r = None
        tag = self._endpoint_tag(url)
        for attempt in range(6):
            if is_github:
                self._pre_check(resource)
            self._last_req = _now()
            try:
                r = self._send(url, params, headers, post_json)
            except RedirectRefused as e:
                self.stats["errors"] += 1
                self.log(f"[拒绝重定向] {tag}: {e}")
                return Resp(0, None, message=f"拒绝重定向：{e}")
            except requests.RequestException as e:
                self.stats["errors"] += 1
                self.log(f"[网络错误] {tag}: {type(e).__name__}，退避重试")
                time.sleep(5 * (attempt + 1))
                continue
            if is_github:
                self.stats[resource + "_calls"] = self.stats.get(resource + "_calls", 0) + 1
                self.endpoints[tag] = self.endpoints.get(tag, 0) + 1
                self._record_headers(r, resource, tag, "If-None-Match" in headers)
            else:
                self.stats["external_calls"] += 1
                self.endpoints[tag] = self.endpoints.get(tag, 0) + 1

            if r.status_code == 304 and cached:
                self.stats["not_modified_304"] += 1
                cached["ts"] = _now()
                self._cwrite(key, cached)
                return Resp(cached["status"], cached["body"], cached.get("link"), True)
            if r.status_code in (403, 429) and is_github:
                ra = r.headers.get("retry-after")
                if ra:  # 二级限流
                    self.stats["secondary_limit_backoffs"] += 1
                    w = int(ra) + 1
                    if not self.wait or w > self.max_wait_s:
                        raise BudgetExhausted(f"二级限流，需等待 {w} 秒")
                    self.log(f"[二级限流] retry-after={w}s，等待")
                    time.sleep(w)
                    continue
                if r.headers.get("x-ratelimit-remaining") == "0":
                    self._sleep_until(int(r.headers.get("x-ratelimit-reset", _now() + 60)), "主限流耗尽")
                    continue
                if "secondary rate limit" in r.text.lower():
                    self.stats["secondary_limit_backoffs"] += 1
                    w = 60 * (2 ** attempt)
                    if not self.wait or w > self.max_wait_s:
                        raise BudgetExhausted("二级限流")
                    self.log(f"[二级限流] 指数退避 {w}s")
                    time.sleep(w)
                    continue
            if r.status_code == 202:  # stats 接口后台计算中
                time.sleep(4 * (attempt + 1))
                continue
            if r.status_code >= 500:
                time.sleep(5 * (attempt + 1))
                continue
            break
        else:
            return Resp(r.status_code if r is not None else 0, None, message="重试耗尽")

        status = r.status_code
        msg = doc = None
        if status == 200:
            if raw_text:
                body = r.text
            else:
                try:
                    body = r.json()
                except ValueError:
                    body = r.text
            if sanitize:
                body = sanitize(body)
        else:
            body = None
            msg, doc = _err_fields(r)
            if status >= 400:
                rec = (tag, status, msg)
                if rec not in self.error_log and len(self.error_log) < 30:
                    self.error_log.append(rec)
        obj = {"ts": _now(), "status": status, "body": body, "link": r.headers.get("link", ""),
               "etag": r.headers.get("etag") if status == 200 else None, "msg": msg}
        if status in (200, 404, 409, 422, 451) or status == 202:
            self._cwrite(key, obj)
        return Resp(status, body, obj["link"], False, msg, doc)
