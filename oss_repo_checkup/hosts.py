"""主机白名单：运行时所有出站请求只允许这些主机（合规硬约束，CI 里另有静态扫描测试）。"""
from urllib.parse import urlparse

# HTTP API：只有四个官方 API 主机（GitHub、OpenSSF Scorecard、deps.dev、OSV.dev）
ALLOWED_API_HOSTS = frozenset({"api.github.com", "api.securityscorecards.dev", "api.deps.dev", "api.osv.dev"})
# git 协议（只读克隆公开仓库，https 传输）：只有 github.com；不是网页抓取
GIT_HOSTS = frozenset({"github.com"})


LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})


class DisallowedHost(Exception):
    """试图访问白名单之外的主机。"""


def host_of(url):
    return (urlparse(url).hostname or "").lower()


def check_http_url(url, allowed=ALLOWED_API_HOSTS):
    """只放行 https + 白名单主机、无内嵌凭据；http 仅限回环地址（本地 mock server 测试用）。"""
    u = urlparse(url)
    h = (u.hostname or "").lower()
    if h not in allowed:
        raise DisallowedHost(f"主机 {h or '?'} 不在白名单 {sorted(allowed)}")
    if u.username or u.password:
        raise DisallowedHost("URL 不允许内嵌凭据")
    if u.scheme != "https" and not (u.scheme == "http" and h in LOOPBACK):
        raise DisallowedHost(f"协议 {u.scheme or '?'} 不允许（只允许 https）")
    return h
