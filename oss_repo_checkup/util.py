import hashlib
import os
import re
import secrets
from datetime import UTC, datetime, timedelta, timezone

# 报告/指标里的时间戳时区：默认 UTC（ISO 时间以 Z 结尾）；可用 --tz 或环境变量 OSS_REPO_CHECKUP_TZ 配置为
# local（本机时区）、固定偏移（如 +08:00、UTC-05:30）或 IANA 时区名（如 Asia/Shanghai）。
TZ_ENV = "OSS_REPO_CHECKUP_TZ"
_TZ_OVERRIDE = None
_OFFSET_RX = re.compile(r"^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$", re.I)


def parse_tz(spec):
    """时区说明 → tzinfo；不合法时抛 ValueError。"""
    t = (spec or "").strip()
    if not t or t.upper() in ("UTC", "Z", "GMT", "UTC+0", "UTC+00:00"):
        return UTC
    if t.lower() == "local":
        return datetime.now().astimezone().tzinfo
    m = _OFFSET_RX.match(t)
    if m:
        h, mi = int(m.group(2)), int(m.group(3) or 0)
        if h > 14 or mi > 59:
            raise ValueError(f"时区偏移超出范围：{spec}")
        off = timedelta(hours=h, minutes=mi) * (1 if m.group(1) == "+" else -1)
        return UTC if not off else timezone(off)
    if len(t) > 64 or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+){0,3}", t):
        raise ValueError(f"无法识别的时区：{spec}")
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(t)
    except Exception as e:  # zoneinfo 的异常类型因平台而异
        raise ValueError(f"无法识别的时区：{spec}") from e


def set_report_tz(spec):
    """进程内覆盖报告时区（CLI --tz）；None 表示恢复为环境变量/默认 UTC。"""
    global _TZ_OVERRIDE
    if spec is not None:
        parse_tz(spec)
    _TZ_OVERRIDE = spec


def report_tz():
    return parse_tz(_TZ_OVERRIDE if _TZ_OVERRIDE is not None else os.environ.get(TZ_ENV, "UTC"))


def to_tz(dt):
    return dt.astimezone(report_tz()) if dt else None


def iso(dt, timespec="seconds"):
    """ISO 8601；UTC 用 Z 结尾。"""
    if dt is None:
        return None
    s = dt.isoformat(timespec=timespec)
    return s[:-6] + "Z" if s.endswith("+00:00") else s


def now_iso():
    return iso(datetime.now(report_tz()))


def tz_label(ts):
    """从 ISO 时间戳的后缀得出时区标签：Z/+00:00 → UTC，+08:00 → UTC+08:00；没有后缀 → 本地时间。"""
    t = str(ts or "")
    if t.endswith("Z") or t.endswith("+00:00"):
        return "UTC"
    m = re.search(r"([+-]\d{2}:\d{2})$", t)
    return f"UTC{m.group(1)}" if m else "本地时间"


def parse_ts(s):
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))




class Pseudo:
    """加盐哈希假名：盐只存本地、不进报告。"""
    def __init__(self, cache_dir):
        p = os.path.join(cache_dir, ".salt")
        if not os.path.exists(p):
            os.makedirs(cache_dir, exist_ok=True)
            with open(p, "w") as f:
                f.write(secrets.token_hex(16))
            os.chmod(p, 0o600)
        with open(p) as f:
            self.salt = f.read().strip()

    def __call__(self, kind, x):
        return f"{kind}_" + hashlib.sha256(f"{self.salt}:{kind}:{x}".encode()).hexdigest()[:6]
