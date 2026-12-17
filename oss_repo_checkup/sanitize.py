"""不可信文本的统一清洗与转义（render_untrusted）。

来自目标仓库或其运行结果的任何文字（文件路径、README 摘录、锁文件包名/版本、许可字段、候选仓库名、沙箱主机/命令/事件……）
在进入体检卡、报告、批量对比或终端输出前都必须经过这里：
- strip_controls：去掉 ANSI/OSC 转义序列、C0/C1 控制字符（\t \n \r 等空白类换成空格）、零宽字符与双向文本控制符；
- render_untrusted(md=True)：在 strip_controls 之后转义 Markdown/HTML 注入字符并截断；md=False 用于终端输出（只清洗，不转义）；
- valid_host：沙箱证据里的 host 字段只接受严格的主机名 / IPv4 / IPv6 格式，其余一律视为畸形。
"""
import ipaddress
import re

# ANSI CSI / OSC / 其他 ESC 序列（有长度上限，线性时间）
_ANSI_RX = re.compile(r"\x1b\[[0-?]{0,64}[ -/]{0,16}[@-~]|\x1b\][^\x07\x1b]{0,4096}(?:\x07|\x1b\\)?|\x1b[@-Z\\-_]|\x9b[0-?]{0,64}[ -/]{0,16}[@-~]")
# 零宽与不可见格式字符、双向文本控制符（LRM/RLM/ALM、嵌入/覆盖/隔离）、行/段分隔符、软连字符、BOM、行间注释符
_INVISIBLE = ("\u00ad\u061c\u180e\u200b\u200c\u200d\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e"
              "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\u206a\u206b\u206c\u206d\u206e\u206f\ufeff\ufff9\ufffa\ufffb")
_SPACE_LIKE = "\t\n\r\x0b\x0c\u2028\u2029"
_CTRL_RX = re.compile("[\x00-\x1f\x7f-\x9f" + _INVISIBLE + "]")
_MD_SPECIAL = {"&": "&amp;", "<": "&lt;", ">": "&gt;", "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "[": "\\[", "]": "\\]",
               "|": "\\|", "!": "\\!", "#": "\\#", "~": "\\~", "$": "\\$"}
_MD_RX = re.compile("[" + re.escape("".join(_MD_SPECIAL)) + "]")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RX = re.compile(r"^" + _LABEL + r"(?:\." + _LABEL + r")*\.?$")
MAX_INPUT_CHARS = 200_000  # 清洗前先截断，避免超长输入拖慢后续处理


def strip_controls(s):
    """去掉转义序列、控制字符、零宽与双向控制符；空白类控制字符换成一个空格。"""
    t = "" if s is None else str(s)
    if len(t) > MAX_INPUT_CHARS:
        t = t[:MAX_INPUT_CHARS]
    t = _ANSI_RX.sub("", t)
    return _CTRL_RX.sub(lambda m: " " if m.group(0) in _SPACE_LIKE else "", t)


def _truncate(t, limit):
    return t if limit is None or len(t) <= limit else t[:limit] + "…"


def escape_md(t):
    """转义 Markdown/HTML 有特殊含义的字符（含表格分隔符 |、链接方括号、代码反引号、HTML 尖括号）。"""
    return _MD_RX.sub(lambda m: _MD_SPECIAL[m.group(0)], t)


def render_untrusted(s, limit=600, md=True):
    """不可信文本 → 可安全放进 Markdown 表格/正文（md=True）或终端（md=False）的文字。"""
    t = _truncate(strip_controls(s).strip(), limit)
    return escape_md(t) if md else t


def valid_host(h):
    """严格的主机名 / IPv4 / IPv6 格式（不含端口、路径、空白、控制字符、Markdown/HTML 字符）。"""
    if not isinstance(h, str) or not h or len(h) > 253:
        return False
    x = h[1:-1] if h.startswith("[") and h.endswith("]") else h
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        pass
    return bool(_HOSTNAME_RX.match(x))


def render_terminal(s, limit=None):
    """终端输出：逐行 strip_controls（保留换行），去掉 ANSI/OSC、\\r、零宽与双向控制符，防止伪造/覆盖终端内容。"""
    t = "" if s is None else str(s)
    out = "\n".join(strip_controls(ln) for ln in t.split("\n"))
    return _truncate(out, limit)


def deep_strip(o, _depth=0):
    """渲染前对整个指标字典做一次「只清洗不转义」：所有字符串值与键都经过 strip_controls（不改变查表用的键名与状态文案）。
    Markdown/HTML 转义在各渲染点用 render_untrusted(md=True) 做（只转义一次，避免双重转义）。"""
    if _depth > 64:
        return None
    if isinstance(o, str):
        return strip_controls(o)
    if isinstance(o, dict):
        return {(strip_controls(k) if isinstance(k, str) else k): deep_strip(v, _depth + 1) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [deep_strip(v, _depth + 1) for v in o]
    return o
