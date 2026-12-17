"""公开版（--public）：把一份 metrics 变成「可对外分享」的形态——项目名、候选仓库名、描述全部假名化。

约定：
- 默认输出是**内部版**（含项目名，报告顶部有“内部报告”提示）；只有 --public 才会把输出标记为 audience=public，
  而标记为 public 的输出一定经过本模块处理（cli 里没有“只标记不处理”的路径）；
- 假名 = 加盐哈希前 6 位（盐在本地缓存 .salt，不进报告）：project_xxxxxx / cand_xxxxxx；
- 本地映射（假名 → 真名）只写入缓存目录的 public_names.json（600 权限），不进任何输出目录；
- 假名化 ≠ 匿名化：star/fork 数量、创建日期等仍保留，熟悉该领域的人可能据此推断项目。报告里会写明这一点。
"""
import copy
import json
import os
import re

from .sandbox import public_view as sandbox_public_view


def project_alias(pseudo, full_name):
    return pseudo("project", full_name.lower())


MIN_SCRUB_LEN = 2  # jq、fd 这类 2 字符短名也替换（词边界匹配）；1 个字符的名称太容易误伤，不替换
_SCHEMA_KEYS = None


def schema_keys():
    """本工具代码里以字符串字面量出现过的标识符（metrics 的字段名）：公开版清洗字典键时不改这些键，避免仓库恰好叫 meta/rows 之类时破坏结构。"""
    global _SCHEMA_KEYS
    if _SCHEMA_KEYS is None:
        keys = set()
        base = os.path.dirname(os.path.abspath(__file__))
        for root, _dirs, files in os.walk(base):
            for fn in files:
                if fn.endswith(".py"):
                    try:
                        with open(os.path.join(root, fn), encoding="utf-8") as f:
                            keys.update(re.findall(r"[\"']([A-Za-z][A-Za-z0-9_]{0,40})[\"']", f.read()))
                    except OSError:
                        continue
        _SCHEMA_KEYS = frozenset(keys)
    return _SCHEMA_KEYS


def name_patterns(words, alias_of=None, repl="［已去除］"):
    """真实名称 → (正则, 替换) 列表：词边界、不区分大小写，长名优先；长度 >= MIN_SCRUB_LEN。"""
    return [(re.compile(r"(?<![A-Za-z0-9_-])" + re.escape(w) + r"(?![A-Za-z0-9_-])", re.I), (alias_of or {}).get(w, repl))
            for w in sorted(words, key=len, reverse=True) if isinstance(w, str) and len(w.strip()) >= MIN_SCRUB_LEN]


def scrub_tree(obj, fn):
    """递归对字符串值与字典键应用 fn（键若是本工具的字段名则保持不变）。"""
    keep = schema_keys()

    def walk(x, depth=0):
        if depth > 100:
            return None
        if isinstance(x, str):
            return fn(x)
        if isinstance(x, list):
            return [walk(i, depth + 1) for i in x]
        if isinstance(x, tuple):
            return tuple(walk(i, depth + 1) for i in x)
        if isinstance(x, dict):
            return {(k if not isinstance(k, str) or k in keep else fn(k)): walk(v, depth + 1) for k, v in x.items()}
        return x
    return walk(obj)


def _scrub(obj, words, alias_of):
    """递归替换字符串值**和字典键**里的真实名称（词边界、不区分大小写；>= 2 个字符的名称都替换，含 jq/fd 这类短名）。"""
    pats = name_patterns(words, alias_of)

    def sub(x):
        for rx, al in pats:
            x = rx.sub(al, x)
        return x
    return scrub_tree(obj, sub)


def publicize(m, pseudo):
    """返回 (公开版 metrics, 映射 {假名: 真名})。不修改入参。"""
    m = copy.deepcopy(m)
    real = m["repo"]
    owner, name = real.split("/", 1)
    alias = project_alias(pseudo, real)
    mapping = {alias: real}
    words = {real: alias, name: alias, owner: alias}
    meta = m.get("meta") or {}
    for k in ("full_name", "name"):
        if k in meta:
            meta[k] = alias
    meta["description"] = None
    meta["homepage"] = None
    meta["topics"] = []
    b = m.get("baseline_repo")
    if b and not b.startswith("project_"):
        ba = project_alias(pseudo, b)
        mapping[ba] = b
        bo, bn = b.split("/", 1)
        words.update({b: ba, bn: ba, bo: ba})
        m["baseline_repo"] = ba
        if m.get("baseline"):
            m["baseline"]["repo"] = ba
    for rows_owner in (m.get("impersonation") or {}).get("rows", []) + (m.get("originality") or {}).get("rows", []):
        cid = rows_owner.get("repo_id", rows_owner.get("id"))
        ca = pseudo("cand", cid)
        mapping[ca] = f"repo_id:{cid}"
        if rows_owner.get("name"):
            words[rows_owner["name"]] = ca
        for k in ("name", "repo_id", "id"):
            if k in rows_owner:
                rows_owner[k] = ca
        rows_owner.pop("full_name", None)
    if (m.get("originality") or {}).get("parent"):
        m["originality"]["parent"] = "（公开版已省略）"
    if m.get("meta"):
        m["meta"]["parent"] = None
    m["repo"] = alias
    if m.get("sandbox") and not m["sandbox"].get("public"):  # 动态沙箱：主机/IP、命令原文、路径、环境变量名一律不进公开版
        m["sandbox"] = sandbox_public_view(m["sandbox"])
    m = _scrub(m, words, words)
    m["audience"] = "public"
    return m, mapping


def save_mapping(cache_dir, mapping):
    p = os.path.join(cache_dir, "public_names.json")
    cur = {}
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            cur = json.load(f)
    cur.update(mapping)
    os.makedirs(cache_dir, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(cur, f, ensure_ascii=False, indent=1)
    os.chmod(p, 0o600)
    return p
