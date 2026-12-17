"""A1 原创性：是否有更早的上游。只产出「相似性证据」和「历史特征」，不下「抄袭/原创」结论。

- 代码指纹：归一化（去注释、字符串→s、数字→n、非关键字标识符→v、去空白）后的 token 流，k-gram + winnowing（Schleimer 等 2003）；
  比较用「包含度」containment(A in B) = |FA ∩ FB| / |FA|（子集拷贝、拷贝后加自己的代码都能被发现）。
- 历史特征：只用 git log 的时间戳与提交数（不含正文）：单提交/极少提交（历史被压缩 → 无法判断先后）、
  首个提交早于仓库创建很久（导入式历史）、大批相同时间戳（历史被重写/批量导入的迹象）。
- 仓库代码只当文本读，不执行、不解释。阈值在采集评估数据前冻结（DEFAULT_PARAMS）。
"""
import hashlib
import re
from collections import deque

DEFAULT_PARAMS = {
    "k": 16, "w": 10,
    "min_shared": 100, "contain_min": 0.5,
    "max_files": 400, "max_file_bytes": 200_000, "min_file_bytes": 200, "max_total_bytes": 8_000_000,
    "import_days": 30, "same_ts_share": 0.5, "min_commits": 3,
}
HASH_C = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".cs", ".kt", ".swift", ".scala", ".php", ".m", ".dart"}
HASH_PY = {".py", ".rb", ".sh", ".pl"}
EXTS = HASH_C | HASH_PY
SKIP_DIRS = {"node_modules", "vendor", "third_party", "thirdparty", "dist", "build", ".git", "target", "__pycache__", "site-packages", "external", "deps", "testdata", "fixtures"}
KEYWORDS = frozenset("""abstract and as assert async await begin bool boolean break byte case catch char class const continue crate def default defer del delete do double
elif else elsif end enum except export extends extern false final finally float fn for foreach from func function go goto if impl implements import in include
inline int interface is lambda let long loop match mod module mut namespace new nil none not null operator or override package pass priv private protected pub public
raise readonly ref register require return select self short signed sizeof static str string struct super switch template this throw throws trait true try type typedef
typeof union unless unsafe unsigned until use using var virtual void volatile where while with yield""".split())
_TOK = re.compile(r"""[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\S""")
_C_BLOCK = re.compile(r"/\*.*?\*/", re.S)
_C_LINE = re.compile(r"//[^\n]*")
_H_LINE = re.compile(r"(?m)(^|\s)#[^\n]*")
_PY_DOC = re.compile(r'"""[\s\S]*?"""|' + r"'''[\s\S]*?'''")


def ext_of(path):
    i = path.rfind(".")
    return path[i:].lower() if i >= 0 else ""


def strip_comments(text, ext):
    if ext in HASH_PY:
        if ext == ".py":
            text = _PY_DOC.sub(" ", text)
        return _H_LINE.sub(r"\1", text)
    text = _C_BLOCK.sub(" ", text)
    return _C_LINE.sub("", text)


def tokens(text, ext):
    out = []
    for t in _TOK.findall(strip_comments(text, ext)):
        c = t[0]
        if c in "\"'":
            out.append("s")
        elif c.isdigit():
            out.append("n")
        elif c.isalpha() or c == "_":
            out.append(t if t.lower() in KEYWORDS else "v")
        else:
            out.append(t)
    return out


def _h(gram):
    return int.from_bytes(hashlib.blake2b(" ".join(gram).encode(), digest_size=6).digest(), "big")


def winnow(toks, k, w):
    """返回 winnowing 选出的哈希集合。"""
    if len(toks) < k:
        return set()
    hs = [_h(toks[i:i + k]) for i in range(len(toks) - k + 1)]
    if len(hs) <= w:
        return {min(hs)}
    out, dq = set(), deque()
    for i, h in enumerate(hs):
        while dq and hs[dq[-1]] >= h:
            dq.pop()
        dq.append(i)
        if dq[0] <= i - w:
            dq.popleft()
        if i >= w - 1:
            out.add(hs[dq[0]])
    return out


def select_files(tree, params=None):
    """tree: [{path,size,sha}]；按固定规则选源码文件：扩展名白名单、跳过 vendored/生成目录、大小区间；按路径排序后取前 max_files，并限制总字节。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    cands = []
    for f in tree:
        if ext_of(f["path"]) not in EXTS or f.get("size") is None:
            continue
        if not (p["min_file_bytes"] <= f["size"] <= p["max_file_bytes"]):
            continue
        if any(part in SKIP_DIRS for part in f["path"].lower().split("/")[:-1]):
            continue
        cands.append(f)
    cands.sort(key=lambda f: f["path"])
    out, total = [], 0
    for f in cands:
        if len(out) >= p["max_files"] or total + f["size"] > p["max_total_bytes"]:
            break
        out.append(f)
        total += f["size"]
    return out


def fingerprint(files, params=None):
    """files: [(path, text)] → {"fp": set, "n_files", "n_tokens"}。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    fp, nt = set(), 0
    for path, text in files:
        tk = tokens(text, ext_of(path))
        nt += len(tk)
        fp |= winnow(tk, p["k"], p["w"])
    return {"fp": fp, "n_files": len(files), "n_tokens": nt}


def compare(fa, fb):
    a, b = fa["fp"], fb["fp"]
    s = len(a & b)
    return {"shared": s, "n_a": len(a), "n_b": len(b), "contain_ab": round(s / len(a), 4) if a else 0.0, "contain_ba": round(s / len(b), 4) if b else 0.0}


def similar(cmp, params=None):
    """是否有高相似度的代码证据：任一方向包含度 >= contain_min 且共享指纹数 >= min_shared。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    return cmp["shared"] >= p["min_shared"] and max(cmp["contain_ab"], cmp["contain_ba"]) >= p["contain_min"]


def history_features(recs, created_ts, params=None):
    """recs: activity.parse_log 的记录（at/ct/merge/…）；created_ts: 仓库创建时间戳（秒）。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    n = len(recs)
    if not n:
        return {"n_commits": 0, "first_commit_days_before_created": None, "same_ts_share": None, "squashed": False, "imported": False, "mass_same_ts": False}
    first = min(r["at"] for r in recs)
    top = max(sum(1 for r in recs if r["ct"] == t) for t in {r["ct"] for r in recs}) if n <= 5000 else _top_share(recs)
    share = top / n
    lead = (created_ts - first) / 86400
    return {"n_commits": n, "first_commit_days_before_created": round(lead, 1), "same_ts_share": round(share, 3),
            "squashed": n < p["min_commits"], "imported": lead >= p["import_days"], "mass_same_ts": n >= 10 and share >= p["same_ts_share"]}


def _top_share(recs):
    from collections import Counter
    return Counter(r["ct"] for r in recs).most_common(1)[0][1]


def history_flags(f):
    """返回触发的历史指示项文字列表；squashed 时「先后无法判断」。"""
    out = []
    if f["squashed"]:
        out.append("历史被压缩（提交数极少），无法凭提交历史判断先后")
    if f["imported"]:
        out.append(f"首个提交早于仓库创建 {f['first_commit_days_before_created']:.0f} 天（导入式历史；迁移自其他平台的合法项目也会这样）")
    if f["mass_same_ts"]:
        out.append(f"{f['same_ts_share']:.0%} 的提交共用同一时间戳（批量导入/历史被重写的迹象）")
    return out


def load_files(repo_path, params=None):
    """从 bare 浅克隆里按固定规则读源码文本（只读，不执行）。"""
    from . import gitclone as G
    p = {**DEFAULT_PARAMS, **(params or {})}
    tree = select_files(G.list_tree(repo_path), p)
    blobs = G.read_blobs(repo_path, [f["sha"] for f in tree], head_bytes=p["max_file_bytes"])
    return [(f["path"], blobs[f["sha"]].decode("utf-8", "replace")) for f in tree if f["sha"] in blobs]


def analyze(meta, recs, target_files, cands, load_cand, pseudo, params=None, now_ts=None):
    """汇总 A1。cands: 候选（id/full_name/created_at/stargazers_count/license/size）；load_cand(cand) → 文件列表或 None（无法克隆）。
    只比较创建时间早于目标仓库的候选（上游只能更早）；返回 {history, history_flags, parent, rows, n_compared, n_unavailable, coverage}。"""
    from datetime import datetime
    p = {**DEFAULT_PARAMS, **(params or {})}
    created = datetime.fromisoformat(meta["created_at"].replace("Z", "+00:00"))
    hist = history_features(recs, created.timestamp(), p) if recs else None
    out = {"history": hist, "history_flags": history_flags(hist) if hist else [], "parent": meta.get("parent"), "rows": [], "n_unavailable": 0,
           "target_files": len(target_files or []), "available": bool(target_files)}
    if not target_files:
        out["reason"] = "未取得目标仓库源码文件（无法克隆/无可识别的源码文件）"
        return out
    ft = fingerprint(target_files, p)
    out["target_fp"] = len(ft["fp"])
    for cd in cands:
        if datetime.fromisoformat(cd["created_at"].replace("Z", "+00:00")) >= created:
            continue
        files = load_cand(cd)
        if not files:
            out["n_unavailable"] += 1
            continue
        c = compare(ft, fingerprint(files, p))
        days = (created - datetime.fromisoformat(cd["created_at"].replace("Z", "+00:00"))).days
        out["rows"].append({"repo_id": cd["id"], "owner_pid": pseudo("owner", cd.get("owner_id")), "name": cd.get("full_name"), "created_at": cd["created_at"][:10], "days_earlier": days,
                            "stars": cd.get("stargazers_count"), "license": cd.get("license"), "similar": similar(c, p), "is_parent": bool(meta.get("parent") and cd.get("full_name") == meta["parent"]), **c})
    out["rows"].sort(key=lambda r: -max(r["contain_ab"], r["contain_ba"]))
    out["n_compared"] = len(out["rows"])
    return out
