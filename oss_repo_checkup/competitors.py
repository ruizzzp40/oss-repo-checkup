"""A2 相似与竞品项目：官方搜索 API 取候选 → README TF-IDF 余弦 + 主题/描述/语言相似度排序 → 前 N 个对比表。

只列「功能相近的项目」，不是质量/安全判断。搜索 API 偏向高星，对新项目/小众项目召回差：报告必须写明覆盖范围。
权重与参数在采集评估数据前冻结（DEFAULT_PARAMS）；评估集只含公认竞品清单（见 eval/datasets/competitors-targets-v1.json）。
"""
import math
import re
from collections import Counter

DEFAULT_PARAMS = {"k": 10, "topic_queries": 2, "keyword_queries": 1, "per_page": 30, "readme_fetch": 25, "keywords": 4,
                  "w_readme": 0.5, "w_topic": 0.25, "w_desc": 0.15, "w_lang": 0.10}
STOP = frozenset("""a an and are as at be by for from has have in into is it its of on or that the their this to with your you we our can will
a library tool framework app application simple fast easy lightweight modern open source based using use used via more most than then also all any not
project projects code repository repo github software system systems powerful web api apis client server cli command line""".split())


def words(text):
    return [w for w in re.findall(r"[a-z][a-z0-9\-\+\.#]{1,}", (text or "").lower()) if w not in STOP]


def keywords(desc, n=4):
    c = Counter(w for w in words(desc) if len(w) >= 4)
    return [w for w, _ in c.most_common(n)]


def build_queries(meta, params=None):
    """返回 [(label, q)]：按主题（+语言）与描述关键词。最多 topic_queries + keyword_queries 个。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    qs, lang = [], meta.get("language")
    topics = [t for t in (meta.get("topics") or []) if t][:3]
    ex = " archived:false fork:false"
    if topics and p["topic_queries"] >= 1:
        qs.append(("topics", " ".join(f"topic:{t}" for t in topics[:2]) + (f" language:{lang}" if lang else "") + ex))
    if len(topics) >= 3 and p["topic_queries"] >= 2:
        qs.append(("topics2", f"topic:{topics[2]}" + (f" language:{lang}" if lang else "") + ex))
    kw = keywords(meta.get("description"), p["keywords"])
    if kw and p["keyword_queries"] >= 1:
        qs.append(("keywords", " ".join(kw) + " in:description,readme" + (f" language:{lang}" if lang else "") + ex))
    return qs


def _jacc(a, b):
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if a and b else 0.0


def tfidf_cosines(target_text, texts):
    """target 与每个候选文本的 TF-IDF 余弦（语料 = target + 候选，idf 平滑）。"""
    docs = [Counter(words(t)) for t in [target_text, *texts]]
    n = len(docs)
    df = Counter(w for d in docs for w in d)
    idf = {w: math.log((1 + n) / (1 + c)) + 1 for w, c in df.items()}

    def vec(d):
        v = {w: (1 + math.log(c)) * idf[w] for w, c in d.items()}
        nrm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {w: x / nrm for w, x in v.items()}
    vs = [vec(d) for d in docs]
    t = vs[0]
    return [round(sum(t.get(w, 0.0) * x for w, x in v.items()), 4) for v in vs[1:]]


def pre_score(meta, cand, params=None):
    p = {**DEFAULT_PARAMS, **(params or {})}
    dcos = tfidf_cosines(meta.get("description") or "", [cand.get("description") or ""])[0]
    return p["w_topic"] * _jacc(meta.get("topics") or [], cand.get("topics") or []) + p["w_desc"] * dcos + p["w_lang"] * (1.0 if meta.get("language") and meta.get("language") == cand.get("language") else 0.0)


def rank(meta, target_readme, cands, readmes, params=None):
    """cands: 搜索结果（含 description/topics/language）；readmes: {候选 id: README 文本}（只取了预排名靠前的一部分，其余按 0 计）。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    rows = []
    ids = [c["id"] for c in cands]
    rcos = dict(zip(ids, tfidf_cosines(target_readme or meta.get("description") or "", [readmes.get(i) or "" for i in ids]), strict=True)) if cands else {}
    for c in cands:
        topic = _jacc(meta.get("topics") or [], c.get("topics") or [])
        dcos = tfidf_cosines(meta.get("description") or "", [c.get("description") or ""])[0]
        lang = 1.0 if meta.get("language") and meta.get("language") == c.get("language") else 0.0
        score = p["w_readme"] * rcos.get(c["id"], 0.0) + p["w_topic"] * topic + p["w_desc"] * dcos + p["w_lang"] * lang
        rows.append({"id": c["id"], "full_name": c.get("full_name"), "stars": c.get("stargazers_count"), "forks": c.get("forks_count"), "pushed_at": c.get("pushed_at"),
                     "license": c.get("license"), "language": c.get("language"), "archived": c.get("archived"), "readme_cos": rcos.get(c["id"], 0.0), "topic_jaccard": round(topic, 3),
                     "desc_cos": dcos, "score": round(score, 4), "readme_used": c["id"] in readmes})
    rows.sort(key=lambda r: (-r["score"], -(r["stars"] or 0)))
    return rows


# ---------------- P7 v2（在采集 P7 新目标集之前冻结；P4b v1 召回@10 = 3/55） ----------------
# v1 的两个已知问题：① 主题查询用了目标自己的品牌/生态主题，召回的是同生态组件；② README 余弦偏向同名镜像/学习副本/封装。
# v2：去掉品牌主题；加「alternative to <名>」「<名> alternative」「<名> vs」README 查询与去品牌的类别关键词查询；排除 fork、同名封装/镜像/awesome 清单；
# 排序加入「自述为替代品」信号与人气先验（公认竞品通常有一定人气）。deps.dev 没有「同类包」接口（只有依赖/被依赖关系），因此 v2 未使用 deps.dev。
# v2 在冻结前于 P4b 开发集（12 个已看过的目标）上做过一次结构性修订（v2-draft 召回@10 = 2/55，候选池覆盖 15/55）：
# 类别主题由 2 个增至 4 个并加 stars 下限（取类别头部项目）、替代品查询加 stars 下限去噪、人气先验改为「相对目标的量级」并提高权重
# （公认竞品通常与目标同量级）。只此一次，之后冻结；新目标集上不再改动。
PARAMS_V2 = {"version": "p7-v2", "k": 10, "per_page": 30, "readme_fetch": 25, "keywords": 3, "category_topics": 4,
             "min_stars_topic": 500, "min_stars_alt": 100,
             "w_readme": 0.25, "w_topic": 0.15, "w_desc": 0.10, "w_lang": 0.05, "w_alt": 0.15, "w_pop": 0.30}
GENERIC_NAMES = frozenset("core server app api cli sdk web docs main framework engine lib client platform backend frontend monorepo src node".split())
GENERIC_TOPICS = frozenset("""hacktoberfest hacktoberfest2020 hacktoberfest2021 hacktoberfest2022 hacktoberfest2023 hacktoberfest2024 hacktoberfest-accepted open-source opensource
oss free foss awesome awesome-list library framework hacktoberfest-2023 good-first-issue python python3 javascript typescript go golang rust java kotlin c cpp c-plus-plus csharp
ruby php swift scala elixir haskell nodejs node deno dart shell bash linux macos windows cross-platform mit-license apache2 github""".split())
DERIV_WORDS = r"(?:wrapper|bindings?|client|driver|sdk|plugin|extension|integration|adapter|connector|starter|boilerplate|template|tutorial|examples?|demo|clone|mirror|fork|port|helm chart|docker image|cheat ?sheet)"


def brand(meta):
    n = (meta.get("name") or "").lower()
    owner = ((meta.get("owner") or {}).get("login") if isinstance(meta.get("owner"), dict) else (meta.get("full_name") or "/").split("/")[0]) or ""
    return (owner.lower() if n in GENERIC_NAMES or len(n) < 3 else n), owner.lower()


def _brand_tokens(meta):
    b, owner = brand(meta)
    toks = {b, owner, (meta.get("name") or "").lower()} | set(re.split(r"[-_.]", b))
    return {t for t in toks if len(t) >= 3 and t not in GENERIC_NAMES}


def category_topics(meta, params=None):
    p = {**PARAMS_V2, **(params or {})}
    bt = _brand_tokens(meta)
    out = [t for t in (meta.get("topics") or []) if t and t not in GENERIC_TOPICS and not any(b in t for b in bt)]
    return out[: p["category_topics"]]


def build_queries_v2(meta, params=None):
    """返回 [(label, q)]：替代品/对比 README 查询 + 去品牌类别关键词 + 去品牌类别主题（每个单独查）。不加语言限制（竞品常用别的语言实现）。"""
    p = {**PARAMS_V2, **(params or {})}
    b, _ = brand(meta)
    ex = " fork:false archived:false"
    sa, st_ = f" stars:>{p['min_stars_alt']}", f" stars:>{p['min_stars_topic']}"
    qs = [("alt_readme", f'"alternative to {b}" in:readme' + sa + ex), ("alt_name", f'"{b} alternative" in:readme,description' + sa + ex), ("vs_readme", f'"{b} vs" in:readme' + sa + ex)]
    bt = _brand_tokens(meta)
    kw = [w for w in keywords(meta.get("description"), p["keywords"] + 3) if not any(t in w for t in bt)][: p["keywords"]]
    if kw:
        qs.append(("category_keywords", " ".join(kw) + " in:description" + st_ + ex))
    for i, t in enumerate(category_topics(meta, p), 1):
        qs.append((f"category_topic{i}", f"topic:{t}" + st_ + ex))
    return qs


def is_derivative(meta, cand):
    """同名封装/镜像/fork/awesome 清单/教程等「围绕目标的项目」，不是竞品。返回原因或 None。"""
    if cand.get("fork"):
        return "fork"
    cn = (cand.get("name") or "").lower()
    desc = (cand.get("description") or "").lower()
    if cn.startswith("awesome") or "awesome-list" in (cand.get("topics") or []) or "awesome" in (cand.get("topics") or []):
        return "awesome_list"
    b, _ = brand(meta)
    eb = re.escape(b)
    if b in set(re.split(r"[-_.]", cn)) or cn == b:
        return "name_alike"
    if re.search(r"\b(?:mirror|fork|copy) of\b", desc):
        return "mirror"
    if re.search(DERIV_WORDS + r"\b.{0,30}\b" + eb + r"\b|\b" + eb + r"\b.{0,30}\b" + DERIV_WORDS + r"\b", desc):
        return "wrapper_or_tutorial"
    return None


def alt_signal(meta, cand, readme=None):
    """候选自述为目标的替代品/兼容实现（简介或已取的 README 里）。"""
    b, _ = brand(meta)
    eb = re.escape(b)
    rx = re.compile(r"\balternative (?:to|for) " + eb + r"\b|\b" + eb + r" alternative\b|\breplacement (?:to|for) " + eb + r"\b|\b" + eb + r"[- ]compatible\b|\binstead of " + eb + r"\b", re.I)
    return 1.0 if (cand.get("via_alt") or rx.search(cand.get("description") or "") or (readme and rx.search(readme[:20000]))) else 0.0


def _pop(c, meta=None):
    """人气先验：候选 stars 相对目标 stars 的对数量级（同量级 = 1）；不知道目标 stars 时按 10 万计。"""
    ref = math.log10(((meta or {}).get("stargazers_count") or 100_000) + 1)
    return min(1.0, math.log10((c.get("stargazers_count") or 0) + 1) / ref) if ref > 0 else 0.0


def pre_score_v2(meta, cand, params=None):
    p = {**PARAMS_V2, **(params or {})}
    dcos = tfidf_cosines(meta.get("description") or "", [cand.get("description") or ""])[0]
    return (p["w_topic"] * _jacc(category_topics(meta, {"category_topics": 99}), cand.get("topics") or []) + p["w_desc"] * dcos
            + p["w_lang"] * (1.0 if meta.get("language") and meta.get("language") == cand.get("language") else 0.0) + p["w_alt"] * alt_signal(meta, cand) + p["w_pop"] * _pop(cand, meta))


def rank_v2(meta, target_readme, cands, readmes, params=None):
    p = {**PARAMS_V2, **(params or {})}
    keep = [c for c in cands if not is_derivative(meta, c)]
    ids = [c["id"] for c in keep]
    rcos = dict(zip(ids, tfidf_cosines(target_readme or meta.get("description") or "", [readmes.get(i) or "" for i in ids]), strict=True)) if keep else {}
    ctop = category_topics(meta, {"category_topics": 99})
    rows = []
    for c in keep:
        topic = _jacc(ctop, c.get("topics") or [])
        dcos = tfidf_cosines(meta.get("description") or "", [c.get("description") or ""])[0]
        lang = 1.0 if meta.get("language") and meta.get("language") == c.get("language") else 0.0
        alt = alt_signal(meta, c, readmes.get(c["id"]))
        score = p["w_readme"] * rcos.get(c["id"], 0.0) + p["w_topic"] * topic + p["w_desc"] * dcos + p["w_lang"] * lang + p["w_alt"] * alt + p["w_pop"] * _pop(c, meta)
        rows.append({"id": c["id"], "full_name": c.get("full_name"), "stars": c.get("stargazers_count"), "language": c.get("language"), "archived": c.get("archived"),
                     "readme_cos": rcos.get(c["id"], 0.0), "topic_jaccard": round(topic, 3), "desc_cos": dcos, "alt": alt, "score": round(score, 4), "via": c.get("via")})
    rows.sort(key=lambda r: (-r["score"], -(r["stars"] or 0)))
    return {"rows": rows, "excluded": {c.get("full_name"): is_derivative(meta, c) for c in cands if is_derivative(meta, c)}}

