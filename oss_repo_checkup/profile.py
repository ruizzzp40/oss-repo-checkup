"""块 B（P3）：项目画像编排——从只读克隆（bare, depth=1）静态读取文件，产出许可/开放性、二进制、open-core、云依赖提示、特性与优缺点。

安全：只经 gitclone.git_read / read_blobs 以字节读取文件内容，不检出、不执行、不解释任何仓库文件（正则文本分析除外）。
分类函数 classify() 是纯函数，输入是 collect_profile 产出的聚合特征，评估（eval/profile）可离线重算。
"""
import re

from . import features as FT
from . import licensing as LC
from . import openness as OP
from .gitclone import list_tree, read_blobs

# 阈值与规则参数：公开；改动须重跑评估并重新冻结（见 oss_repo_checkup/eval）
DEFAULT_PARAMS = {
    "closed_bin_min_files": 3,       # 非良性路径的预编译可执行文件 >= 3 个 → 倾向「含闭源/预编译二进制」
    "opencore_min_files": 5,         # open-core 目录（ee/ enterprise/ ...）至少 5 个文件才算
    "opencore_max_depth": 4,         # 目录深度上限（根下第几层）
    "cloud_vendor_key_min": 1,       # 与项目/所有者同名前缀的密钥变量命中数
    "license_read_bytes": 120_000, "header_sample_files": 300, "header_read_bytes": 4096, "magic_read_bytes": 1024,
    "max_heads": 20000, "max_manifests": 25, "max_cli_files": 12, "max_text_bytes": 1_000_000,
}

TEXT_EXT = frozenset(".py .js .jsx .mjs .cjs .ts .tsx .go .rs .java .kt .c .h .cc .cpp .hpp .cs .rb .php .swift .scala .sh .bash .zsh .lua .dart .ex .exs .zig .hs .clj .r .m .mm .vue .svelte .sol "
                     ".md .markdown .rst .txt .adoc .json .jsonl .yaml .yml .toml .ini .cfg .conf .xml .html .htm .css .scss .sass .less .svg .csv .tsv .sql .proto .lock .mod .sum .gradle .properties "
                     ".tf .tfvars .hcl .nix .cmake .mk .makefile .bat .cmd .ps1 .gitignore .gitattributes .editorconfig .env .example .sample .tpl .j2 .po .pot .tex .bib .ipynb .rst .cjs .d.ts .map".split())
ROOT_DOC_MAX_DEPTH = 1


def _depth(p):
    return p.count("/")


def _dec(b):
    return b.decode("utf-8", "replace")


def _is_text_name(path):
    n = path.rsplit("/", 1)[-1].lower()
    if "." not in n:
        return n in ("makefile", "dockerfile", "license", "copying", "readme", "changelog", "notice", "authors", "jenkinsfile", "gemfile", "rakefile", "procfile")
    return "." + n.rsplit(".", 1)[-1] in TEXT_EXT


def collect_profile(repo_path, owner, repo, meta, health, activity=None, params=None, clone_info=None):
    """返回可 JSON 序列化的画像（不含原始文件内容，只含聚合与短引文）。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    entries = list_tree(repo_path)
    paths = [e["path"] for e in entries]
    by_path = {e["path"]: e for e in entries}
    texts = {}
    usage = {"blobs_read": 0, "bytes_read": 0}

    def rd(path, n=None):
        e = by_path.get(path)
        if not e:
            return None
        n = n or p["max_text_bytes"]
        if path in texts:
            return texts[path]
        got = read_blobs(repo_path, [e["sha"]], head_bytes=n)
        t = _dec(got[e["sha"]]) if e["sha"] in got else None
        usage["blobs_read"] += 1
        usage["bytes_read"] += len(got.get(e["sha"], b""))
        texts[path] = t
        return t

    # ---- open-core 目录（只看路径）→ 决定要读哪些许可文件 ----
    oc_dirs = OP.open_core_markers(paths, [], [], p)["dirs"]
    oc_prefix = tuple(d["dir"] + "/" for d in oc_dirs)
    lic_paths = [x for x in paths if LC.is_license_file(x) and (_depth(x) <= ROOT_DOC_MAX_DEPTH or (oc_prefix and x.startswith(oc_prefix) and _depth(x) <= 5))][:30]
    lic_files = []
    heads = read_blobs(repo_path, [by_path[x]["sha"] for x in lic_paths], head_bytes=p["license_read_bytes"])
    for x in lic_paths:
        t = _dec(heads.get(by_path[x]["sha"], b""))
        texts[x] = t
        idr = LC.identify_text(t)
        lic_files.append({"path": x, "depth": _depth(x), "ids": idr["ids"], "proprietary": idr["proprietary"], "custom": idr["custom"], "empty": idr["empty"], "size": by_path[x]["size"]})
    usage["blobs_read"] += len(heads)
    usage["bytes_read"] += sum(len(v) for v in heads.values())
    # ---- 清单与源文件头 ----
    man_paths = [x for x in paths if LC.is_manifest(x) and _depth(x) <= 2 and not OP.is_benign_path(x)][: p["max_manifests"]]
    mh = read_blobs(repo_path, [by_path[x]["sha"] for x in man_paths], head_bytes=p["max_text_bytes"])
    manifests, man_texts = [], {}
    for x in man_paths:
        t = _dec(mh.get(by_path[x]["sha"], b""))
        man_texts[x] = t
        texts[x] = t
        pm = LC.parse_manifest(x, t)
        if pm and (pm["ids"] or pm["raw"]):
            manifests.append({"path": x, "kind": pm["kind"], "raw": pm["raw"], "ids": pm["ids"], "references_file": pm["references_file"]})
    for x in paths:   # 其它清单：只给特性模块数依赖用（requirements.txt / go.mod）
        if x.rsplit("/", 1)[-1] in ("requirements.txt", "go.mod") and _depth(x) == 0 and x not in man_texts:
            t = rd(x)
            if t is not None:
                man_texts[x] = t
    src = [e for e in entries if FT.ext_of(e["path"]) in FT.SOURCE_EXT and not e["path"].startswith(("vendor/", "node_modules/", "third_party/", "third-party/"))]
    step = max(1, len(src) // p["header_sample_files"])
    sample = src[::step][: p["header_sample_files"]]
    hh = read_blobs(repo_path, [e["sha"] for e in sample], head_bytes=p["header_read_bytes"])
    hids, with_spdx = {}, 0
    for e in sample:
        ids = LC.header_ids(_dec(hh.get(e["sha"], b"")))
        if ids:
            with_spdx += 1
        for i in ids:
            hids[i] = hids.get(i, 0) + 1
    headers_agg = {"sampled": len(sample), "with_spdx": with_spdx, "ids": hids}
    usage["blobs_read"] += len(mh) + len(hh)
    usage["bytes_read"] += sum(len(v) for v in mh.values()) + sum(len(v) for v in hh.values())
    api_license = (meta or {}).get("license") or None
    api_lic = {"spdx_id": api_license.get("spdx_id") if isinstance(api_license, dict) else api_license, "name": api_license.get("name") if isinstance(api_license, dict) else None} if api_license else None
    lic_eval = LC.evaluate(api_lic, [dict(f, ids=f["ids"]) for f in lic_files], manifests, headers_agg)
    # ---- 二进制 ----
    cand = [e for e in entries if (e.get("size") or 0) > 0 and not _is_text_name(e["path"])][: p["max_heads"]]
    bh = read_blobs(repo_path, [e["sha"] for e in cand], head_bytes=p["magic_read_bytes"])
    usage["blobs_read"] += len(bh)
    usage["bytes_read"] += sum(len(v) for v in bh.values())
    # 没读到头部的（被 max_heads 截断的）按扩展名判断
    cand_paths = {e["path"] for e in cand}
    binaries = OP.classify_binaries([e for e in entries if e["path"] in cand_paths or FT.ext_of(e["path"]) in OP._EXEC_EXT], bh, p)
    binaries["head_candidates"] = len(cand)
    binaries["heads_truncated"] = len([e for e in entries if (e.get("size") or 0) > 0 and not _is_text_name(e["path"])]) > p["max_heads"]
    rel = OP.release_assets_summary((health or {}).get("releases"), paths)
    root_lic_texts = [texts[f["path"]] for f in lic_files if f["depth"] == 0 and texts.get(f["path"])]
    open_core = OP.open_core_markers(paths, lic_files, root_lic_texts, p)
    # ---- README / 云依赖 ----
    readme_path = next((x for x in paths if _depth(x) == 0 and FT.README_RX.match(x)), None)
    readme_text = rd(readme_path) if readme_path else None
    parsed = FT.parse_readme(readme_text or "", 12) if readme_text is not None else None
    docs = [{"path": readme_path, "text": readme_text}] if readme_text else []
    for x in [x for x in paths if OP.CONFIG_EXAMPLE_RX.search(x) and _depth(x) <= 2][:8]:
        t = rd(x, 200_000)
        if t:
            docs.append({"path": x, "text": t})
    cloud = OP.cloud_hints(owner, repo, docs, p)
    # ---- 特性 ----
    cli_src = {}
    for x in [x for x in paths if re.search(r"(^|/)(cli|main|__main__|root|cmd|commands?)\.(py|go)$", x) and _depth(x) <= 3][: p["max_cli_files"]]:
        t = rd(x, 300_000)
        if t:
            cli_src[x] = t
    root_man = {k: v for k, v in man_texts.items() if _depth(k) == 0}    # 功能清单只看根目录清单（monorepo 子包与 examples 不混入）
    cli = FT.cli_entries(root_man, cli_src)
    deps = FT.dep_counts(root_man)
    tree = FT.tree_stats(paths)
    lic_summary = {"state": lic_eval["state"], "primary_ids": lic_eval["primary_ids"], "files": [f["path"] for f in lic_files if f["depth"] == 0] or [f["path"] for f in lic_files][:1]}
    prof = {
        "api_license": api_lic, "license": {**lic_eval, "files_detail": [{"path": f["path"], "depth": f["depth"], "ids": [list(x) for x in f["ids"]], "proprietary": f["proprietary"], "custom": f["custom"]} for f in lic_files],
                                              "manifests": manifests, "headers": headers_agg, "files": lic_summary["files"], "spdx_list_version": LC.spdx_version()},
        "binaries": binaries, "release_assets": rel, "open_core": open_core, "cloud": cloud,
        "readme": ({k: v for k, v in parsed.items() if k not in ("features",)} | {"path": readme_path, "n_features": len(parsed["features"])}) if parsed else None,
        "cli": cli, "deps": deps, "deps_by_path": {d["path"]: d["count"] for d in deps}, "tree": tree, "usage": usage, "clone": clone_info,
    }
    prof["closed_hint"] = OP.closed_product_hint((meta or {}).get("description"), readme_text, tree.get("n_source_files"))
    prof["classification"] = classify(prof, p)
    info = {"paths": paths, "readme": {"path": readme_path, "parsed": parsed} if parsed else None, "cli": cli, "cmd_dirs": FT.cmd_dirs(paths), "deps": deps, "tree": tree, "meta": meta,
            "license": lic_summary, "binaries": binaries, "activity": activity, "scorecard": (health or {}).get("scorecard_score")}
    claims = FT.build_claims(info)
    ctx = {"meta": meta or {}, "profile": prof, "activity": activity or {}, "health": health or {}}
    prof["claims"] = claims
    prof["verification"] = FT.verify_claims(claims, paths, lambda path: rd(path), ctx)
    prof["params"] = p
    return prof


# ---------- 分类（纯函数，评估与生产共用） ----------
CLASSES = ("open", "source_available", "open_core_cloud", "closed_binary", "no_license", "custom", "unknown")


def classify(prof, params=None):
    """返回 {"class", "reasons":[...]}：
    1) 专有许可 → closed_binary；source-available 许可 → source_available；无许可 → no_license（若同时有 ≥ closed_bin_min_files 个预编译二进制则 closed_binary）；
       许可文本无法识别 → custom（需人工）；
    2) 开放许可下：open-core 标记（ee/enterprise 等目录 + 目录内许可文件或根许可的「部分条款」说明）→ open_core_cloud；
    3) 非良性路径的预编译可执行文件 ≥ closed_bin_min_files → closed_binary；
    4) 与项目/所有者同名前缀的密钥变量（如 FOO_API_KEY 出现在 foo 项目的 README/示例配置里）且没有自托管说明 → open_core_cloud；
    5) 否则 open。"""
    p = {**DEFAULT_PARAMS, **(params or {})}
    lic = prof.get("license") or {}
    st = lic.get("state")
    why = []
    if st is None:
        return {"class": "unknown", "reasons": ["没有许可评估数据"]}
    if st == "proprietary":
        return {"class": "closed_binary", "reasons": ["许可文件为专有/保留所有权利类表述"]}
    if st == "source_available":
        return {"class": "source_available", "reasons": ["许可为 source-available：" + "、".join(i for i in lic.get("primary_ids", []) if lic["kinds"].get(i) == "source_available")]}
    if st == "none":
        nb = (prof.get("binaries") or {}).get("n_exec_nonbenign") or 0
        if nb >= p["closed_bin_min_files"]:
            return {"class": "closed_binary", "reasons": [f"没有许可证（默认保留所有权利），且非测试/文档目录下有 {nb} 个预编译二进制可执行文件"]}
        return {"class": "no_license", "reasons": ["未发现许可证"]}
    if st == "custom":
        return {"class": "custom", "reasons": ["许可文本无法识别，需人工"]}
    oc = prof.get("open_core") or {}
    if oc.get("dirs") and (oc.get("license_in_dir") or oc.get("root_mentions")):
        why.append("存在 open-core 目录 " + "、".join(d["dir"] for d in oc["dirs"][:3]) + ("（目录内有独立许可文件）" if oc.get("license_in_dir") else "（根许可文本声明部分目录另行授权）"))
        return {"class": "open_core_cloud", "reasons": why}
    bn = prof.get("binaries") or {}
    if (bn.get("n_exec_nonbenign") or 0) >= p["closed_bin_min_files"]:
        return {"class": "closed_binary", "reasons": [f"非测试/文档目录下有 {bn['n_exec_nonbenign']} 个预编译二进制可执行文件"]}
    cl = prof.get("cloud") or {}
    vk = [h for h in cl.get("hits", []) if h["kind"] == "vendor_key"]
    if len(vk) >= p["cloud_vendor_key_min"] and not cl.get("selfhost"):
        return {"class": "open_core_cloud", "reasons": ["README/示例配置出现项目自家服务的密钥变量，且未见自托管说明"]}
    return {"class": "open", "reasons": ["OSI/开放许可，未触发 open-core、二进制或云依赖规则"]}


# ---------- 公开版 ----------
def public_view(prof):
    """公开版：只保留聚合信息与「规则模板」类结论；去掉路径、引文、README 特性文字、许可文件名、清单原文。"""
    if not prof:
        return prof
    lic = prof["license"]
    claims = prof.get("claims") or {}
    return {
        "public": True, "available": True,
        "closed_hint": {"n_hits": len((prof.get("closed_hint") or {}).get("hits", [])), "few_source": (prof.get("closed_hint") or {}).get("few_source")},
        "license": {"state": lic["state"], "primary_ids": lic["primary_ids"], "kinds": lic["kinds"], "api_agrees": lic.get("api_agrees"),
                    "signals": [{"kind": s["kind"], "text": s["text"], "paths": []} for s in lic["signals"]], "n_license_files": len(lic.get("files_detail", [])),
                    "n_manifests": len(lic.get("manifests", [])), "headers": {"sampled": lic["headers"]["sampled"], "with_spdx": lic["headers"]["with_spdx"], "ids": lic["headers"]["ids"]},
                    "spdx_list_version": lic.get("spdx_list_version"), "files": [], "files_detail": [], "manifests": []},
        "binaries": {k: v for k, v in prof["binaries"].items() if k != "examples"} | {"examples": []},
        "release_assets": {k: v for k, v in prof["release_assets"].items() if k not in ("examples",)} | {"examples": []},
        "open_core": {"dirs": [], "n_dirs": len(prof["open_core"]["dirs"]), "license_in_dir": [], "n_license_in_dir": len(prof["open_core"]["license_in_dir"]), "root_mentions": prof["open_core"]["root_mentions"]},
        "cloud": {"hits": [{"kind": h["kind"]} for h in prof["cloud"]["hits"]], "selfhost": [{} for _ in prof["cloud"]["selfhost"]]},
        "readme": ({"chars": prof["readme"]["chars"], "n_features": prof["readme"]["n_features"], "has_install": prof["readme"]["has_install"], "path": None, "tagline": None, "title": None, "feature_heading": None, "code_fences": prof["readme"]["code_fences"], "n_headings": prof["readme"]["n_headings"]} if prof.get("readme") else None),
        "cli": [{"kind": e["kind"]} for e in prof["cli"]], "deps": [], "deps_by_path": {}, "tree": {"n_files": prof["tree"]["n_files"], "n_source_files": prof["tree"]["n_source_files"], "lang_files": prof["tree"]["lang_files"]},
        "classification": prof["classification"],
        "claims": {"features": [{"id": (c["id"] if c["id"] in ("F-tagline", "F-lang") else f"F-{i}"), "kind": "feature", "text": "（公开版不显示 README/清单派生的功能文字）", "basis": c["basis"], "evidence": []} for i, c in enumerate(claims.get("features", []))],
                   "strengths": [{"id": c["id"], "kind": "strength", "text": c["text"], "basis": c["basis"], "evidence": []} for c in claims.get("strengths", [])],
                   "weaknesses": [{"id": c["id"], "kind": "weakness", "text": c["text"], "basis": c["basis"], "evidence": []} for c in claims.get("weaknesses", [])],
                   "undetermined": claims.get("undetermined", [])},
        "verification": {"n": prof["verification"]["n"], "supported": prof["verification"]["supported"], "unsupported": []},
        "usage": prof.get("usage"), "clone": prof.get("clone"), "params": prof.get("params"),
    }
