"""python -m oss_repo_checkup.eval {list|run|freeze|freeze-datasets|check}"""
import argparse
import json
import os
import sys

from . import activity as _activity  # noqa: F401  注册检测器
from . import competitors as _competitors  # noqa: F401  注册检测器
from . import dataset as DS
from . import originality as _originality  # noqa: F401  注册检测器
from . import p7 as _p7  # noqa: F401  注册检测器（P7 v2）
from . import popularity as _popularity  # noqa: F401  注册检测器
from . import profile as _profile  # noqa: F401  注册检测器
from . import runner as R
from . import sandbox as _sandbox  # noqa: F401  注册检测器（P6）
from . import security as _security  # noqa: F401  注册检测器
from . import vulns as _vulns  # noqa: F401  注册检测器
from .detectors import DETECTORS

DATASETS = {"synthetic-spikes-v1": lambda a: DS.synthetic_spikes(a.n, a.seed),
            "synthetic-names-v1": lambda a: _popularity.synthetic_names(a.n, a.seed),
            "synthetic-forks-v1": lambda a: _popularity.synthetic_forks(a.n, a.seed),
            "synthetic-history-v1": lambda a: _originality.synthetic_history(a.n, a.seed)}
FROZEN = os.path.join("eval", "frozen_thresholds.json")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="oss_repo_checkup.eval")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("--detector", required=True, choices=sorted(DETECTORS))
    r.add_argument("--dataset", default="synthetic-spikes-v1", choices=sorted(DATASETS))
    r.add_argument("--dataset-file", help="JSONL 标注集（覆盖 --dataset）")
    r.add_argument("--n", type=int, default=400)
    r.add_argument("--seed", type=int, default=20261213)
    r.add_argument("--param", action="append", default=[], help="覆盖阈值，如 thr=4.0")
    r.add_argument("--out", default=os.path.join("eval", "records"))
    b = sub.add_parser("build-activity", help="实时采集块 D 标注集（官方 API + 安全部分克隆；顺序执行）")
    b.add_argument("--candidates", default=os.path.join("eval", "datasets", "activity-candidates-v1.json"))
    b.add_argument("--out", default=os.path.join("eval", "datasets", "activity-v1.jsonl"))
    b.add_argument("--excluded", default=os.path.join("eval", "datasets", "activity-v1.excluded.json"))
    b.add_argument("--cache", default="cache-p2")
    b.add_argument("--limit", type=int)
    bp = sub.add_parser("build-profile", help="实时采集块 B 标注集（官方 API + 安全浅克隆；顺序执行，剔除时按类别递补备选）")
    bp.add_argument("--candidates", default=os.path.join("eval", "datasets", "profile-candidates-v1.json"))
    bp.add_argument("--out", default=os.path.join("eval", "datasets", "profile-v1.jsonl"))
    bp.add_argument("--excluded", default=os.path.join("eval", "datasets", "profile-v1.excluded.json"))
    bp.add_argument("--cache", default="cache-p3")
    bp.add_argument("--target", type=int, default=30)
    bq = sub.add_parser("build-popularity", help="实时采集 A4 标注集（仅 star 时间线与计数；顺序执行）")
    bq.add_argument("--candidates", default=os.path.join("eval", "datasets", "popularity-candidates-v1.private.json"))
    bq.add_argument("--out", default=os.path.join("eval", "datasets", "popularity-v1.jsonl"))
    bq.add_argument("--excluded", default=os.path.join("eval", "datasets", "popularity-v1.excluded.json"))
    bq.add_argument("--cache", default="cache-p4")
    bc = sub.add_parser("build-codesim", help="从本地浅克隆构造 A1 代码相似度合成集（只读文本，不执行）")
    bc.add_argument("--clones", default=os.path.join("cache-p3", "clones"))
    bc.add_argument("--out", default=os.path.join("eval", "datasets", "codesim-v1.jsonl"))
    bk = sub.add_parser("build-competitors", help="实时采集 A2 竞品评估集（官方搜索 API；顺序执行）")
    bk.add_argument("--targets", default=os.path.join("eval", "datasets", "competitors-targets-v1.json"))
    bk.add_argument("--out", default=os.path.join("eval", "datasets", "competitors-v1.jsonl"))
    bk.add_argument("--top", default=os.path.join("eval", "datasets", "competitors-v1.top.private.json"),
                    help="各目标前 k 名候选的本地缓存（含大量第三方仓库名，gitignored、不随公开仓库发布；缺失时重新采集）")
    bk.add_argument("--cache", default="cache-p4")
    bv = sub.add_parser("build-vulns", help="C1：合成 manifest 回归集 + 三源一致率集（官方 OSV/deps.dev/GHSA API；顺序执行）")
    bv.add_argument("--which", choices=["regression", "consistency"], required=True)
    bv.add_argument("--cases", default=os.path.join("eval", "datasets", "vuln-regression-cases.json"))
    bv.add_argument("--clones", default=os.path.join("cache-p3", "clones"))
    bv.add_argument("--out")
    bv.add_argument("--cache", default="cache-p4")
    rp = sub.add_parser("refresh-profile", help="用缓存重算块 B 标注集每行的证据复核（不重新克隆、标签不变）")
    rp.add_argument("--dataset-file", default=os.path.join("eval", "datasets", "profile-v1.jsonl"))
    rp.add_argument("--cache", default="cache-p3")
    sn = sub.add_parser("build-sandbox-normal", help="P6：对本地已缓存的浅克隆运行冻结版沙箱 + 静态 C2/C3（0 次 API、0 次新克隆）")
    sn.add_argument("--clones", action="append", required=True)
    sn.add_argument("--out", required=True)
    sn.add_argument("--private", required=True)
    rn = sub.add_parser("run-sandbox-normal", help="P6：正常仓库集 → 评估记录（报警率、超时率、静态 vs 动态一致率）")
    rn.add_argument("--dataset-file", required=True)
    rn.add_argument("--out", default=os.path.join("eval", "records"))
    s7 = sub.add_parser("build-p7-synth", help="P7 v2 合成回归集（C2/C3/C4、D4 声明）")
    s7.add_argument("--dir", default=os.path.join("eval", "datasets"))
    k7 = sub.add_parser("build-p7-competitors", help="A2 v2 竞品评估集（官方搜索 API；顺序执行）")
    k7.add_argument("--targets", required=True)
    k7.add_argument("--out", required=True)
    k7.add_argument("--top", required=True)
    k7.add_argument("--cache", default=os.path.join("samples-p7", "v2-eval", "cache"))
    k7.add_argument("--prefix", default="cr2")
    t7 = sub.add_parser("build-p7-stall", help="D4 v2 停更未归档评估集（每仓库 3 次官方 API 请求）")
    t7.add_argument("--candidates", required=True)
    t7.add_argument("--out", required=True)
    t7.add_argument("--cache", default=os.path.join("samples-p7", "v2-eval", "cache"))
    c7 = sub.add_parser("build-p7-repos", help="C2/C3/C4：扫描浅克隆目录 + 标签文件 → 标注集（只读文本，不执行）")
    c7.add_argument("--clones", required=True)
    c7.add_argument("--labels", required=True, help="JSON {目录名: {id, telemetry, privacy}}（gitignored）")
    c7.add_argument("--features", required=True, help="特征缓存 JSON（gitignored）")
    c7.add_argument("--prefix", required=True, help="输出标注集前缀，如 eval/datasets/p7fresh")
    br = sub.add_parser("score-blind-review", help="P7 盲审：第二评审人答案 vs 复核员 A 密钥（一致率、Cohen's kappa、分歧明细）")
    br.add_argument("--answers", required=True)
    br.add_argument("--key", required=True)
    br.add_argument("--out", required=True)
    f = sub.add_parser("freeze")
    f.add_argument("records", nargs="+")
    f.add_argument("--file", default=FROZEN)
    fd = sub.add_parser("freeze-datasets", help="登记 eval/datasets 下受版本控制的数据集文件的 SHA-256（新增数据集后运行；冻结数据集不得修改）")
    fd.add_argument("--file", default=FROZEN)
    c = sub.add_parser("check")
    c.add_argument("--file", default=FROZEN)
    c.add_argument("--only", nargs="*", help="只检查这些检测器（测试用）")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        for k, v in sorted(DETECTORS.items()):
            print(f"{k}\t{v['defaults']}\t{v['description']}")
        return 0
    if a.cmd == "build-p7-synth":
        n = _p7.build_synth_v2(os.path.join(a.dir, "secpat-synth-v2.jsonl"), os.path.join(a.dir, "telsynth-v2.jsonl"), os.path.join(a.dir, "privacy-synth-v2.jsonl"))
        print(json.dumps({"c2": n[0], "c3": n[1], "c4": n[2], "stall": _p7.build_stall_synth(os.path.join(a.dir, "stall-synth-v2.jsonl"))}))
        return 0
    if a.cmd == "build-p7-competitors":
        print(json.dumps(_p7.build_competitors_v2(a.targets, a.out, a.top, a.cache, prefix=a.prefix), ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "build-p7-stall":
        print(json.dumps(_p7.build_stall_fresh(a.candidates, a.out, a.cache), ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "build-p7-repos":
        labels = json.load(open(a.labels, encoding="utf-8"))
        feats = json.load(open(a.features, encoding="utf-8")) if os.path.exists(a.features) else {}
        todo = [k for k in labels if k not in feats]
        if todo:
            feats.update(_p7.scan_dir_features(a.clones, set(todo)))
            json.dump(feats, open(a.features, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        out = {}
        for which, suf in (("c2", "secrepo"), ("c3_declared", "telemetry-declared"), ("c3_absent", "telemetry-absent"), ("c4", "privacy")):
            rows = _p7.cases_from_features(feats, labels, which)
            _p7._write_cases(f"{a.prefix}-{suf}.jsonl", rows)
            out[suf] = len(rows)
        print(json.dumps(out))
        return 0
    if a.cmd == "score-blind-review":
        from . import blindreview as BR
        res = BR.main_score(a.answers, a.key, a.out)
        print(BR.to_markdown(res))
        return 0
    if a.cmd == "build-activity":
        from . import activity as AC
        print(json.dumps(AC.build(a.candidates, a.out, a.excluded, a.cache, a.limit), ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "build-vulns":
        if a.which == "regression":
            res = _vulns.build_regression(a.cases, a.out or os.path.join("eval", "datasets", "vuln-regression-v1.jsonl"), a.cache)
        else:
            res = _vulns.build_consistency(a.clones, a.out or os.path.join("eval", "datasets", "vuln-consistency-v1.jsonl"), a.cache)
        print(json.dumps(res, ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "build-codesim":
        print(json.dumps(_originality.build_code_similarity(a.clones, a.out), ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "build-competitors":
        print(json.dumps(_competitors.build(a.targets, a.out, a.top, a.cache), ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "build-sandbox-normal":
        print(json.dumps(_sandbox.build_normal(a.clones, a.out, a.private, log=lambda *x: print(*x, file=sys.stderr, flush=True)), ensure_ascii=False))
        return 0
    if a.cmd == "run-sandbox-normal":
        rows = [json.loads(x) for x in open(a.dataset_file, encoding="utf-8") if x.strip()]
        rec = _sandbox.make_normal_record(rows, os.path.splitext(os.path.basename(a.dataset_file))[0])
        path = _sandbox.write_normal_record(rec, a.out)
        print(f"{path}: alert={rec['dynamic_alert']} agreement={rec['agreement_primary']['agreement']} kappa={rec['agreement_primary']['kappa']}")
        return 0
    if a.cmd == "build-popularity":
        print(json.dumps(_popularity.build(a.candidates, a.out, a.excluded, a.cache), ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "build-profile":
        print(json.dumps(_profile.build(a.candidates, a.out, a.excluded, a.cache, a.target), ensure_ascii=False, default=str, indent=1))
        return 0
    if a.cmd == "refresh-profile":
        print(json.dumps(_profile.refresh(a.dataset_file, a.cache), ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "run" and a.detector == "profile_class":
        if not a.dataset_file:
            ap.error("profile_class 需要 --dataset-file（profile-v1.jsonl）")
        rec = _profile.make_record(_profile.load_rows(a.dataset_file), a.dataset_file)
        path = _profile.write_record(rec, a.out)
        mc = rec["multiclass"]
        print(f"{path}: accuracy={mc['accuracy']} n={rec['n_cases']} license_agree={rec['license_agreement']['rate']}")
        return 0
    if a.cmd == "run":
        params = {}
        for kv in a.param:
            k, _, v = kv.partition("=")
            params[k] = float(v) if "." in v else int(v)
        if a.dataset_file:
            cases, name = DS.load_jsonl(a.dataset_file), os.path.splitext(os.path.basename(a.dataset_file))[0]
        else:
            cases, name = DATASETS[a.dataset](a), a.dataset
        rec = R.make_record(a.detector, cases, name, params)
        path = R.write_record(rec, a.out)
        m = rec["metrics"]
        print(f"{path}: precision={m['precision']} recall={m['recall']} fpr={m['fpr']} n={rec['n_cases']}")
        return 0
    if a.cmd == "freeze":
        R.freeze(a.records, a.file)
        print(f"已冻结 -> {a.file}")
        return 0
    if a.cmd == "freeze-datasets":
        files = R.freeze_dataset_files(a.file)
        print(f"已登记 {len(files)} 个数据集文件哈希 -> {a.file}")
        return 0
    probs = R.check(a.file, a.only)
    for p in probs:
        print("阈值检查失败：" + p, file=sys.stderr)
    return 1 if probs else 0


if __name__ == "__main__":
    sys.exit(main())
