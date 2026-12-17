import json
import os

import pytest

from oss_repo_checkup.eval import activity as EA
from oss_repo_checkup.eval import dataset as DS
from oss_repo_checkup.eval import runner as R
from oss_repo_checkup.eval.metrics import bootstrap_spearman, pair_auc, spearman

ROOT = os.path.dirname(os.path.dirname(__file__))
DATA = os.path.join(ROOT, "eval", "datasets", "activity-v1.jsonl")


def test_spearman_known_values_and_ties():
    assert spearman([1, 2, 3, 4], [10, 20, 30, 40]) == pytest.approx(1.0)
    assert spearman([1, 2, 3, 4], [4, 3, 2, 1]) == pytest.approx(-1.0)
    assert spearman([1, 1, 1], [1, 2, 3]) is None and spearman([1, 2], [1, 2]) is None
    # 与手算一致：x 的秩 1,2,3,4,5  y=[1,3,2,5,4] → d²=0+1+1+1+1=4，ρ=1-6*4/(5*24)=0.8
    assert spearman([1, 2, 3, 4, 5], [1, 3, 2, 5, 4]) == pytest.approx(0.8)
    # 并列取平均秩：y=[1,1,2,2]
    assert spearman([1, 2, 3, 4], [1, 1, 2, 2]) == pytest.approx(0.8944, abs=1e-3)


def test_bootstrap_ci_is_deterministic_and_brackets():
    x = list(range(20))
    y = [v + (3 if v % 4 == 0 else 0) for v in x]
    a, b = bootstrap_spearman(x, y), bootstrap_spearman(x, y)
    assert a == b and a[0] <= spearman(x, y) <= a[1]


def test_pair_auc():
    assert pair_auc([3, 4], [1, 2]) == 1.0 and pair_auc([1], [1]) == 0.5 and pair_auc([], [1]) is None


META = {"owner_type": "Organization", "archived": False}


def test_consistency_rules_use_only_external_facts():
    cand = {"expected": "healthy", "why": "基金会托管"}
    assert EA.consistency(cand, META, "# Lib\nA nice library with sensible defaults.")[0] == "healthy"       # “defaults” 不能被误判成 LTS
    assert EA.consistency(cand, META, "# Lib\nThis project is deprecated, use X.")[0] is None                  # 预期健康但有弃用声明 → 剔除而不是改类别
    assert EA.consistency(cand, {**META, "owner_type": "User"}, "ok")[0] is None                               # 个人账号剔除
    assert EA.consistency(cand, {**META, "archived": True}, "ok")[:2] == ("abandoned", "abandoned_archived")  # 客观标记覆盖预期
    assert EA.consistency({"expected": "abandoned", "why": "w"}, META, "no longer maintained")[1] == "abandoned_notice"
    assert EA.consistency({"expected": "abandoned", "why": "w"}, META, "all good")[0] is None
    cls, cat, src, q = EA.consistency({"expected": "stalled", "why": "w"}, META, "This library is in maintenance mode. Contact someone@example.invalid")
    assert (cls, cat) == ("stalled", "stalled_notice") and "@" not in q
    assert EA.consistency({"expected": "stalled", "why": "w"}, META, "active project")[0] is None


def _case(i, cls, age, extra=None):
    inp = {"age_days": age, "active_weeks_52": 40 if age < 100 else 0, "bus_factor": 3 if age < 100 else 0, "authors_90d": 4 if age < 100 else 0,
           "resp_n": 20, "resp_unanswered": 0.1 if age < 100 else 0.9, "resp_median_days": 1 if age < 100 else None, "release_n": 3, "release_latest_age_days": age}
    d = {"repo": f"demo_org/r{i}", "class": cls, "ordinal": EA.ORD[cls], "inputs": inp}
    d.update(extra or {})
    return DS.Case(f"c{i}", cls == "abandoned", {"healthy": "healthy", "abandoned": "abandoned_archived", "stalled": "stalled_notice"}[cls], d, "public-known")


def test_activity_detector_ranking_and_binary_exclusion():
    cases = ([_case(i, "healthy", 5 + i) for i in range(8)] + [_case(10 + i, "stalled", 200 + 10 * i, {"exclude_binary": True}) for i in range(4)]
             + [_case(20 + i, "abandoned", 800 + 50 * i) for i in range(8)])
    rec = R.evaluate("activity_health", cases)
    assert rec["ranking"]["spearman"] > 0.9 and rec["ranking"]["auc_healthy_vs_abandoned"] == 1.0 and rec["ranking"]["n_scored"] == 20
    c = rec["confusion"]
    assert c["tp"] == 8 and c["fp"] == 0 and c["tn"] == 8 and c["fn"] == 0 and sum(c.values()) == 16  # 4 个 stalled 不进混淆矩阵
    assert rec["by_category"]["abandoned_archived"]["flag_rate"] == 1.0 and rec["by_category"]["stalled_notice"]["n"] == 4
    md = R.record_md(R.make_record("activity_health", cases, "t"))
    assert "排序一致性" in md and "交叉核对" in md and "选择偏差" in md


def test_unscorable_cases_are_excluded_from_ranking_not_zeroed():
    thin = DS.Case("t", False, "healthy", {"repo": "demo_org/x", "class": "healthy", "ordinal": 2, "inputs": {"age_days": 5}}, "public-known")
    rec = R.evaluate("activity_health", [thin, _case(1, "healthy", 5), _case(2, "abandoned", 900), _case(3, "abandoned", 1000)])
    assert rec["ranking"]["n_scored"] == 3 and rec["ranking"]["n_not_scored"] == 1


@pytest.mark.skipif(not os.path.exists(DATA), reason="标注集尚未生成")
def test_committed_label_set_is_documented_public_and_free_of_personal_data():
    cases = DS.load_jsonl(DATA)  # 同时执行个人信息守卫
    assert len(cases) >= 20
    classes = {}
    for c in cases:
        d = c.data
        classes[d["class"]] = classes.get(d["class"], 0) + 1
        assert d["label_source"] and d["label_rationale"] and d["label_date"] and d["inputs"]["owner_type"] == "Organization"
        assert c.source == "public-known" and d["ordinal"] == EA.ORD[d["class"]]
        assert d["class"] != "abandoned" or c.category in ("abandoned_archived", "abandoned_notice")
        if c.category == "abandoned_archived":
            assert d["inputs"]["archived"] is True
        blob = json.dumps(d)
        assert "@" not in blob and "login" not in blob
    assert set(classes) == {"healthy", "stalled", "abandoned"} and min(classes.values()) >= 5
