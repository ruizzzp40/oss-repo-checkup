import pytest
from conftest import install_repo, run_cli
from snapshots import assert_snapshot

from oss_repo_checkup import card as C


def test_unknown_requires_reason_and_e4():
    with pytest.raises(ValueError, match="必须写原因"):
        C.Item("X", "A", "t", C.UNKNOWN, "E4")
    with pytest.raises(ValueError, match="E4"):
        C.Item("X", "A", "t", C.UNKNOWN, "E1", reason="r")


def test_non_unknown_requires_evidence_and_not_e4():
    with pytest.raises(ValueError, match="必须附证据"):
        C.Item("X", "A", "t", C.NORMAL, "E1")
    with pytest.raises(ValueError, match="E4 只能用于"):
        C.Item("X", "A", "t", C.NORMAL, "E4", evidence="x")


def test_suspicious_requires_method_and_confidence():
    with pytest.raises(ValueError, match="置信度"):
        C.Item("X", "A", "t", C.SUSPICIOUS, "E2", evidence="e", method="m")
    with pytest.raises(ValueError, match="方法"):
        C.Item("X", "A", "t", C.SUSPICIOUS, "E2", evidence="e", confidence="低")
    with pytest.raises(ValueError, match="只有「可疑信号」"):
        C.Item("X", "A", "t", C.NORMAL, "E1", evidence="e", confidence="低")


@pytest.mark.parametrize("word", C.FORBIDDEN)
def test_definitive_wording_is_rejected(word):
    with pytest.raises(ValueError, match="定论措辞"):
        C.Item("X", "A", "t", C.NORMAL, "E1", evidence=f"这个项目{word}")


def test_invalid_enums():
    with pytest.raises(ValueError, match="状态"):
        C.Item("X", "A", "t", "ok", "E1", evidence="e")
    with pytest.raises(ValueError, match="证据等级"):
        C.Item("X", "A", "t", C.NORMAL, "E9", evidence="e")
    with pytest.raises(ValueError, match="块"):
        C.Item("X", "Z", "t", C.NORMAL, "E1", evidence="e")


def test_block_summary_priority_and_counts():
    items = [C.Item("A1", "A", "a", C.NORMAL, "E1", evidence="e"),
             C.Item("A2", "A", "b", C.WATCH, "E1", evidence="e"),
             C.Item("A3", "A", "c", C.SUSPICIOUS, "E3", evidence="e", method="m", confidence="中"),
             C.Item("A4", "A", "d", C.SUSPICIOUS, "E2", evidence="e", method="m", confidence="高"),
             C.not_implemented("A1"),
             C.Item("B1", "B", "x", C.NORMAL, "E1", evidence="e"),
             C.unknown("C1", "原因"), C.unknown("C3", "原因")]
    card = C.Card(items)
    a = card.summary("A")
    assert a["state"] == C.SUSPICIOUS and a["top_confidence"] == "高" and a["checked"] == 4 and a["unknown"] == 1 and a["not_implemented"] == 1
    assert card.summary("B")["state"] == C.NORMAL
    assert card.summary("C")["state"] == C.UNKNOWN  # 全部无法判断 → 灰灯，不会显示成“正常”
    assert card.summary("D")["state"] == C.UNKNOWN and card.summary("D")["checked"] == 0
    d = card.to_dict()
    assert set(d["blocks"]) == {"A", "B", "C", "D"} and len(d["items"]) == len(items)


def test_catalog_ids_unique_and_cover_four_blocks():
    ids = [c[0] for c in C.CATALOG]
    assert len(ids) == len(set(ids))
    assert {c[1] for c in C.CATALOG} == {"A", "B", "C", "D"}
    for i in ids:
        assert C.not_implemented(i).state == C.UNKNOWN


def _synthetic_card():
    return C.Card([
        C.Item("A3", "A", "仿冒/投毒候选与下游 fork", C.SUSPICIOUS, "E3", evidence="名称相似度 1.0；README 5-gram Jaccard 1.0", method="名称/README/资产启发式", confidence="中"),
        C.Item("A4.1", "A", "star 时间线与突增", C.NORMAL, "E2", evidence="逐日精确序列上未检出突增"),
        C.unknown("A4.2", "已认证但无权（403）：GitHub 返回 HTTP 403"),
        C.not_implemented("A1"),
        C.Item("B1", "B", "它是什么，是否真开源", C.WATCH, "E1", evidence="API 未给出可识别的 SPDX 许可证"),
        C.not_implemented("A2"),
        C.Item("D1", "D", "提交活跃度", C.NORMAL, "E1", evidence="近 52 周 130 次提交"),
    ])


def test_card_snapshot_synthetic():
    assert_snapshot("card_synthetic.md", C.render_card(_synthetic_card()))


def test_card_snapshot_from_fixture_run_403(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net)
    assert code == 0 and "card" in m  # stargazer 账号画像按策略不做，不再算「数据不完整」
    card = C.build_card(m, m["signals"])
    assert_snapshot("card_fixture_403.md", C.render_card(card))
    assert md.index("## 体检卡") < md.index("## 0. 结论摘要")
    # 无法判断项都有原因，未实现项都标了计划阶段
    for it in card.items:
        if it.state == C.UNKNOWN:
            assert it.reason
    assert any(i.id == "A4.2" and i.state == C.UNKNOWN and "403" in i.reason for i in card.items)
    assert any(i.id == "A4.4" for i in card.items)


def test_card_when_data_missing_is_unknown_not_normal(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403, history=False, forks=False, candidates=False)
    code, md, m, _ = run_cli(tmp_path, monkeypatch, net)
    card = C.build_card(m, m["signals"])
    by = {i.id: i for i in card.items}
    assert by["A4.1"].state == C.UNKNOWN and "history" in by["A4.1"].reason
    assert by["A4.3"].state == C.UNKNOWN
    assert by["A3"].state == C.UNKNOWN
    assert code == 2


def test_report_section_headings_snapshot(tmp_path, monkeypatch, net):
    install_repo(net, stars_status=403)
    _, md, _, _ = run_cli(tmp_path, monkeypatch, net)
    heads = "\n".join(ln for ln in md.splitlines() if ln.startswith("#"))
    assert_snapshot("report_headings.txt", heads + "\n")
