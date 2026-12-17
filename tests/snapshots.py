"""最简快照断言：tests/snapshots/<name> 与实际文本逐字比较。UPDATE_SNAPSHOTS=1 时重写（需人工审阅 diff）。"""
import os

SNAP = os.path.join(os.path.dirname(__file__), "snapshots")


def assert_snapshot(name, text):
    p = os.path.join(SNAP, name)
    if os.environ.get("UPDATE_SNAPSHOTS") == "1":
        os.makedirs(SNAP, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return
    assert os.path.exists(p), f"缺少快照 {name}；用 UPDATE_SNAPSHOTS=1 生成并审阅"
    with open(p, encoding="utf-8") as f:
        expected = f.read()
    assert text == expected, f"快照 {name} 不一致；若是有意修改，用 UPDATE_SNAPSHOTS=1 更新并审阅 diff"
