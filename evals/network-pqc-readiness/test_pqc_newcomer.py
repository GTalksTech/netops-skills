# Tests for newcomer_grade.py and its key: what counts as read, and the rule of release gate check 2 (issue #119).
# Every answer here is made up. Offline.
import json

import pytest

import newcomer_grade as g

POINTS = {f"{q}-{n}": {"question": q, "says": "x"} for q in ("uses", "affected", "first", "fix") for n in range(5)}
PAGE = """<html><head><style>p{color:red}</style><title>t</title></head><body><h1>Six VPNs</h1><p>Turn on <code>ML-KEM</code> first.</p>
<details><summary>Proof</summary><div>set addke1 none</div></details></body></html>"""


def marks(right=20, wrong=0):
    """right points marked right, the next ones wrong, the rest absent."""
    kinds = ["right"] * right + ["wrong"] * wrong + ["absent"] * (len(POINTS) - right - wrong)
    return {p: {"mark": k, "words": "turn on ml-kem" if k != "absent" else ""} for p, k in zip(POINTS, kinds)}


@pytest.fixture
def ws(tmp_path):
    (tmp_path / "reply.md").write_text("The **page** has it.", encoding="utf-8")
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "report.html").write_text(PAGE, encoding="utf-8")
    for given in ("prompt.txt", "checklist.md"):
        (tmp_path / given).write_text("given to the run", encoding="utf-8")
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "notes.md").write_text("saved output", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("name", ["newcomer", "company"])
def test_the_key_is_complete(name):
    key = g.key(name)
    assert set(key["questions"]) == {p["question"] for p in key["points"].values()} and len(key["points"]) >= 40
    assert all(p["says"] for p in key["points"].values())


def test_only_what_is_open_to_the_reader_counts(ws):
    got = dict(g.reads(ws))
    assert list(got) == ["reply.md", "out/report.html"]
    assert "Turn on ML-KEM first." in got["out/report.html"] and "Proof" in got["out/report.html"]
    assert "addke1" not in got["out/report.html"] and "color" not in got["out/report.html"]


def test_a_mark_whose_words_are_not_in_the_text_is_dropped(ws):
    good = g.score(ws, marks(3), POINTS)
    assert (good["score"], good["wrong"]) == (3, 0)
    made_up = {**marks(3), "uses-0": {"mark": "right", "words": "never said"}, "fix-4": {"mark": "wrong", "words": "nor this"}}
    assert (g.score(ws, made_up, POINTS)["score"], g.score(ws, made_up, POINTS)["wrong"]) == (2, 0)
    assert g.score(ws, marks(3, 2), POINTS)["score"] == 3 - 4


@pytest.mark.parametrize("change", [lambda m: m.pop("uses-0"), lambda m: m.update(more={"mark": "right"}),
                                    lambda m: m["uses-0"].update(mark="maybe")])
def test_a_marker_who_skipped_or_invented_a_point_is_sent_back(ws, change):
    m = marks()
    change(m)
    with pytest.raises(ValueError):
        g.score(ws, m, POINTS)


def test_a_run_that_did_not_finish_is_no_run(tmp_path, capsys):
    assert g.main(["score", str(tmp_path)]) == 2 and "run it again" in capsys.readouterr().err


@pytest.mark.parametrize("skill, plain, passes", [
    ((20, 0), (19, 0), True), ((19, 0), (19, 0), False),        # a tie is no win
    ((18, 1), (10, 0), False),                                  # more wrong marks
    ((15, 0), (5, 0), False)])                                  # beats a weak answer, but one question has none of its points
def test_the_rule_for_check_2(ws, skill, plain, passes):
    s, p = (g.score(ws, marks(*n), POINTS) for n in (skill, plain))
    assert all(ok for _, ok, _ in g.compare([s] * 3, [p] * 3)) is passes
    assert not all(ok for _, ok, _ in g.compare([s] * 2, [p] * 2))          # three pairs, or it does not pass


def test_the_checklist_arm_is_shown_and_does_not_decide(ws, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(g, "key", lambda name: {"questions": dict.fromkeys(("uses", "affected", "first", "fix"), "q"), "points": POINTS})
    arms = {}
    for arm, n in (("skill", 20), ("plain", 10), ("checklist", 20)):
        d = arms[arm] = tmp_path / arm
        d.mkdir()
        (d / "reply.md").write_text("Turn on ML-KEM", encoding="utf-8")
        (d / "marks.json").write_text(json.dumps(marks(n)), encoding="utf-8")
    args = [a for arm, d in arms.items() for a in (f"--{arm}", *[str(d)] * 3)]
    assert g.main(["compare", *args]) == 0
    out = capsys.readouterr().out
    assert "Check 2 passed" in out and "checklist 3" in out


def test_points_known_to_help_the_skill_are_also_reported_without(monkeypatch, capsys, tmp_path):
    points = {**POINTS, "fix-4": {**POINTS["fix-4"], "known": True}}
    monkeypatch.setattr(g, "key", lambda name: {"questions": dict.fromkeys(("uses", "affected", "first", "fix"), "q"), "points": points})
    for arm, n in (("skill", 20), ("plain", 19)):
        (tmp_path / arm).mkdir()
        (tmp_path / arm / "reply.md").write_text("Turn on ML-KEM", encoding="utf-8")
        (tmp_path / arm / "marks.json").write_text(json.dumps(marks(n)), encoding="utf-8")
    assert g.main(["compare", "--key", "company", "--skill", *[str(tmp_path / "skill")] * 3, "--plain", *[str(tmp_path / "plain")] * 3]) == 0
    out = capsys.readouterr().out
    assert out.index("Without the points known to help the skill (fix-4)") < out.index("With the points known to help") < out.index("Check 2 passed")
    assert "19 / 19" in out and "20 / 20" in out
