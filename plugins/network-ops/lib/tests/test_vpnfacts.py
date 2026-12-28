"""What the engineer said about a VPN (ADR 0002): read from the inventory, and written there only when
approved, with every comment and line ending kept."""
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpnfacts  # noqa: E402

PAIR = ["a/T1", "b/T1"]


def answer(value, ends=PAIR, also=()):
    return [{"ends": ends, "also": also, "answer": value}]


@pytest.fixture
def inv(tmp_path):
    def write(text):
        path = tmp_path / "inventory.yaml"
        path.write_bytes(text.encode())
        return path
    return write


@pytest.mark.parametrize("before, after", [
    ("# mine\r\ndevices: []\r\n", '# mine\r\ndevices: []\r\nvpns:\r\n  - {ends: ["a/T1", "b/T1"], private_over_5_years: "yes"}\r\n'),
    ("devices: []", 'devices: []\nvpns:\n  - {ends: ["a/T1", "b/T1"], private_over_5_years: "yes"}\n'),
    ("vpns:  # ours\n# next\ndevices: []\n",
     'vpns:  # ours\n  - {ends: ["a/T1", "b/T1"], private_over_5_years: "yes"}\n# next\ndevices: []\n'),
    ("vpns:\n- {ends: [c, d], private_over_5_years: no}  # c\n\n# tail\ndevices: []\n",
     'vpns:\n- {ends: [c, d], private_over_5_years: no}  # c\n- {ends: ["a/T1", "b/T1"], private_over_5_years: "yes"}\n\n# tail\ndevices: []\n'),
    ("vpns:\n  - ends:\n      - b/T1\n      - a/T1\n    private_over_5_years: no  # why\n    note: x\n",
     'vpns:\n  - ends:\n      - b/T1\n      - a/T1\n    private_over_5_years: "yes"  # why\n    note: x\n'),
    ("vpns:\n  - ends: [a/T1, b/T1]  # q\n    note: x\n# tail\n",
     'vpns:\n  - ends: [a/T1, b/T1]  # q\n    note: x\n    private_over_5_years: "yes"\n# tail\n')])
def test_only_the_answer_changes_and_only_once_approved(inv, before, after):
    path = inv(before)
    shown = vpnfacts.apply(path, answer("yes"))
    assert shown["lines"] and not shown["written"] and path.read_bytes().decode() == before
    assert vpnfacts.apply(path, answer("yes"), write=True)["written"]
    assert path.read_bytes().decode() == after and [p.name for p in path.parent.iterdir()] == ["inventory.yaml"]
    assert vpnfacts.apply(path, answer("yes"), write=True)["lines"] == []


@pytest.mark.parametrize("text", ["{devices: []}\n", "vpns: []\nvpns: []\n", "vpns: [{ends: [c, d]}]\n", "vpns: text\n",
                                  "x: &v no\nvpns:\n  - {ends: [a/T1, b/T1], private_over_5_years: *v}\n"])
def test_a_layout_it_cannot_edit_is_left_alone(inv, text):
    path = inv(text)
    with pytest.raises(vpnfacts.FactError):
        vpnfacts.apply(path, answer("yes"), write=True)
    assert path.read_bytes().decode() == text


def test_an_answer_that_is_none_of_the_three_is_refused(inv):
    with pytest.raises(vpnfacts.FactError):
        vpnfacts.apply(inv("devices: []\n"), answer("maybe"), write=True)


def test_rows_it_cannot_use_are_named_and_left_out():
    facts, problems = vpnfacts.read(yaml.safe_load(
        "vpns:\n  - {ends: [a, b], private_over_5_years: yes}\n  - {ends: [a], private_over_5_years: no}\n"
        "  - {ends: [a, c], private_over_5_years: maybe}\n  - text\n  - {ends: [a, d]}\n"))
    assert facts == [{"ends": frozenset("ab"), "answer": "yes"}] and len(problems) == 3
    assert vpnfacts.read({}) == ([], []) and vpnfacts.read({"vpns": 7})[1]


def test_an_exact_match_wins_and_saved_answers_that_disagree_count_as_none():
    facts, _ = vpnfacts.read({"vpns": [{"ends": e, "private_over_5_years": v} for e, v in (
        (["a", "1.1.1.1"], "no"), (["b", "2.2.2.2"], "yes"), (["b", "a"], "not sure"))]})
    also = [["a", "1.1.1.1"], ["b", "2.2.2.2"]]
    assert vpnfacts.find(facts, ["a", "b"], also) == "not sure"
    assert vpnfacts.find(facts, ["a", "c"], also) is None and vpnfacts.find(facts, ["a", "c"], also[:1]) == "no"
    assert vpnfacts.find(facts, ["a", "2.2.2.2"]) is None


def test_a_change_keeps_the_answer_for_a_peer_nobody_named(inv):
    path = inv('vpns:\n  - {ends: [hub/T1, "any peer"], private_over_5_years: "yes"}\n')
    vpnfacts.apply(path, answer("no", ["hub/T1", "spoke/T2"], [["hub/T1", "any peer"]]), write=True)
    facts, _ = vpnfacts.read(yaml.safe_load(path.read_text(encoding="utf-8")))
    assert vpnfacts.find(facts, ["hub/T1", "any peer"]) == "yes" and vpnfacts.find(facts, ["hub/T1", "spoke/T2"]) == "no"
