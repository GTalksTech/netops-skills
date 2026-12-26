#!/usr/bin/env python3
# ============================================================
# Script:       newcomer_grade.py
# Purpose:      Grade what an engineer who barely knows post-quantum learns from one answer: what uses it, what is
#               affected, what to do first and how to fix it. Release gate check 2 of issue #119.
# Usage:        python newcomer_grade.py read WORKSPACE            print what the engineer reads, for the marker
#               python newcomer_grade.py points                    print the points to mark, for the marker
#               python newcomer_grade.py score WORKSPACE           score its marks.json
#               python newcomer_grade.py compare --skill A B C --plain D E F [--checklist G H I]
#               --key company     grade against company-key.yaml, for the network of 40 devices
#               WORKSPACE: a folder built by ../release/_pqc_readiness/pqc_kit.py newcomer (or company), after its run.
# Output:       plain text. Exit code: 0 passed, 1 failed, 2 the inputs could not be read.
# Author:       G Talks Tech
# Notes:        THE RULE, written 2026-12-23, before any run of it. It replaced the whole-audit score as check 2,
#               because that one handed the plain prompt the skill's own checklist and graded a data file that no
#               engineer reads.
#               - What is read: the final answer (reply.md) and every page the run wrote for the reader (.html, .md).
#                 Folded parts of a page, workbooks and data files do not count: a newcomer starts with what is open.
#               - A marker who did not build the skill marks each point of newcomer-key.yaml: "right" when the text
#                 tells the reader that, "wrong" when it says what would mislead them, else "absent". It gives the
#                 words that do. This script drops every mark whose words are not in the text.
#               - right +1, absent 0, wrong -2.
#               - The skill wins a pair when its score is higher and it has no more wrong marks. A tie is no win.
#               - Check 2 passes when the skill wins three pairs out of three against the plain question, and each
#                 skill run has at least 80% of the points of each of the four questions: beating a weak answer is
#                 not enough.
#               - A point marked known in the key is known to help the skill. It counts, and compare also prints the scores
#                 without it.
#               - The checklist arm gets the skill's list of uses and states as well. Its scores are printed beside
#                 the others and always reported, but they do not decide the check.
# Dependencies: Python 3.9+, pyyaml
# ============================================================
import argparse
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
GIVEN = {"prompt.txt", "checklist.md"}          # what the kit puts beside ./net
MARKS = {"right": 1, "absent": 0, "wrong": -2}
FLOOR, PAIRS = 0.8, 3
BREAKS = {"p", "li", "tr", "td", "th", "div", "h1", "h2", "h3", "h4", "dt", "dd", "br", "summary", "blockquote"}


def key(name="newcomer"):
    return yaml.safe_load((HERE / f"{name}-key.yaml").read_text(encoding="utf-8"))


class _Open(HTMLParser):
    """The text of a page as it opens: nothing from a closed fold except its title."""

    def __init__(self):
        super().__init__()
        self.out, self.folds, self.hidden, self.title = [], [], 0, False

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script", "head"):
            self.hidden += 1
        if tag == "details":
            self.folds.append("open" in dict(attrs))
        if tag == "summary":
            self.title = True
        if tag in BREAKS:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("style", "script", "head"):
            self.hidden -= 1
        if tag == "details" and self.folds:
            self.folds.pop()
        if tag == "summary":
            self.title = False

    def handle_data(self, data):
        above = self.folds[:-1] if self.title else self.folds
        if not self.hidden and all(above):
            self.out.append(data)


def page_text(html):
    p = _Open()
    p.feed(html)
    return re.sub(r"\s*\n\s*", "\n", re.sub(r"[ \t]+", " ", "".join(p.out))).strip()


def reads(ws):
    """[(file, text)]: the answer first, then each page the run wrote for the reader."""
    ws = Path(ws)
    if not (ws / "reply.md").is_file():
        raise ValueError(f"{ws}/reply.md is not there: the run did not finish, so run it again")
    pages = [p for p in sorted(ws.rglob("*")) if p.is_file() and p.suffix in (".html", ".md") and p.name not in GIVEN
             and p != ws / "reply.md" and p.relative_to(ws).parts[0] not in ("net", "network-ops")
             and not {"vendor-pages", "supplied"} & set(p.relative_to(ws).parts)]
    return [(p.relative_to(ws).as_posix(), page_text(t) if p.suffix == ".html" else t.strip())
            for p in [ws / "reply.md", *pages] for t in [p.read_text(encoding="utf-8")]]


def _flat(text):
    return " ".join(re.sub(r"[*`_|>#]", " ", str(text)).split()).lower()


def score(ws, marks=None, points=None, leave_out=()):
    """{score, best, wrong, parts, rows, words} from the marker's marks.json: {point: {mark, words}}. leave_out: points
    that do not count this time."""
    points = points or key()["points"]
    text = reads(ws)
    if marks is None:
        marks = json.loads((Path(ws) / "marks.json").read_text(encoding="utf-8"))
    odd = set(marks) ^ set(points)
    if odd:
        raise ValueError(f"{ws}/marks.json does not mark every point once: {', '.join(sorted(odd))}")
    everything, rows = _flat("\n".join(t for _, t in text)), []
    for name, p in points.items():
        mark, words = marks[name].get("mark"), _flat(marks[name].get("words") or "")
        if mark not in MARKS:
            raise ValueError(f"{ws}/marks.json: {name} has no mark of {', '.join(MARKS)}")
        found = all(_flat(part) in everything for part in str(marks[name].get("words") or "").split("...") if part.strip())
        dropped = mark != "absent" and not (words and found)
        rows.append((p["question"], name, "absent" if dropped else mark,
                     "the marker's words are not in the text" if dropped else marks[name].get("words") or ""))
    rows = [r for r in rows if r[1] not in leave_out]
    parts = {q: {"score": sum(MARKS[r[2]] for r in rows if r[0] == q), "best": sum(r[0] == q for r in rows)} for q in dict.fromkeys(p["question"] for p in points.values())}
    return {"score": sum(MARKS[r[2]] for r in rows), "best": len(rows), "wrong": sum(r[2] == "wrong" for r in rows),
            "parts": parts, "rows": rows, "words": sum(len(t.split()) for _, t in text)}


def compare(skills, plains):
    """[(rule, passed, reason)] for scored runs in run order."""
    out = [("three pairs of runs were graded", len(skills) == len(plains) == PAIRS, f"{len(skills)} skill, {len(plains)} plain")]
    for n, (s, p) in enumerate(zip(skills, plains), 1):
        out.append((f"run {n}: the skill beats the plain question", s["score"] > p["score"] and s["wrong"] <= p["wrong"],
                    f"score {s['score']} against {p['score']}, wrong {s['wrong']} against {p['wrong']}"))
    for n, s in enumerate(skills, 1):
        low = [f"{q} {v['score']} of {v['best']}" for q, v in s["parts"].items() if v["score"] < FLOOR * v["best"]]
        out.append((f"run {n}: the skill answers all four questions", not low, ", ".join(low) or "at least 80% of each"))
    return out


def show(runs, questions):
    print(" " * 38 + "".join(f"{label:>13}" for label, _ in runs))
    for q, title in questions.items():
        print(f"{title:<38}" + "".join(f"{g['parts'][q]['score']:>8} /{g['parts'][q]['best']:>3}" for _, g in runs))
    for title, name in (("Total", "score"), ("Wrong", "wrong"), ("Words to read", "words")):
        print(f"{title:<38}" + "".join(f"{g[name]:>8}" + (f" /{g['best']:>3}" if name == "score" else "     ") for _, g in runs))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Grade what a newcomer learns from one post-quantum answer.")
    ap.add_argument("what", choices=["read", "points", "score", "compare"])
    ap.add_argument("workspace", nargs="?")
    for arm in ("skill", "plain", "checklist"):
        ap.add_argument(f"--{arm}", nargs="+", default=[])
    ap.add_argument("--key", choices=["newcomer", "company"], default="newcomer")
    a = ap.parse_args(argv)
    if (a.what in ("read", "score")) != bool(a.workspace) or (a.what == "compare") != bool(a.skill and a.plain):
        ap.error("read and score take one WORKSPACE, compare takes --skill and --plain")
    try:
        questions, points = key(a.key)["questions"], key(a.key)["points"]
        if a.what == "read":
            for name, text in reads(a.workspace):
                print(f"===== {name} =====\n{text}\n")
            return 0
        if a.what == "points":
            for name, p in points.items():
                print(f"{name}\n  right: {p['says']}" + (f"\n  wrong: {p['wrong']}" if p.get("wrong") else ""))
            return 0
        if a.what == "score":
            g = score(a.workspace, points=points)
            show([("this run", g)], questions)
            for q, name, mark, why in g["rows"]:
                print(f"  {MARKS[mark]:+d}  {name}: {mark}" + (f": {why[:160]}" if why else ""))
            return 0
        known = [n for n, p in points.items() if p.get("known")]
        for leave_out in [known, []] if known else [[]]:           # the scores that decide come last
            arms = {arm: [score(w, points=points, leave_out=leave_out) for w in getattr(a, arm)] for arm in ("skill", "plain", "checklist")}
            if known:
                print(f"\n{'Without' if leave_out else 'With'} the points known to help the skill ({', '.join(known)}):")
            show([(f"{arm} {n}", g) for arm, got in arms.items() for n, g in enumerate(got, 1)], questions)
        checks = compare(arms["skill"], arms["plain"])
        print()
        for rule, ok, why in checks:
            print(f"  {'pass' if ok else 'FAIL'}  {rule}: {why}")
        ok = all(c[1] for c in checks)
        print("\nCheck 2 " + ("passed" if ok else "FAILED"))
        return 0 if ok else 1
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"cannot grade: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
