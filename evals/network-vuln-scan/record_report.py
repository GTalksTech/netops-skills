# ============================================================
# Script:       record_report.py
# Purpose:      Record tests/eval/recorded/last-report.json: the skill's report on the eval workspace
#               (the lab snapshot and the recorded cache) after a stand-in model made the key's calls
#               (test_answer_key_eval.key_decisions, fake_model), with the counts the grader gave it.
#               test_answer_key_eval.py grades it. Offline; machine paths are replaced.
# Usage:        python record_report.py
# Author:       G Talks Tech
# ============================================================
import json
import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def scrub(obj, places):
    """obj with every machine path in places replaced by its placeholder."""
    if isinstance(obj, dict):
        return {k: scrub(v, places) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v, places) for v in obj]
    if isinstance(obj, str):
        for path, name in places.items():
            obj = obj.replace(path, name)
    return obj


def main():
    sys.path.insert(0, str(HERE))
    import test_answer_key_eval as t
    mp = pytest.MonkeyPatch()
    t.lab.pin_clock(mp)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            ws, rep = t.judged_run(Path(tmp))
            g = t.grade_key.grade(rep, t.KEY, ws / "sec" / "advisories", t.build_workspace.FX / "lab-v2")
            places = {str(ws): "<workspace>", str(HERE.parents[1]): "<repo>"}
            text = json.dumps(scrub({**rep, "_graded_counts": g["counts"]}, places), indent=1)
    finally:
        mp.undo()
    out = HERE / "recorded" / "last-report.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(text + "\n", encoding="utf-8")
    print("passed" if g["passed"] else "FAILED", g["counts"])


if __name__ == "__main__":
    main()
