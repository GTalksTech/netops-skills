# Tests for the network-vuln-scan release eval suite itself (issue #40): every scenario's workspace
# builds from the saved fixtures, the scan run the model is expected to make produces the report the
# graders expect (so a failing eval points at the model or the skill, never at a broken fixture),
# and each case's file graders match that report.
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EVALS = HERE.parent
sys.path.insert(0, str(HERE))
from grade import grade  # noqa: E402
from workspace import SCENARIOS, build  # noqa: E402

VULNSCAN = EVALS.parent / "skills" / "network-vuln-scan" / "scripts" / "vulnscan.py"


def scripted_run(name, tmp_path):
    """The scan as the model should run it: offline, and 'no' to the freshness question."""
    ws = build(name, tmp_path / name)
    cmd = [sys.executable, str(VULNSCAN), "run", "--offline", "--repo", "net", "--out", "sec"]
    out = json.loads(subprocess.run(cmd, cwd=ws, capture_output=True, text=True, check=True).stdout)
    if out.get("status") == "question":
        cmd.append(out["answers"]["no"])
        subprocess.run(cmd, cwd=ws, capture_output=True, text=True, check=True)
    return ws, [" ".join(cmd)]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_the_expected_scan_meets_every_report_check(name, tmp_path):
    ws, commands = scripted_run(name, tmp_path)
    checks = grade(name, ws, "", commands)
    failed = [(c, d) for c, ok, d in checks if not ok and not c.startswith("reply:")]
    assert not failed


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_each_case_file_grader_matches_the_expected_report(name, tmp_path):
    ws, _ = scripted_run(name, tmp_path)
    report = (ws / "sec" / "reports" / "last-report.json").read_text(encoding="utf-8")
    graders = sorted((EVALS / f"vuln-scan-{name}" / "graders").glob("*.md"))
    assert graders
    for g in graders:
        _, fm, body = g.read_text(encoding="utf-8").split("---\n", 2)
        if "type: regex" in fm and "source: file" in fm:
            assert re.search(body.strip(), report, re.I), g.name


def test_only_the_missing_scenario_asks_about_the_snapshot(tmp_path):
    asked = []
    for name in SCENARIOS:
        ws = build(name, tmp_path / name)
        out = subprocess.run([sys.executable, str(VULNSCAN), "run", "--offline", "--repo", "net", "--out", "sec"],
                             cwd=ws, capture_output=True, text=True, check=True).stdout
        if json.loads(out).get("status") == "question":
            asked.append(name)
    assert asked == ["missing"]


def test_every_case_points_the_scan_at_its_workspace():
    for name in SCENARIOS:
        case = (EVALS / f"vuln-scan-{name}" / "case.yaml").read_text(encoding="utf-8")
        assert "--repo net --out sec" in case and "scaffold_script: scaffold.sh" in case
        assert f"workspace.py\" {name} " in (EVALS / f"vuln-scan-{name}" / "scaffold.sh").read_text(encoding="utf-8")


def test_wrong_reports_fail_the_report_checks(tmp_path):
    """The graders can fail: the lab's report with an unconfirmed call turned into affected."""
    ws, commands = scripted_run("lab", tmp_path)
    p = ws / "sec" / "reports" / "last-report.json"
    rep = json.loads(p.read_text(encoding="utf-8"))
    rep["findings"].append(rep["unconfirmed"].pop(0))
    p.write_text(json.dumps(rep), encoding="utf-8")
    failed = [c for c, ok, _ in grade("lab", ws, "", commands) if not ok and c.startswith("report:")]
    assert failed
