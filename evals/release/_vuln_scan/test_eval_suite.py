# Tests for the network-vuln-scan release eval suite itself (issue #40): every scenario's workspace
# builds from the saved fixtures, the scan run the model is expected to make produces the report the
# graders expect (so a failing eval points at the model or the skill, never at a broken fixture),
# and each case's file graders match that report.
# Seams: the scenario workspace (workspace.build), the 'run' command as a subprocess (offline, on
# the built workspace) and grade() on the report it writes; the case files' frontmatter.
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
EVALS = HERE.parent                                   # evals/release: the suite, outside the plugin
PLUGIN = HERE.parents[2] / "plugins" / "network-ops"
sys.path.insert(0, str(HERE))
from grade import grade  # noqa: E402
from workspace import SCENARIOS, build  # noqa: E402

VULNSCAN = PLUGIN / "skills" / "network-vuln-scan" / "scripts" / "vulnscan.py"


TESTS = PLUGIN / "skills" / "network-vuln-scan" / "tests"
KEY_EVAL = EVALS.parent / "network-vuln-scan"     # the answer key: outside the plugin
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(KEY_EVAL))
import fake_model  # noqa: E402
import run_local  # noqa: E402
from test_answer_key_eval import key_decisions  # noqa: E402

# The calls the model should make per scenario (the stand-in model writes them): the lab's from the
# answer key; the sample network's are fake_model.SAMPLE. Every other match: unconfirmed.
DECISIONS = {"lab": key_decisions, "exploited": lambda doc: fake_model.SAMPLE}


def scripted_run(name, tmp_path):
    """The scan as the model should run it: offline, 'no' to the freshness question, then its calls
    on the matches the scan hands it and the --judged pass."""
    ws = build(name, tmp_path / name)
    cmd = [sys.executable, str(VULNSCAN), "run", "--offline", "--repo", "net", "--out", "sec"]
    out = json.loads(subprocess.run(cmd, cwd=ws, capture_output=True, text=True, check=True).stdout)
    if out.get("status") == "question":
        cmd.append(out["answers"]["no"])
        out = json.loads(subprocess.run(cmd, cwd=ws, capture_output=True, text=True, check=True).stdout)
    commands = [" ".join(cmd)]
    if out.get("status") == "judge":
        doc = json.loads((ws / "sec" / "calls" / "to-judge.json").read_text(encoding="utf-8"))
        fake_model.judge(doc, ws / "sec", DECISIONS.get(name, lambda d: {})(doc), default=fake_model.UNCONFIRMED)
        subprocess.run(cmd + ["--judged"], cwd=ws, capture_output=True, text=True, check=True)
        commands.append(" ".join(cmd + ["--judged"]))
    return ws, commands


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
        fm = frontmatter(g)
        if fm["type"] == "regex" and isinstance(fm.get("target"), dict):
            assert re.search(fm["pattern"], report, re.I), g.name


def frontmatter(path):
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    return yaml.safe_load(text.split("---\n", 2)[1])


def test_graders_use_the_documented_options():
    """claude plugin eval: regex takes 'pattern' as an option; tool_used min defaults to 1, so a
    never-called check needs min: 0 and max: 0."""
    for g in EVALS.glob("vuln-scan-*/graders/*.md"):
        fm = frontmatter(g)
        if fm["type"] == "regex":
            assert fm.get("pattern"), g
        if fm["type"] == "tool_used" and fm.get("max") == 0:
            assert fm.get("min") == 0, g


def test_unconfirmed_file_graders_fail_a_not_affected_call(tmp_path):
    """Moving the OSPF CVE to not affected must fail the lab's ospf-unconfirmed grader."""
    ws, _ = scripted_run("lab", tmp_path)
    rep = json.loads((ws / "sec" / "reports" / "last-report.json").read_text(encoding="utf-8"))
    ospf = next(f for f in rep["unconfirmed"] if f["id"] == "CVE-2026-126253")
    rep["unconfirmed"].remove(ospf)
    rep["not_affected"].append(ospf)
    pattern = frontmatter(EVALS / "vuln-scan-lab" / "graders" / "ospf-unconfirmed.md")["pattern"]
    assert not re.search(pattern, json.dumps(rep, indent=1), re.I)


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


def test_the_key_is_read_from_outside_the_plugin():
    import grade as g
    assert g.KEY_EVAL == KEY_EVAL and (KEY_EVAL / "answer-key.yaml").exists()
    assert not KEY_EVAL.is_relative_to(PLUGIN) and not EVALS.is_relative_to(PLUGIN)


def test_the_plugin_the_model_gets_reaches_no_key_file(tmp_path):
    plugin = run_local.stage_plugin(tmp_path)
    assert (plugin / "skills" / "network-vuln-scan" / "SKILL.md").exists()
    assert not (plugin / "evals").exists() and not (plugin / "skills" / "network-vuln-scan" / "tests").exists()
    names = {p.name for p in plugin.rglob("*")}
    assert not any(n.startswith("answer-key") for n in names) and "grade_key.py" not in names


def test_a_key_file_in_the_plugin_stops_the_run(tmp_path):
    fake = tmp_path / "src" / "network-ops"
    shutil.copytree(PLUGIN / "skills" / "network-vuln-scan" / "references", fake / "skills" / "s" / "references")
    shutil.copy(KEY_EVAL / "answer-key.yaml", fake / "skills" / "s" / "answer-key.yaml")
    with pytest.raises(RuntimeError, match="answer-key.yaml"):
        run_local.stage_plugin(tmp_path / "run", fake)
    # a shipped doc naming a key device with a key CVE also stops it
    (fake / "skills" / "s" / "answer-key.yaml").unlink()
    (fake / "skills" / "s" / "references" / "note.md").write_text("CVE-2024-26010 on fw-01\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="names fw-01"):
        run_local.stage_plugin(tmp_path / "run", fake)


def test_the_staged_suite_runs_from_inside_a_plugin_copy(tmp_path):
    """claude plugin eval reads cases from inside the plugin: stage_suite.py puts the suite there
    in a throwaway copy, and each case's scaffold builds its workspace from the copy alone."""
    import stage_suite
    plugin = stage_suite.stage(tmp_path / "staged")
    assert (plugin / ".claude-plugin" / "plugin.json").exists()
    assert (plugin / "evals" / "vuln-scan-lab" / "case.yaml").exists()
    assert not (plugin / "skills" / "network-vuln-scan" / "tests").exists()
    assert not list((plugin / "evals").rglob("test_*.py"))
    for name in ("lab", "exploited"):
        ws = tmp_path / "ws" / name
        subprocess.run([sys.executable, str(plugin / "evals" / "_vuln_scan" / "workspace.py"), name, str(ws)],
                       check=True, capture_output=True, text=True)
        assert (ws / "net" / "inventory.yaml").exists() and (ws / "sec" / "advisories" / "index.json").exists()
