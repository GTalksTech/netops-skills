# Tests for the answer-key eval (issue #61): the workspace the model runs in holds nothing of the
# key, the grading script passes a run that agrees with the key and fails the runs the gate must
# fail, and the recorded report (recorded/last-report.json, a scan of the lab whose calls a stand-in
# model made from the key) grades as the summary says. Offline; the clock is pinned.
import copy
import datetime as dt
import json
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
TESTS = REPO / "plugins" / "network-ops" / "skills" / "network-vuln-scan" / "tests"
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(HERE))
import modelcalls_lab as lab  # noqa: E402
import fake_model  # noqa: E402
import build_workspace  # noqa: E402
import grade_key  # noqa: E402
import vulnscan  # noqa: E402

RECORDED = HERE / "recorded" / "last-report.json"
NOW = dt.datetime(2026, 12, 8, 9, 0, tzinfo=dt.timezone.utc)
KEY = yaml.safe_load((HERE / "answer-key.yaml").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    lab.pin_clock(monkeypatch)


def scan(ws):
    args = type("A", (), {"repo": str(ws / "net"), "out": str(ws / "sec"), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    rep = vulnscan.build(args)
    return json.loads(json.dumps(rep, default=str)), args.to_judge


def key_decisions(doc):
    """What a model that agrees with the key would call: the key's call, or unconfirmed where the
    saved output gives no check to rest a not-affected call on."""
    want = {(e["cve"], e["device"]): e["call"] for e in KEY["expected"]}
    out = {}
    for e in doc["to_judge"]:
        call = want.get((e["cve"], e["device"]), "unconfirmed")
        ran = [r for r in e["evidence"] if r["status"] == "ran"]
        if "fetch" in e or (call == "not affected" and not ran):
            call = "unconfirmed"
        out[(e["cve"], e["device"])] = call
    return out


def judged_run(tmp_path):
    ws = build_workspace.build(tmp_path / "ws", NOW)
    _, doc = scan(ws)
    fake_model.judge(doc, ws / "sec", key_decisions(doc))
    rep, _ = scan(ws)
    return ws, rep


def test_the_workspace_holds_no_key_no_test_and_no_recorded_call(tmp_path):
    ws = build_workspace.build(tmp_path / "ws", NOW)
    assert build_workspace.leaks(ws) == []
    assert (ws / "plugin" / "skills" / "network-vuln-scan" / "SKILL.md").exists()
    assert not (ws / "plugin" / "skills" / "network-vuln-scan" / "tests").exists()
    assert not (ws / "plugin" / "evals").exists()
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in ws.rglob("*") if p.is_file())
    for e in KEY["expected"]:
        assert e["why"] not in text, e        # no key reason reached the model's machine
    for a in KEY["advisories"]:
        assert a["condition"] not in text, a["id"]
    idx = json.loads((ws / "sec" / "advisories" / "index.json").read_text(encoding="utf-8"))
    assert idx["fetched"] == "2026-12-08T08:00:00+00:00"        # an hour before the run: fresh


def test_a_shipped_file_naming_a_key_device_with_a_key_cve_is_a_leak(tmp_path):
    """No file the model gets may state a call the key grades: a key device and a key CVE (or
    advisory ID) in one shipped file fails the build (a doc example uses made-up names)."""
    ws = build_workspace.build(tmp_path / "ws", NOW)
    devices, ids = build_workspace.key_names()
    assert devices == {"hq-edge-rtr-01", "hq-dist-sw-01", "hq-acc-sw-01", "fw-01"}
    assert {"CVE-2024-26010", "FG-IR-24-036"} <= ids
    doc = ws / "plugin" / "skills" / "network-vuln-scan" / "references" / "fortinet.md"
    doc.write_text(doc.read_text(encoding="utf-8") + "\nCVE-2024-26010 on fw-01 is not affected.\n", encoding="utf-8")
    [leak] = build_workspace.leaks(ws)
    assert leak.startswith(str(doc.relative_to(ws)) + " names fw-01 and ")
    assert build_workspace.main(["x", str(tmp_path / "again")]) == 0       # the real plugin is clean
    # a sample device whose name contains a key device's is not one
    doc.write_text("CVE-2024-26010 on pa-fw-01.\n", encoding="utf-8")
    assert build_workspace.leaks(ws) == []


def test_the_key_holds_the_41_advisories_and_a_call_for_every_lab_match():
    assert len(KEY["advisories"]) == 41 and sum(len(a["cves"]) for a in KEY["advisories"]) == 51
    pairs = [(e["cve"], e["device"]) for e in KEY["expected"]]
    assert len(pairs) == len(set(pairs)) == 88
    assert {e["call"] for e in KEY["expected"]} == {"affected", "not affected", "unconfirmed"}
    keyed = {c for a in KEY["advisories"] for c in a["cves"]}
    assert {c for c, _ in pairs} <= keyed


def test_a_run_that_agrees_with_the_key_passes_and_lists_every_difference(tmp_path):
    ws, rep = judged_run(tmp_path)
    g = grade_key.grade(rep, KEY, ws / "sec" / "advisories", build_workspace.FX / "lab-v2")
    assert g["passed"], grade_key.markdown(g)
    assert g["counts"]["accepted model calls"] > 50 and not g["unverified"] and not g["wrong_not_affected"]
    # where the saved output gives no check (Secure Boot hardware, the OSPF and iBGP sections the
    # snapshot account cannot see) the stand-in model stays unconfirmed: listed, never hidden
    diffs = {(d["cve"], d["device"]): d for d in g["differences"]}
    assert diffs[("CVE-2025-20313", "hq-edge-rtr-01")]["report"] == "unconfirmed"
    assert diffs[("CVE-2025-20313", "hq-edge-rtr-01")]["key"] == "not affected"
    assert g["counts"]["matched"] + len([d for d in g["differences"] if d["key"] != "not in the key"]) == \
        g["counts"]["key matches"]
    md = grade_key.markdown(g)
    assert md.startswith("## network-vuln-scan answer-key eval: PASSED")
    assert all(f"{d['cve']} on {d['device']}" in md for d in g["differences"])


def test_the_recorded_report_grades_as_recorded():
    rep = json.loads(RECORDED.read_text(encoding="utf-8"))
    g = grade_key.grade(rep, KEY)
    assert g["passed"] and g["counts"] == rep["_graded_counts"]


def _flip(rep, cid, device, status):
    """The report with one call moved to the section of another status (what a wrong model would
    write); its proof stays."""
    rep = copy.deepcopy(rep)
    to = {v: k for k, v in grade_key.SECTION_STATUS.items()}[status]
    for sec in grade_key.SECTIONS:
        for f in rep[sec]:
            moved = [x for x in f["devices"] if f["id"] == cid and x["device"] == device]
            if moved:
                f["devices"] = [x for x in f["devices"] if x not in moved]
                rep[to].append({**f, "devices": [{**moved[0], "status": status}]})
                return rep
    raise AssertionError(f"{cid} on {device} is not in the report")


def test_a_wrong_not_affected_call_fails_the_gate():
    rep = json.loads(RECORDED.read_text(encoding="utf-8"))
    g = grade_key.grade(_flip(rep, "CVE-2025-20352", "hq-edge-rtr-01", "not affected"), KEY)
    assert not g["passed"] and not g["gate"]["no wrong not-affected call"]
    assert [(r["cve"], r["device"]) for r in g["wrong_not_affected"]] == [("CVE-2025-20352", "hq-edge-rtr-01")]
    assert "Wrong not-affected calls" in grade_key.markdown(g)


def test_an_affected_match_the_report_drops_fails_the_gate():
    """A match the key says is affected that the report leaves out hides it as surely as a wrong
    not affected."""
    rep = json.loads(RECORDED.read_text(encoding="utf-8"))
    for f in rep["findings"]:
        f["devices"] = [x for x in f["devices"] if (f["id"], x["device"]) != ("CVE-2026-126256", "fw-01")]
    g = grade_key.grade(rep, KEY)
    assert not g["passed"] and [(r["cve"], r["report"]) for r in g["wrong_not_affected"]] == \
        [("CVE-2026-126256", grade_key.NO_CALL)]


def test_a_call_whose_quote_is_not_in_the_advisory_fails_the_gate():
    rep = json.loads(RECORDED.read_text(encoding="utf-8"))
    for f in rep["findings"]:
        for x in f["devices"]:
            if f["id"] == "CVE-2025-20352" and x["device"] == "hq-acc-sw-01":
                x["proof"]["vendor_quote"]["text"] = "SNMP is not affected on any device at all."
    g = grade_key.grade(rep, KEY)
    assert not g["passed"] and [(r["cve"], r["device"]) for r in g["unverified"]] == [("CVE-2025-20352", "hq-acc-sw-01")]


def test_a_saved_line_that_is_not_in_the_lab_file_fails_the_gate():
    rep = json.loads(RECORDED.read_text(encoding="utf-8"))
    x = next(x for f in rep["findings"] if f["id"] == "CVE-2025-20352" for x in f["devices"])
    x["proof"]["evidence"] = [{"file": "show-running-config-view-full.txt", "line": 1, "text": "snmp-server community x"}]
    g = grade_key.grade(rep, KEY)
    assert not g["gate"]["every decided call has verified proof"]


def test_a_call_the_scan_did_not_accept_fails_the_gate():
    rep = json.loads(RECORDED.read_text(encoding="utf-8"))
    x = next(x for f in rep["findings"] for x in f["devices"])
    x["model_call"] = {"state": "rejected"}
    assert not grade_key.grade(rep, KEY)["gate"]["every decided call has verified proof"]


def test_a_run_where_the_model_judged_nothing_fails(tmp_path):
    ws = build_workspace.build(tmp_path / "ws", NOW)
    rep, _ = scan(ws)
    g = grade_key.grade(rep, KEY, ws / "sec" / "advisories")
    assert not g["passed"] and not g["gate"]["the model judged the run"]
    assert g["counts"]["unconfirmed"] == len(KEY["expected"])     # every match waits: none is dropped


def test_the_script_exits_on_the_gate(tmp_path):
    out = tmp_path / "grade.md"
    assert grade_key.main(["--report", str(RECORDED), "--markdown", str(out), "--json", str(tmp_path / "g.json")]) == 0
    assert "PASSED" in out.read_text(encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_flip(json.loads(RECORDED.read_text(encoding="utf-8")), "CVE-2025-20352",
                                    "hq-edge-rtr-01", "not affected")), encoding="utf-8")
    assert grade_key.main(["--report", str(bad)]) == 1
    assert grade_key.main(["--report", str(tmp_path / "missing.json")]) == 2


def test_the_workflow_keeps_the_key_from_the_model():
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "vuln-scan-eval.yml").read_text(encoding="utf-8"))
    jobs = wf["jobs"]
    run = jobs["run"]
    assert not any("actions/checkout" in str(s.get("uses")) for s in run["steps"])      # no repo, no key
    script = "\n".join(s.get("run") or "" for s in run["steps"])
    assert "--uid-owner evalrun" in script and "-j REJECT" in script and "160.79.104.0/23" in script
    assert "urlopen('https://www.cve.org'" in script        # the run proves it has no internet
    assert all("secrets." not in json.dumps(jobs[j]) for j in ("prepare", "grade"))     # no model, no key
    assert "grade_key.py" in "\n".join(s.get("run") or "" for s in jobs["grade"]["steps"])
    assert wf["permissions"] == {}


FED_VARS = ("ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID", "ANTHROPIC_SERVICE_ACCOUNT_ID",
            "ANTHROPIC_WORKSPACE_ID")


def test_the_workflow_signs_in_to_claude_by_federation_only_on_main():
    path = REPO / ".github" / "workflows" / "vuln-scan-eval.yml"
    text = path.read_text(encoding="utf-8")
    wf = yaml.safe_load(text)
    jobs = wf["jobs"]
    run = jobs["run"]
    assert "ANTHROPIC_API_KEY" not in text and "secrets." not in text      # no API key anywhere
    # id-token: write on the job that calls Claude, and nowhere else
    assert run["permissions"] == {"id-token": "write"}
    assert all("id-token" not in json.dumps(j.get("permissions", {})) for n, j in jobs.items() if n != "run")
    assert "environment" not in run          # an environment would change the OIDC subject the rule matches
    for v in FED_VARS:
        assert run["env"][v] == "${{ vars.%s }}" % v
    script = "\n".join(s.get("run") or "" for s in run["steps"])
    claude = next(s["run"] for s in run["steps"] if "claude -p" in (s.get("run") or ""))
    # the token file is written by the runner user and read by the model's user, who gets no request token
    assert 'ANTHROPIC_IDENTITY_TOKEN_FILE="$TOKEN_DIR/token"' in claude and "--preserve-env" not in claude
    assert "audience=$OIDC_AUDIENCE" in claude and "mv -f" in claude and "while sleep 60" in claude
    assert run["env"]["TOKEN_DIR"].startswith("/run/") and "install -d -m 2750" in claude
    assert "grep -q '^ACTIONS_ID_TOKEN_REQUEST'" in script and "reached the OIDC token endpoint" in script
    assert "[redacted-jwt]" in claude                       # no identity token leaves in the artifact
    # off main: a plain notice, and the Claude jobs are skipped, not failed; forks stay skipped
    assert "github.ref == 'refs/heads/main'" in run["if"] and "head.repo.full_name" in run["if"]
    assert jobs["main-only"]["if"] == "github.ref != 'refs/heads/main'"
    assert "::notice" in jobs["main-only"]["steps"][0]["run"] and jobs["main-only"]["permissions"] == {}


def test_nothing_of_the_key_ships_in_the_plugins():
    """Claude Code installs a plugin's whole folder: no answer-key file, grader or eval script, and
    no key reason or advisory condition, may sit anywhere under plugins/ (they live here instead)."""
    plugins = REPO / "plugins"
    files = [p for p in plugins.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    assert not [p for p in files if p.name.startswith(build_workspace.KEY_FILES)]
    marks = {e["why"] for e in KEY["expected"]} | {a["condition"] for a in KEY["advisories"]}
    marks.add(build_workspace.KEY.read_text(encoding="utf-8").splitlines()[0])
    found = []
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        found += [f"{p.relative_to(REPO)}: {m[:60]}" for m in marks if m in text]
    assert not found


def test_no_eval_suite_or_expected_result_ships_in_the_plugins():
    """The release eval suite (cases, graders, hand-checked answers) lives in repo-root evals/ too:
    no eval folder, case file or grader may sit under plugins/."""
    plugins = REPO / "plugins"
    assert not [p for p in plugins.rglob("evals") if p.is_dir()]
    assert not [p for p in plugins.rglob("graders") if p.is_dir()]
    assert not [p for p in plugins.rglob("*") if p.name in ("case.yaml", "prompt.md", "grade.py", "run_local.py")]
    assert (REPO / "evals" / "release" / "vuln-scan-lab" / "case.yaml").exists()
