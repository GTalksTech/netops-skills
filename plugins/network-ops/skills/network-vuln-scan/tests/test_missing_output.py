# Tests for asking before running a missing read-only command (issue #66): a call unconfirmed because
# the snapshot lacks a check command's output makes an interactive run list the exact commands per
# device and ask yes or no; on yes network-snapshot's own runner runs them (show, get, display only),
# the output is saved with the snapshot and the waiting call is judged again, and the command is
# offered as a profile addition and as an issue; on no, or in a scheduled run, nothing runs and the
# call stays unconfirmed with the command listed.
# Seam: the 'run' command (argv in; the printed JSON, the report and the snapshot repo out), on the
# small IOS XE network of modelcalls_lab, with network-snapshot's runner (snapshot.run_asked) driven
# in-process over its fake Netmiko connection: no SSH. Offline; the clock is pinned.
import contextlib
import io
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

import fake_model
import modelcalls_lab as lab
from modelcalls_lab import SDWAN, SNMP

import missingoutput  # noqa: E402  (on the path through modelcalls_lab)
import vulnscan  # noqa: E402
import workbook  # noqa: E402

SNAPSHOT_SCRIPTS = Path(vulnscan.SNAPSHOT_SCRIPT).parent
SNMP_USER = "User name: monitor\nEngine ID: 800000090300AABBCC000100\nstorage-type: nonvolatile active\n" \
            "Authentication Protocol: SHA\nPrivacy Protocol: AES128\nGroup-name: v3group\n"


class FakeConn:
    """network-snapshot's Netmiko connection, faked: records every command sent."""
    sent = []

    def __init__(self, **kw):
        pass

    def send_command(self, cmd, read_timeout=60):
        FakeConn.sent.append(cmd)
        return SNMP_USER if cmd == "show snmp user" else "% Invalid input detected at '^' marker.\n"

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    lab.pin_clock(monkeypatch)
    monkeypatch.setattr(vulnscan.advisories, "fetch", lambda *a, **k: {})


@pytest.fixture
def runner(monkeypatch):
    """network-snapshot's runner in-process (its own code, a fake connection). Returns its call log."""
    monkeypatch.setattr(sys, "path", sys.path + [str(SNAPSHOT_SCRIPTS)])
    import snapshot
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    FakeConn.sent = []
    calls = []

    def run(script, repo, asked_file, timeout=None):
        calls.append(json.loads(Path(asked_file).read_text(encoding="utf-8")))
        args = types.SimpleNamespace(repo=str(repo), inventory=None, workers=1, run_commands=str(asked_file))
        with contextlib.redirect_stdout(io.StringIO()):
            rep = snapshot.run_asked(args)
        return {"ok": True, "command": f"snapshot.py --repo {repo} --run-commands {asked_file}", "error": None,
                "report": rep}
    monkeypatch.setattr(missingoutput, "run_snapshot_commands", run)
    return calls


def network(tmp_path):
    """The lab network, reachable by network-snapshot (host, username), in a git repo, with the
    model's calls: rtr-02's SNMP call unconfirmed because 'show snmp user' was never saved."""
    repo, out = lab.network(tmp_path)
    (repo / "inventory.yaml").write_text(
        "defaults: {device_type: cisco_ios, username: ro}\ndevices:\n"
        "  - {name: rtr-01, site: lab, host: 192.0.2.1}\n  - {name: rtr-02, site: lab, host: 192.0.2.2}\n",
        encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    call = {**next(c for c in lab.recorded_calls() if (c["cve"], c["device"]) == (SNMP, "rtr-02")),
            "status": "unconfirmed", "commands": [], "lead": "not affected",
            "reasoning": "No community or group is configured, but SNMPv3 users are shown only by show snmp user."}
    lab.write_calls(out, [c for c in lab.recorded_calls() if (c["cve"], c["device"]) != (SNMP, "rtr-02")] + [call])
    return repo, out


def run(repo, out, monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--keep-snapshot", "--out", str(out),
                                      *argv])
    monkeypatch.setattr(sys, "stdin", None)
    assert vulnscan.main() == 0
    return json.loads(capsys.readouterr().out)


def settle(repo, out, monkeypatch, capsys, *argv, decide=None):
    """Run as the skill does: while the run waits for the model, the model writes (decide: its calls
    for the waiting matches; the fix options always) and runs the same command with --judged."""
    got = run(repo, out, monkeypatch, capsys, *argv)
    for _ in range(4):
        if got.get("status") != "judge":
            return got, argv
        doc = lab.load(got["model_calls"]["to_judge_file"])
        if decide and doc["to_judge"]:
            mine = json.loads((out / "calls" / "calls.json").read_text(encoding="utf-8"))
            new = [fake_model.call_for(e, doc["advisories"].get(e["advisory"]), decide) for e in doc["to_judge"]]
            keys = {(c["cve"], c["device"]) for c in new}
            lab.write_calls(out, [c for c in mine if (c["cve"], c["device"]) not in keys] + new)
        fake_model.fix_options(doc, out, lab.NOW.date())
        argv = tuple(a for a in argv if a != "--judged") + ("--judged",)
        got = run(repo, out, monkeypatch, capsys, *argv)
    raise AssertionError("the run kept waiting")


def html(out):
    return max((out / "reports").glob("*.html")).read_text(encoding="utf-8")


def report(out):
    return lab.load(out / "reports" / "last-report.json")


def asked_question(repo, out, monkeypatch, capsys):
    got, argv = settle(repo, out, monkeypatch, capsys)
    assert got["status"] == "question" and list(got)[0] == "status"
    assert got["answers"] == {"yes": "--run-missing", "no": "--skip-missing"}
    assert got["commands"] == [{"device": "rtr-01", "commands": ["show snmp user"], "cves": [SDWAN]},
                               {"device": "rtr-02", "commands": ["show snmp user"], "cves": [SNMP]}]
    assert "rtr-01: 'show snmp user'; rtr-02: 'show snmp user'" in got["question"] and got["question"].endswith("Answer yes or no.")
    rep = report(out)
    assert rep["model_calls"]["pass"].startswith("waiting for the user's answer")
    assert rep["missing_output"]["decision"] == "asked"
    return got, argv


# ---------- yes ----------
def test_yes_runs_exactly_the_listed_command_saves_it_with_the_snapshot_and_judges_the_call(
        tmp_path, monkeypatch, capsys, runner):
    lab.profile_without(monkeypatch, tmp_path, "show snmp user")
    repo, out = network(tmp_path)
    _, argv = asked_question(repo, out, monkeypatch, capsys)
    assert FakeConn.sent == [] and runner == []                 # nothing runs before the answer
    # yes: the same command with --run-missing. The new output changes the evidence: the call waits again
    got, argv = settle(repo, out, monkeypatch, capsys, *argv, "--run-missing", decide=fake_model.AFFECTED)
    assert runner == [{"devices": [{"device": "rtr-01", "commands": ["show snmp user"]},
                                   {"device": "rtr-02", "commands": ["show snmp user"]}]}]
    assert FakeConn.sent == ["show snmp user"] * 2              # only the asked command, once per device
    saved = repo / "lab" / "rtr-02" / "show-snmp-user.txt"
    assert saved.read_text(encoding="utf-8").startswith("User name: monitor")
    log = subprocess.run(["git", "-C", str(repo), "log", "--name-only", "--format=%s"], capture_output=True,
                         text=True).stdout
    assert "asked commands: 2 saved on 2 device(s)" in log and "lab/rtr-02/show-snmp-user.txt" in log
    # the waiting call was judged on the new output: affected, citing the saved line
    assert "status" not in got
    sec, x = lab.entry(report(out), SNMP, "rtr-02")
    assert sec == "findings" and x["model_call"] == {"state": "accepted"}
    assert any(c["file"] == "show-snmp-user.txt" for c in x["proof"]["checks"])
    # offered as a profile addition and as an issue, never applied or filed
    mo = report(out)["missing_output"]
    assert mo["decision"] == "ran" and mo["ran"]["saved"] == {
        d: [{"command": "show snmp user", "file": "show-snmp-user.txt"}] for d in ("rtr-01", "rtr-02")}
    offer = mo["offers"][0]
    assert offer["profile"]["apply"] == 'vulnscan.py profile --platform cisco_ios --add-command "show snmp user" --write'
    assert offer["issue"]["create"].startswith("gh issue create --repo GTalksTech/netops-skills --title ")
    body = Path(offer["issue"]["body_file"]).read_text(encoding="utf-8")
    assert "show snmp user" in body and SNMP in body and "rtr-02" not in body and "192.0.2" not in body
    assert "show snmp user" not in (vulnscan.coverage.PROFILES / "cisco_ios.yaml").read_text(encoding="utf-8")
    assert any("saved the output with the snapshot" in n for n in report(out)["notes"])
    page = html(out)
    assert "<h2>Missing output</h2>" in page and "rtr-02: saved &#x27;show snmp user&#x27;" in page
    assert "--add-command &quot;show snmp user&quot; --write" in page and "gh issue create" in page
    # a later interactive run has nothing to ask: the output is there
    again = run(repo, out, monkeypatch, capsys)
    assert "status" not in again and FakeConn.sent == ["show snmp user"] * 2


# ---------- no ----------
def test_no_runs_nothing_and_the_call_stays_unconfirmed_with_the_command_listed(tmp_path, monkeypatch, capsys, runner):
    repo, out = network(tmp_path)
    _, argv = asked_question(repo, out, monkeypatch, capsys)
    got = run(repo, out, monkeypatch, capsys, *argv, "--skip-missing")
    assert "status" not in got and runner == [] and FakeConn.sent == []
    rep = report(out)
    assert rep["model_calls"]["pass"] == "final" and rep["missing_output"]["decision"] == "declined"
    sec, x = lab.entry(rep, SNMP, "rtr-02")
    assert sec == "unconfirmed" and x["reason"]["code"] == "output missing"
    assert x["reason"]["commands"] == ["show snmp user"]
    row = next(r for r in workbook.cve_rows(rep, "unconfirmed") if (r["CVE or finding"], r["Device"]) == (SNMP, "rtr-02"))
    assert "Missing output (declined): asked: 'show snmp user'" in row["What closes it"]
    assert "The user said no: nothing ran" in html(out)
    assert "not run (the user said no): rtr-01: 'show snmp user'; rtr-02: 'show snmp user'; those calls stay unconfirmed" in rep["notes"]
    assert not (repo / "lab" / "rtr-02" / "show-snmp-user.txt").exists()
    # the no closed the question: a later yes runs nothing it did not show again
    run(repo, out, monkeypatch, capsys, *argv, "--run-missing")
    assert runner == [] and FakeConn.sent == []
    assert "--run-missing: no missing-output question was open, so nothing ran" in report(out)["notes"]


# ---------- a scheduled run ----------
def test_a_scheduled_run_never_asks_and_never_runs_them(tmp_path, monkeypatch, capsys, runner):
    repo, out = network(tmp_path)
    got = run(repo, out, monkeypatch, capsys, "--unattended")
    assert "status" not in got and runner == [] and FakeConn.sent == []
    assert got["missing_output"]["decision"] == "not run: unattended run"
    assert got["missing_output"]["commands"][0]["commands"] == ["show snmp user"]
    assert any(n.startswith("2 read-only command(s) would settle unconfirmed calls (rtr-01: 'show snmp user'; "
                            "rtr-02: 'show snmp user'): a "
                            "scheduled run never runs them") for n in got["notes"])
    assert not missingoutput.asked_path(out).exists()
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--out", str(out), "--unattended",
                                      "--run-missing"])
    with pytest.raises(SystemExit):
        vulnscan.main()
    assert runner == []


# ---------- refused commands ----------
@pytest.mark.parametrize("bad", ["show running-config | redirect flash:run.txt", "show tech-support | tee flash:t",
                                 "show running-config | append flash:x", "show logging | copy tftp://x",
                                 "copy running-config tftp:", "configure terminal", "show ip route > flash:r",
                                 "show clock; reload", "show version\nreload", "debug ip packet",
                                 "show ip protocols vrf {vrf}"])
def test_a_command_that_is_not_a_plain_read_is_refused_and_never_asked_or_run(bad):
    with pytest.raises(ValueError):
        missingoutput.runnable(bad)
    unconfirmed = [{"id": SNMP, "devices": [{"device": "rtr-02", "reason": {
        "code": "output missing", "commands": [bad, "sh snmp user | include Group"]}}]}]
    p = missingoutput.plan(unconfirmed, [{"name": "rtr-02", "device_type": "cisco_ios"}])
    assert p["devices"] == [{"device": "rtr-02", "platform": "cisco_ios", "commands": ["show snmp user"],
                             "cves": [SNMP]}]                       # the filter is applied to the saved file
    assert [r["command"] for r in p["refused"]] == [bad]
    assert bad not in missingoutput.question(p)["question"]


def test_the_yes_pass_checks_the_saved_commands_again_and_runs_only_plain_reads(tmp_path, monkeypatch, capsys,
                                                                                  runner):
    repo, out = network(tmp_path)
    _, argv = asked_question(repo, out, monkeypatch, capsys)
    path = missingoutput.asked_path(out)          # tampered with between the question and the answer
    doc = lab.load(path)
    doc["devices"][0]["commands"].insert(0, "copy running-config tftp://192.0.2.9/x")
    path.write_text(json.dumps(doc), encoding="utf-8")
    settle(repo, out, monkeypatch, capsys, *argv, "--run-missing", decide=fake_model.AFFECTED)
    assert [d["commands"] for d in runner[0]["devices"]] == [["show snmp user"]] * 2
    assert FakeConn.sent == ["show snmp user"] * 2
    mo = report(out)["missing_output"]
    assert [r["command"] for r in mo["ran"]["refused"]] == ["copy running-config tftp://192.0.2.9/x"]
    assert missingoutput.load_asked(out) is None  # the question is closed


def test_a_device_that_rejects_the_command_leaves_the_call_unconfirmed(tmp_path, monkeypatch, capsys, runner):
    repo, out = network(tmp_path)
    _, argv = asked_question(repo, out, monkeypatch, capsys)
    monkeypatch.setattr(FakeConn, "send_command",
                        lambda self, cmd, read_timeout=60: FakeConn.sent.append(cmd) or "% Authorization failed.\n")
    got, _ = settle(repo, out, monkeypatch, capsys, *argv, "--run-missing")
    assert "status" not in got and FakeConn.sent == ["show snmp user"] * 2
    rep = report(out)
    assert rep["missing_output"]["ran"]["rejected"] == {"rtr-01": ["show snmp user"], "rtr-02": ["show snmp user"]}
    assert rep["missing_output"]["offers"] == []
    assert lab.entry(rep, SNMP, "rtr-02")[1]["reason"]["code"] == "output missing"
    assert any(n.startswith("rtr-02 rejected 'show snmp user'") for n in rep["notes"])


def test_the_judge_pass_after_a_yes_keeps_the_offers_and_never_asks_again(tmp_path, monkeypatch, capsys, runner):
    lab.profile_without(monkeypatch, tmp_path, "show snmp user")
    repo, out = network(tmp_path)
    _, argv = asked_question(repo, out, monkeypatch, capsys)
    monkeypatch.setattr(FakeConn, "send_command",       # rtr-01 refuses it, rtr-02 answers
                        lambda self, cmd, read_timeout=60: FakeConn.sent.append(cmd) or (
                            SNMP_USER if len(FakeConn.sent) == 2 else "% Authorization failed.\n"))
    yes = run(repo, out, monkeypatch, capsys, *argv, "--run-missing")
    assert yes["status"] == "judge" and "how" in yes["model_calls"]      # judged afresh, with the how
    # the model runs the judge pass without the answer flag: the yes pass's run still shows, no new question
    got, _ = settle(repo, out, monkeypatch, capsys, "--judged", decide=fake_model.AFFECTED)
    assert "status" not in got and len(FakeConn.sent) == 2 and len(runner) == 1
    mo = report(out)["missing_output"]
    assert mo["decision"] == "ran" and mo["ran"]["rejected"] == {"rtr-01": ["show snmp user"]}
    assert [o["devices"] for o in mo["offers"]] == [["rtr-02"]]

def test_a_command_the_device_refused_in_the_last_snapshot_is_not_asked_for_again():
    unconfirmed = [{"id": SNMP, "devices": [{"device": d, "reason": {
        "code": "output missing", "commands": ["show snmp user"]}} for d in ("rtr-01", "rtr-02")]}]
    inv = [{"name": n, "device_type": "cisco_ios"} for n in ("rtr-01", "rtr-02")]
    p = missingoutput.plan(unconfirmed, inv, {"unsupported_commands": {"rtr-01": ["show snmp user"]}})
    assert [e["device"] for e in p["devices"]] == ["rtr-02"] and "rtr-01" not in missingoutput.question(p)["question"]
    assert [(e["device"], e["commands"]) for e in p["not_runnable"]] == [("rtr-01", ["show snmp user"])]
    assert "not allowed for the snapshot account" in p["not_runnable"][0]["why"]
