# Tests for asking before running a missing read-only command (issue #114): the exact commands per
# device are shown first; on yes network-snapshot's own runner runs only those and the first pass
# comes again; on no nothing runs and the audit finishes; a refusal is listed with its fix.
# Seam: the skill's own command (pqc_lab.command), with network-snapshot's runner (snapshot.run_asked)
# in-process over a fake Netmiko connection. Offline; the clock is pinned. The device output here is
# hand-written, not read from a device.
import contextlib
import io
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

import pqc_lab as lab
from pqc_lab import HW, LAB

import missingcommands  # noqa: E402  (on the path through pqc_lab)

SNAPSHOT_SCRIPTS = missingcommands.SNAPSHOT_SCRIPT.parent
SESSIONS = "show ssh"
MADE_UP = "Made-up session line: Kex mlkem768x25519-sha256"
NO_SUCH = "% Invalid input detected at '^' marker.\n"


class FakeConn:
    """network-snapshot's Netmiko connection, faked: records each command and the device it went to."""
    sent, answers, down = [], {}, ()

    def __init__(self, **kw):
        self.host = kw["host"]
        if self.host in FakeConn.down:
            raise OSError("TCP connection to device failed.")

    def send_command(self, cmd, read_timeout=60):
        FakeConn.sent.append((self.host, cmd))
        return FakeConn.answers.get(cmd, NO_SUCH)

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def net(tmp_path, monkeypatch, capsys):
    """Two Cisco devices with no saved 'show ssh', and the skill's command on them."""
    lab.serve(monkeypatch)
    monkeypatch.setattr(sys, "path", sys.path + [str(SNAPSHOT_SCRIPTS)])
    import snapshot
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    FakeConn.sent, FakeConn.answers, FakeConn.down = [], {SESSIONS: MADE_UP + "\n"}, ()
    started = []

    def run(script, repo, asked_file, timeout=None):
        assert Path(script).is_file()
        started.append(json.loads(Path(asked_file).read_text(encoding="utf-8"))["devices"])
        args = types.SimpleNamespace(repo=str(repo), inventory=None, workers=1, run_commands=str(asked_file))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return {"ok": True, "command": "snapshot.py", "error": None, "report": snapshot.run_asked(args)}
    monkeypatch.setattr(missingcommands.askedcommands, "run", run)

    repo = lab.network(tmp_path, {HW: lab.hardware("26.1.1")}, only=(LAB,))
    (repo / "inventory.yaml").write_text(
        "defaults: {device_type: cisco_ios, username: ro}\ndevices:\n"
        f"  - {{name: {LAB}, site: hq, host: 192.0.2.1}}\n  - {{name: {HW}, site: branch1, host: 192.0.2.2}}\n",
        encoding="utf-8")
    last = repo / ".snapshot" / "last-report.json"
    last.write_text(json.dumps({**json.loads(last.read_text(encoding="utf-8")), "privilege": {LAB: 5, HW: 15}}),
                    encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    base = ["--repo", repo, "--folder", tmp_path / "pqc"]
    return types.SimpleNamespace(repo=repo, last=last, started=started, folder=tmp_path / "pqc",
                                 run=lambda *argv: lab.command(monkeypatch, capsys, *base, *argv))


def open_answer(device, *commands):
    return {"device": device, "use": "ssh", "answer": "unconfirmed", "reasoning": "No saved output shows a session.",
            "settled_by": "The output of show ssh.", "commands": list(commands)}


def write(net, *findings):
    """The model's findings file. Uses the test says nothing about are unconfirmed."""
    _, first, _ = net.run()
    save(net, first, *findings)


def save(net, first, *findings):
    done = {(f["device"], f["use"]) for f in findings}
    rest = [{"device": d["name"], "use": a["use"], "answer": "unconfirmed", "reasoning": "Not part of this test.",
             "settled_by": "Nothing here."}
            for d in first["devices"] for a in d["answer_for"] if (d["name"], a["use"]) not in done]
    rel = [{"device": HW, "first_release": "nothing found", "pages_checked": [lab.NOTES]}]
    Path(first["findings_file"]).write_text(json.dumps({"model_releases": rel, "findings": [*findings, *rest]}),
                                            encoding="utf-8")


def asked(net, *findings):
    write(net, *(findings or (open_answer(LAB, SESSIONS), open_answer(HW, SESSIONS))))
    code, got, err = net.run("--judged")
    assert code == 0 and got["status"] == "question", got
    return got


def ssh_status(got, device):
    return next(f["status"] for f in got["findings"] if (f["device"], f["use"]) == (device, "ssh"))


def report_json(got):
    return json.loads(Path(got["report"]["json"]).read_text(encoding="utf-8"))


# ---------- the question ----------
def test_the_exact_commands_and_devices_are_shown_before_anything_runs(net):
    got = asked(net)
    assert got["answers"] == {"yes": "--run-missing", "no": "--skip-missing"}
    assert got["commands"] == [{"device": HW, "commands": [SESSIONS], "uses": ["ssh"]},
                               {"device": LAB, "commands": [SESSIONS], "uses": ["ssh"]}]
    assert f"{HW}: 'show ssh'; {LAB}: 'show ssh'" in got["question"]
    assert net.started == [] and FakeConn.sent == [] and not (net.folder / "reports").exists()


# ---------- yes ----------
def test_yes_runs_only_those_commands_and_the_new_output_is_judged_and_quoted(net):
    asked(net)
    code, got, _ = net.run("--judged", "--run-missing")
    assert code == 0 and got["status"] == "judge"
    assert sorted(FakeConn.sent) == [("192.0.2.1", SESSIONS), ("192.0.2.2", SESSIONS)]
    d = next(d for d in got["devices"] if d["name"] == LAB)
    assert d["asked_output"] == [{"command": SESSIONS, "file": "show-ssh.txt", "uses": ["ssh"]}]
    assert (net.repo / "hq" / LAB / "show-ssh.txt").read_text(encoding="utf-8") == MADE_UP + "\n"
    assert got["snapshot"]["age_hours"] == 72               # the rest of the output is as old as it was
    # the old answers can't go through: the output is there now, so it has to be read
    code, again, _ = net.run("--judged")
    assert code == 1 and "already saved in show-ssh.txt" in lab.reasons(again, LAB, "ssh")
    quoted = lab.ssh(evidence=[{"file": "show-ssh.txt", "text": MADE_UP}])
    save(net, got, quoted, {k: v for k, v in open_answer(HW).items() if k != "commands"})
    code, done, _ = net.run("--judged")
    assert code == 0 and done["status"] == "done" and ssh_status(done, LAB) == "Not supported here"
    assert [r["device"] for r in done["missing_output"]["ran"]] == [HW, LAB]
    assert len(FakeConn.sent) == 2
    _, new, _ = net.run()                                   # a new audit still offers the saved output
    assert all([o["file"] for o in d["asked_output"]] == ["show-ssh.txt"] for d in new["devices"])


def test_yes_reaches_only_devices_in_this_run_and_only_once(net):
    asked(net)
    code, got, _ = net.run("--device", LAB, "--run-missing")
    assert got["status"] == "judge" and FakeConn.sent == [("192.0.2.1", SESSIONS)]
    code, got, _ = net.run("--run-missing")                 # the question is closed
    assert len(FakeConn.sent) == 1 and "nothing ran" in " ".join(got["notes"])


# ---------- no ----------
def test_no_runs_nothing_and_the_audit_finishes_with_the_items_unconfirmed(net):
    asked(net)
    code, got, _ = net.run("--judged", "--skip-missing")
    assert code == 0 and got["status"] == "done" and ssh_status(got, LAB) == "Unconfirmed"
    assert net.started == [] and FakeConn.sent == []
    want = [{"device": n, "command": SESSIONS, "uses": ["ssh"]} for n in (HW, LAB)]
    assert got["missing_output"] == {"ran": [], "declined": want, "refused": [], "not_run": []}
    assert report_json(got)["missing_output"] == got["missing_output"]
    # not asked again in this audit, and a late yes runs nothing
    assert net.run("--judged")[1]["status"] == "done"
    assert net.run("--judged", "--run-missing")[1]["status"] == "done" and FakeConn.sent == []
    # a new audit may ask again
    net.run()
    assert net.run("--judged")[1]["status"] == "question"


def test_a_no_in_an_unfinished_audit_survives_a_new_first_pass(net):
    asked(net)
    doc = json.loads((net.folder / "findings.json").read_text(encoding="utf-8"))
    (net.folder / "findings.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
    assert net.run("--judged", "--skip-missing")[1]["status"] == "rejected"
    net.run()
    (net.folder / "findings.json").write_text(json.dumps(doc), encoding="utf-8")
    assert net.run("--judged")[1]["status"] == "done" and FakeConn.sent == []


def test_a_new_snapshot_starts_a_new_audit(net):
    asked(net)
    net.run("--judged", "--skip-missing")
    net.last.write_text(json.dumps({"taken": "2026-12-22 09:00", "devices_ok": [LAB, HW]}), encoding="utf-8")
    assert net.run("--judged")[1]["status"] == "question"


# ---------- refused, and not reached ----------
def test_a_refused_command_is_listed_with_the_permission_that_fixes_it(net):
    FakeConn.answers = {}
    asked(net)
    code, got, _ = net.run("--judged", "--run-missing")
    assert code == 0 and got["status"] == "done"            # nothing new to read: straight to the report
    assert ssh_status(got, LAB) == "Unconfirmed" and got["missing_output"]["not_run"] == []
    refused = {r["device"]: r for r in got["missing_output"]["refused"]}
    assert refused[LAB]["command"] == SESSIONS
    assert refused[LAB]["permission"].startswith("privilege exec level 5 show ssh ")
    assert "most likely does not have it" in refused[HW]["why"] and "TACACS+" in refused[HW]["permission"]
    assert report_json(got)["missing_output"]["refused"] == got["missing_output"]["refused"]
    assert net.run("--judged")[1]["status"] == "done" and len(FakeConn.sent) == 2       # not asked again


def test_a_device_that_cannot_be_reached_is_not_called_a_refusal(net):
    FakeConn.down = ("192.0.2.2",)
    asked(net)
    code, got, _ = net.run("--judged", "--run-missing")
    assert got["status"] == "judge" and got["missing_output"]["refused"] == []
    row, = got["missing_output"]["not_run"]
    assert row["device"] == HW and "TCP connection to device failed" in row["why"] and "permission" not in row


def test_a_command_that_times_out_is_not_run_with_its_reason(net, monkeypatch):
    def slow(self, cmd, read_timeout=60):
        raise TimeoutError("Pattern not detected in output.")
    monkeypatch.setattr(FakeConn, "send_command", slow)
    asked(net)
    _, got, _ = net.run("--judged", "--run-missing")
    assert got["status"] == "done" and got["missing_output"]["refused"] == []
    assert {r["why"] for r in got["missing_output"]["not_run"]} == {"Pattern not detected in output."}


def test_network_snapshot_that_stops_leaves_every_command_not_run(net, monkeypatch):
    monkeypatch.setattr(missingcommands.askedcommands, "run", lambda *a, **k: {
        "ok": False, "command": "snapshot.py", "error": "network-snapshot stopped: no inventory", "report": None})
    asked(net)
    code, got, _ = net.run("--judged", "--run-missing")
    assert code == 0 and got["status"] == "done"
    assert {r["why"] for r in got["missing_output"]["not_run"]} == {"network-snapshot stopped: no inventory"}


@pytest.mark.parametrize("command, permission", [
    ("get vpn ipsec tunnel summary", "set cli-get enable, and set vpngrp read"),
    ("show full-configuration system global", "set cli-show enable, and set sysgrp read"),
])
def test_a_fortigate_refusal_names_the_admin_profile_permission(net, monkeypatch, command, permission):
    # a stand-in FortiGate platform file, so this test does not depend on the real one
    platforms = {"fortinet": {"name": "FortiGate", "notes": "x.md", "vendor_domains": ["fortinet.com"],
                              "uses": {"ssh": {"commands": ["show"], "live_commands": []}}}}
    monkeypatch.setattr(lab.readiness.catalog, "load_platforms", lambda: platforms)
    import snapshot
    monkeypatch.setattr(snapshot, "connect", lambda prof, params: FakeConn(**params))
    monkeypatch.setattr(FakeConn, "send_command", lambda self, cmd, read_timeout=60: "Permission denied\n")
    (net.repo / "inventory.yaml").write_text(
        "devices:\n  - {name: fw-01, site: hq, host: 192.0.2.3, device_type: fortinet, username: ro}\n", encoding="utf-8")
    asked(net, open_answer("fw-01", command))
    _, got, _ = net.run("--judged", "--run-missing")
    row, = got["missing_output"]["refused"]
    assert row["command"] == command and row["permission"].endswith(permission)


# ---------- only plain reads ----------
@pytest.mark.parametrize("bad", [
    "configure terminal", "diagnose vpn tunnel list", "execute ping 192.0.2.1", "copy running-config tftp:", "",
    "show version; reload", "show version\nreload", "show version\r\nreload", "show ip route > flash:r",
    "show running-config | redirect flash:x", "show ip ssh | tee flash:x", "show vrf {vrf}", "show ip ssh `x`", 7,
    # would be saved with a key or an unhidden secret in it
    "show key chain", "show crypto isakmp key", "sh cry isa key", "get vpn ipsec tunnel name hq",
    "get vpn ipsec tun details", "show run", "show tech-support", "show derived-config",
])
def test_anything_but_a_plain_read_is_rejected_before_network_snapshot_is_called(net, bad):
    write(net, open_answer(LAB, SESSIONS, bad))
    code, got, _ = net.run("--judged")
    assert code == 1 and "refused" in lab.reasons(got, LAB, "ssh")
    assert net.run("--judged", "--run-missing")[0] == 1 and net.started == [] and FakeConn.sent == []


def test_commands_that_are_not_a_list_are_rejected(net):
    write(net, {**open_answer(LAB), "commands": SESSIONS})
    code, got, _ = net.run("--judged")
    assert code == 1 and "must be a list" in lab.reasons(got, LAB, "ssh")


def test_a_read_filter_is_left_off_and_the_same_command_is_asked_once(net):
    got = asked(net, open_answer(LAB, "sh  ssh | include Kex", SESSIONS, "show running-config all"))
    assert got["commands"] == [{"device": LAB, "commands": [SESSIONS, "show running-config all"], "uses": ["ssh"]}]


def test_a_command_changed_after_the_question_is_checked_again_and_never_sent(net):
    asked(net)
    path = net.folder / "asked-commands.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["open"][0]["command"] = "copy running-config tftp://192.0.2.9/x"
    doc["open"].append({"device": "not-in-the-inventory", "command": SESSIONS, "uses": ["ssh"]})
    path.write_text(json.dumps(doc), encoding="utf-8")
    _, got, _ = net.run("--judged", "--run-missing")
    assert FakeConn.sent == [("192.0.2.1", SESSIONS)]
    row, = got["missing_output"]["refused"]
    assert row["command"].startswith("copy") and "never sent" in row["why"]
