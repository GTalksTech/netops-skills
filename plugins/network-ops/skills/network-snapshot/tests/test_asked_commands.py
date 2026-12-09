"""--run-commands (issue #66): only the read commands another skill asked for, on inventory
devices, each checked read-only before anything connects and again before it is sent; the output is
saved in the device folder like a profile command's and committed. Offline: a fake Netmiko
connection and a test profile. Run: python -m pytest plugins (repo root)."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402

PROFILE = r"""
netmiko_device_type: cisco_ios
invalid_markers: ["% Invalid input"]
uptime: {cmd: show version, regex: 'uptime is (.+)'}
commands:
  - cmd: show running-config
mask:
  - pattern: '\b\d{1,2}:\d{2}:\d{2}\b'
    replace: '--:--:--'
"""


class FakeConn:
    sent = []
    outputs = {}

    def __init__(self, **kw):
        pass

    def send_command(self, cmd, read_timeout=60):
        FakeConn.sent.append(cmd)
        return FakeConn.outputs.get(cmd, f"output of {cmd} at 10:11:12\n")

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    plat = tmp_path / "platforms"
    plat.mkdir()
    (plat / "testos.yaml").write_text(PROFILE, encoding="utf-8")
    monkeypatch.setattr(snapshot, "PLATFORMS", plat)
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    FakeConn.sent = []
    FakeConn.outputs = {"show snmp user": "User name: monitor\nGroup-name: v3group\n",
                        "show vstack config": "% Invalid input detected at '^' marker.\n"}
    repo = tmp_path / "snap"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    (repo / "inventory.yaml").write_text(
        "devices:\n  - {name: r1, host: 10.0.0.1, site: hq, device_type: testos, username: ro}\n", encoding="utf-8")
    return types.SimpleNamespace(repo=repo, tmp=tmp_path)


def ask(lab, capsys, devices):
    path = lab.tmp / "asked.json"
    path.write_text(json.dumps({"devices": devices}), encoding="utf-8")
    args = types.SimpleNamespace(repo=str(lab.repo), inventory=None, workers=1, run_commands=str(path))
    rep = snapshot.run_asked(args)
    assert json.loads(capsys.readouterr().out) == rep
    return rep


def test_only_the_asked_commands_run_and_their_output_is_saved_and_committed(lab, capsys):
    rep = ask(lab, capsys, [{"device": "r1", "commands": ["show snmp user", "show  ip  ssh"]}])
    assert FakeConn.sent == ["show snmp user", "show ip ssh"]       # no uptime, no profile commands
    folder = lab.repo / "hq" / "r1"
    assert (folder / "show-snmp-user.txt").read_text(encoding="utf-8") == "User name: monitor\nGroup-name: v3group\n"
    assert (folder / "show-ip-ssh.txt").read_text(encoding="utf-8") == "output of show ip ssh at --:--:--\n"   # profile masks
    assert rep["saved"] == {"r1": [{"command": "show snmp user", "file": "show-snmp-user.txt"},
                                   {"command": "show ip ssh", "file": "show-ip-ssh.txt"}]}
    assert rep["commit"] and rep["refused"] == [] and rep["failures"] == []
    log = subprocess.run(["git", "-C", str(lab.repo), "show", "--name-only", "--format=%s", "HEAD"],
                         capture_output=True, text=True).stdout
    assert "asked commands: 2 saved on 1 device(s)" in log and "hq/r1/show-snmp-user.txt" in log
    assert "inventory.yaml" not in log                  # only the files it wrote are committed
    assert json.loads((lab.repo / ".snapshot" / snapshot.ASKED_REPORT).read_text(encoding="utf-8")) == rep
    assert not (lab.repo / ".snapshot" / "last-report.json").exists()     # the full snapshot's report is untouched


@pytest.mark.parametrize("bad", ["show running-config | redirect flash:run.txt", "show tech | tee flash:t.txt",
                                 "show running-config | append flash:x", "copy running-config tftp:",
                                 "configure terminal", "show version\nreload", "show ip route > bootflash:r",
                                 "show clock; reload", "show ip protocols vrf {vrf}", "sh run"])
def test_a_command_that_is_not_a_plain_read_is_refused_and_never_sent(lab, capsys, bad):
    rep = ask(lab, capsys, [{"device": "r1", "commands": [bad, "show snmp user"]}])
    assert FakeConn.sent == ["show snmp user"]
    assert [r["command"] for r in rep["refused"]] == [bad] and rep["refused"][0]["error"].startswith("refused")
    assert list(rep["saved"]["r1"][0].values()) == ["show snmp user", "show-snmp-user.txt"]


def test_a_device_outside_the_inventory_or_a_command_the_device_rejects_is_listed_not_saved(lab, capsys):
    rep = ask(lab, capsys, [{"device": "r9", "commands": ["show snmp user"]},
                            {"device": "r1", "commands": ["show vstack config"]}])
    assert rep["failures"] == [{"device": "r9", "error": "not a device in the inventory"}]
    assert rep["rejected"] == {"r1": ["show vstack config"]} and rep["saved"] == {} and rep["commit"] is None
    assert not (lab.repo / "hq" / "r1" / "show-vstack-config.txt").exists()


def test_the_runner_checks_each_command_again_right_before_it_is_sent(lab):
    prof = snapshot.load_profile("testos")
    with pytest.raises(ValueError):
        snapshot.collect_asked({"host": "h", "username": "ro"}, prof, "pw", ["show clock", "copy run start"])
    assert FakeConn.sent == ["show clock"]
