"""The lab check (issue #82): three snapshots of one device, then pass or fail, then a recording.
Seam: the SSH connection under the snapshot command. A fake Netmiko connection stands in for the
bench device, the real snapshot command runs, and the tests judge what the person sees: the exit
code, the printed result and the recording file. Offline. Run: py -m pytest (repo root)."""
import json
import re
import sys
import types
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lab_check  # noqa: E402

RECORDINGS = sorted((HERE / "recordings").glob("*.json"))

PROFILE = r"""
status: untested
netmiko_device_type: testos
invalid_markers: ["% Invalid input"]
uptime: {cmd: show version, regex: 'uptime is (.+)'}
commands:
  - cmd: show running-config
  - cmd: show version
  - cmd: show interfaces description
  - cmd: show neighbors
state_commands:
  - cmd: show arp
health_commands:
  - cmd: show logging
  - cmd: show environment
strip: ['uptime is']
mask:
  - {pattern: '\b\d{2}:\d{2}:\d{2}\b', replace: '--'}
"""
SECRET = "Bench-S3cret-77"
HASH = "$9$kX2bQ1aZ$Zx8.abcDEF"


class Switch:
    """The fake bench device. Its clock moves with every command it answers."""

    def __init__(self):
        self.ticks, self.description, self.logins, self.down = 0, "", 0, False
        self.replies = {}           # command -> text or a function(switch) giving it

    def answer(self, cmd):
        self.ticks += 1
        clock = f"10:{self.ticks // 60:02d}:{self.ticks % 60:02d}"
        if cmd in self.replies:
            reply = self.replies[cmd]
            return reply(self) if callable(reply) else reply
        return {
            "show version": f"TestOS 4.2.1\nsw1 uptime is {self.ticks} minutes\n",
            "show running-config": (f"hostname sw1\nenable secret 9 {HASH}\nsnmp-server community {SECRET} RO\n"
                                    "interface Et1\n" + (f" description {self.description}\n" if self.description else "")),
            "show interfaces description": f"Et1   up   {self.description}\n",
            "show neighbors": f"sw2  Et1  up for {clock}\n",
            "show arp": f"10.0.0.5  aabb.cc00.0100  age {self.ticks}\n",
            "show logging": f"{clock} cfg: snmp-server community {SECRET} RO\n{clock} poll by {SECRET}\n",
            "show environment": f"fan ok at {clock}\n",
        }[cmd]


@pytest.fixture
def bench(tmp_path, monkeypatch):
    switch = Switch()

    class Conn:
        def __init__(self, **kw):
            switch.logins += 1
            if switch.down:
                raise OSError("TCP connection to device failed.")

        def send_command(self, cmd, read_timeout=60):
            return switch.answer(cmd)

        def is_alive(self):
            return True

        def disconnect(self):
            pass

    platforms = tmp_path / "platforms"
    platforms.mkdir()
    (platforms / "testos.yaml").write_text(PROFILE, encoding="utf-8")
    monkeypatch.setattr(lab_check.snapshot, "PLATFORMS", platforms)
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=Conn))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    (tmp_path / "inventory.yaml").write_text(
        "defaults: {username: ro, device_type: testos}\n"
        "devices:\n  - {name: sw1, host: 192.0.2.1}\n  - {name: sw2, host: 192.0.2.2}\n", encoding="utf-8")
    return types.SimpleNamespace(path=tmp_path, switch=switch, profile=platforms / "testos.yaml",
                                 recording=tmp_path / "out" / "testos-4.2.1.json", asked=0)


@pytest.fixture
def check(bench, monkeypatch, capsys):
    """Run the command. change(switch) is what the person does at the prompt."""
    def describe(switch):
        switch.description = "LAB-CHECK"

    def go(*extra, change=describe):
        def prompt(_=""):
            bench.asked += 1
            change(bench.switch)
            return ""
        monkeypatch.setattr("builtins.input", prompt)
        code = lab_check.main(["--inventory", str(bench.path / "inventory.yaml"), "--device", "sw1",
                               "--image", "testos-vm", "--version", "4.2.1", "--expect", "LAB-CHECK",
                               "--was", "Et1", "--wait", "0", "--out", str(bench.path / "out"), *extra])
        return code, capsys.readouterr().out
    return go


def limits(bench, text):
    path = bench.path / "limits.yaml"
    path.write_text(text, encoding="utf-8")
    return "--limits", str(path)


def replayed(path):
    return lab_check.replay(json.loads(Path(path).read_text(encoding="utf-8")))


def test_a_good_platform_passes_all_three_passes_and_leaves_a_recording_that_replays(bench, check):
    code, out = check()
    assert code == 0 and "PASS" in out
    assert bench.switch.logins == 3 and bench.asked == 1        # three snapshots of sw1 only
    rec = json.loads(bench.recording.read_text(encoding="utf-8"))
    assert (rec["platform"], rec["image"], rec["version"]) == ("testos", "testos-vm", "4.2.1")
    assert re.fullmatch(r"\d{4}-\d\d-\d\d", rec["date"]) and rec["limits"] == {}
    assert [p["pass"] for p in rec["passes"]] == ["baseline", "repeat", "change"]
    assert replayed(bench.recording) == []
    assert bench.switch.logins == 3                             # the replay reached no device


def test_an_unexplained_rejected_command_fails_and_is_shown(bench, check):
    bench.switch.replies["show environment"] = "show environment\n      ^\n% Invalid input detected.\n"
    code, out = check()
    assert code == 1 and "FAIL" in out
    assert "show environment" in out and "% Invalid input detected." in out
    assert bench.asked == 0                                     # no point changing the device
    assert not bench.recording.exists()


def test_a_rejected_command_listed_as_a_limit_passes_and_is_recorded_with_its_reason(bench, check):
    bench.switch.replies["show environment"] = "% Invalid input detected.\n"
    code, out = check(*limits(bench, "show environment: no fans on a VM\nshow arp: not needed\n"))
    assert code == 0
    assert json.loads(bench.recording.read_text(encoding="utf-8"))["limits"] == {"show environment": "no fans on a VM"}
    assert "show arp" in out                                    # listed, but the device accepts it
    assert replayed(bench.recording) == []


def test_a_false_change_fails_and_names_the_command_and_the_line(bench, check):
    bench.switch.replies["show neighbors"] = lambda s: f"sw2  Et9  packets {s.ticks}\n"
    code, out = check()
    assert code == 1 and "show neighbors" in out and re.search(r"\+ ?sw2  Et9  packets \d+", out)
    assert bench.asked == 0 and not bench.recording.exists()


@pytest.mark.parametrize("how", ["nothing changed", "the profile hides it"])
def test_a_missed_change_fails(bench, check, how):
    if how == "nothing changed":
        code, out = check(change=lambda s: None)
    else:
        bench.profile.write_text(PROFILE.replace("strip: [", "strip: ['description ', '^Et1', "), encoding="utf-8")
        code, out = check()
    assert code == 1 and "LAB-CHECK" in out
    assert not bench.recording.exists()


def test_a_change_the_config_does_not_show_is_a_missed_change(bench, check):
    bench.profile.write_text(PROFILE.replace("strip: [", "strip: ['^ description ', "), encoding="utf-8")
    code, out = check()
    assert code == 1 and "show running-config" in out


def test_anything_besides_the_deliberate_change_fails(bench, check):
    def two_changes(switch):
        switch.description = "LAB-CHECK"
        switch.replies["show neighbors"] = "sw3  Et7\n"
    code, out = check(change=two_changes)
    assert code == 1 and "show neighbors" in out and "sw3  Et7" in out
    assert not bench.recording.exists()


def test_an_unreachable_device_fails_without_going_on(bench, check):
    bench.switch.down = True
    code, out = check()
    assert code == 1 and "TCP connection to device failed." in out
    assert bench.switch.logins == 1 and bench.asked == 0


def test_a_command_that_errors_fails(bench, check):
    def boom(_):
        raise OSError("Pattern not detected")
    bench.switch.replies["show logging"] = boom
    code, out = check()
    assert code == 1 and "show logging" in out and "Pattern not detected" in out


def test_a_planted_secret_never_reaches_the_recording_or_the_screen(bench, check):
    code, out = check("--hide", "aabb.cc00.0100")
    text = bench.recording.read_text(encoding="utf-8")
    assert code == 0
    for planted in (SECRET, HASH, "aabb.cc00.0100"):            # in the config, a log line, an ARP row
        assert planted not in text and planted not in out
    assert "poll by <hidden>" in text                           # a line with no secret keyword on it


def test_a_secret_in_a_failing_commands_output_is_not_printed(bench, check):
    bench.switch.replies["show environment"] = f"% Invalid input near {SECRET}\n"
    code, out = check()
    assert code == 1 and "% Invalid input near <hidden>" in out and SECRET not in out


def test_a_secret_in_committed_output_fails(bench, check):
    bench.switch.replies["show neighbors"] = f"sw2 polls with {SECRET}\n"
    code, out = check()
    assert code == 1 and "show neighbors" in out and "secret" in out and SECRET not in out
    assert not bench.recording.exists()


def test_a_recording_keeps_clocks_and_timers_so_a_replay_still_proves_they_are_cleaned(bench, check):
    check()
    text = bench.recording.read_text(encoding="utf-8")
    assert re.search(r"up for 10:\d\d:\d\d", text) and re.search(r"uptime is \d+ minutes", text)
    bench.profile.write_text(PROFILE.replace("replace: '--'", "replace: '\\g<0>'"), encoding="utf-8")
    assert any(p["command"] == "show neighbors" for p in replayed(bench.recording))


def test_a_replay_fails_on_a_command_the_recording_does_not_hold(bench, check):
    check()
    bench.profile.write_text(PROFILE.replace("show arp", "show arp all"), encoding="utf-8")
    problems = replayed(bench.recording)
    assert [p["command"] for p in problems] == ["show arp all"] and "not in the recording" in problems[0]["lines"][0]


# ---------- found in review: ways a bad platform could have passed ----------

def test_a_rejected_vrf_or_privilege_command_fails(bench, check):
    """The snapshot report does not list these two, and a rejected VRF list skips every per-VRF command."""
    bench.profile.write_text(PROFILE + "privilege: {cmd: show privilege, regex: 'level is (\\d+)'}\n", encoding="utf-8")
    bench.switch.replies["show privilege"] = "% Invalid input detected.\n"
    code, out = check()
    assert code == 1 and "show privilege" in out


def test_a_rejection_the_profile_does_not_know_fails(bench, check):
    bench.switch.replies["show neighbors"] = "error: permission denied\n"
    code, out = check()
    assert code == 1 and "show neighbors" in out and "invalid_markers" in out


def test_commands_that_answered_nothing_are_named_on_a_pass(bench, check):
    bench.switch.replies["show arp"] = "\n"
    code, out = check()
    assert code == 0 and re.search(r"no output.*show arp", out)


def test_a_new_line_that_only_names_the_interface_is_not_the_deliberate_change(bench, check):
    def two_changes(switch):
        switch.description = "LAB-CHECK"
        switch.replies["show neighbors"] = "ROGUE  Et1  native vlan 666\n"
    code, out = check(change=two_changes)
    assert code == 1 and "ROGUE  Et1" in out


def test_a_change_the_profile_hides_in_one_table_is_a_missed_change(bench, check):
    bench.profile.write_text(PROFILE.replace("strip: [", "strip: ['^Et1', "), encoding="utf-8")
    code, out = check()
    assert code == 1 and "show interfaces description" in out


def test_an_empty_expected_text_is_refused(check):
    with pytest.raises(SystemExit):
        check("--expect", " ")


def test_a_secret_in_an_error_message_is_not_printed(bench, check):
    def boom(_):
        raise OSError(f"Pattern not detected after {SECRET}")
    bench.switch.replies["show logging"] = boom
    code, out = check()
    assert code == 1 and "Pattern not detected" in out and SECRET not in out


def test_no_output_is_shown_when_the_config_could_not_be_read(bench, check):
    """Without the config the check can't know which values are secret."""
    def boom(_):
        raise OSError("Pattern not detected")
    bench.switch.replies["show running-config"] = boom
    bench.switch.replies["show environment"] = f"% Invalid input\npoll by {SECRET}\n"
    code, out = check()
    assert code == 1 and "show running-config" in out and SECRET not in out


def add_to_config(switch, line):
    normal = switch.answer
    switch.answer = lambda cmd: normal(cmd) + (line + "\n" if cmd == "show running-config" else "")


def test_a_short_secret_is_hidden_and_caught(bench, check):
    add_to_config(bench.switch, "snmp-server community n0c RO")
    bench.switch.replies["show logging"] = "poll by n0c ok\n"
    code, _ = check()
    assert code == 0 and "poll by <hidden> ok" in bench.recording.read_text(encoding="utf-8")
    bench.switch.description = ""
    bench.switch.replies["show neighbors"] = "sw2 polls with n0c\n"
    code, out = check()
    assert code == 1 and "show neighbors" in out


def test_stars_the_device_prints_for_a_secret_are_not_a_secret_value(bench, check):
    """Check Point prints 'secret *****': every row of stars elsewhere was hidden in the recording."""
    add_to_config(bench.switch, "radius-server key *****")
    bench.switch.replies["show logging"] = "********* poll ok *********\n"
    code, _ = check()
    assert code == 0 and "********* poll ok *********" in bench.recording.read_text(encoding="utf-8")


def test_a_password_that_equals_its_user_name_fails(bench, check):
    """Redaction hides the password word and leaves the same word as the user name."""
    add_to_config(bench.switch, "username netops1 password 0 netops1")
    code, out = check()
    assert code == 1 and "show running-config" in out and "netops1" not in out


def test_a_secret_form_redaction_does_not_know_fails_when_it_was_planted(bench, check):
    add_to_config(bench.switch, "tunnel psk Sup3rPsk99")
    planted = bench.path / "planted.txt"
    planted.write_text("Sup3rPsk99\n", encoding="utf-8")
    code, out = check("--planted", str(planted))
    assert code == 1 and "show running-config" in out and "Sup3rPsk99" not in out
    assert not bench.recording.exists()


def test_the_version_must_be_the_one_the_device_reports(bench, check):
    for wrong in ("9.9.9", "4.2"):                              # another version, and only part of this one
        code, out = check("--version", wrong)
        assert code == 1 and f"version {wrong}" in out


@pytest.mark.parametrize("path", RECORDINGS, ids=[p.stem for p in RECORDINGS])
def test_every_recording_replays_green(path):
    assert replayed(path) == []


@pytest.mark.parametrize("path", RECORDINGS, ids=[p.stem for p in RECORDINGS])
def test_no_recording_holds_a_secret_value(path):
    """Judged by patterns written here, not by the redaction the recorder used."""
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"\$(1|5|6|8|9|14|2[aby])\$", text)                            # one-way hashes
    assert not re.search(r"(secret|password)\s+\d+\s+(?!(\d+\s+)?<hidden>)\S", text)    # typed secrets; EOS: 'secret ID 7 X'
    assert not re.search(r"snmp-server community (?!<hidden>)\S", text)
    assert "PRIVATE KEY" not in text
    assert "already_scrambled_" not in text and "grub.pbkdf2" not in text               # Check Point


def test_the_ios_xe_recording_is_there():
    assert any(p.stem.startswith("cisco_ios-") for p in RECORDINGS)
