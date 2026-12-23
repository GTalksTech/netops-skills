"""snapshot.py gets its passwords from the shared credential lookup (lib/credentials).
Offline: a fake Netmiko connection records the password it was given."""
import json
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402

SECRET = "s3cr3t-Pa55"


class FakeConn:
    logins = []

    def __init__(self, **kw):
        FakeConn.logins.append((kw["username"], kw["password"]))

    def send_command(self, cmd, read_timeout=60):
        return "R1 uptime is 2 weeks, 3 days\n" if cmd == "show version" else f"output of {cmd}\n"

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    FakeConn.logins = []
    saved = {}
    monkeypatch.setattr(snapshot.credentials.keyring, "get_password", lambda s, u: saved.get((s, u)))
    monkeypatch.delenv("NETOPS_SECRET_RO", raising=False)
    (tmp_path / "inventory.yaml").write_text(
        "devices:\n  - {name: r1, host: 10.0.0.1, site: hq, device_type: cisco_ios, username: ro}\n")
    args = types.SimpleNamespace(repo=str(tmp_path), inventory=None, site=None, device=None,
                                 workers=1, health=False)
    return types.SimpleNamespace(path=tmp_path, store=saved, args=args)


def run(lab, capsys):
    snapshot.run(lab.args)
    out = capsys.readouterr().out
    return json.loads(out), out


def test_password_already_in_the_os_store_still_works(lab, capsys):
    # stored earlier with `snapshot.py --set-credential ro`: same service, same name
    lab.store[("netops-skills", "ro")] = SECRET
    report, _ = run(lab, capsys)
    assert report["devices_ok"] == ["r1"]
    assert FakeConn.logins == [("ro", SECRET)]


def test_password_from_an_environment_variable(lab, monkeypatch, capsys):
    monkeypatch.setenv("NETOPS_SECRET_RO", SECRET)
    report, _ = run(lab, capsys)
    assert report["devices_ok"] == ["r1"] and FakeConn.logins == [("ro", SECRET)]


def test_password_from_the_inventory_command(lab, capsys):
    exe = Path(sys.executable).as_posix()
    (lab.path / "inventory.yaml").write_text(
        f"credentials:\n  command: [\"{exe}\", \"-c\", \"print('{SECRET}')\"]\n"
        "devices:\n  - {name: r1, host: 10.0.0.1, site: hq, device_type: cisco_ios, username: ro}\n")
    report, _ = run(lab, capsys)
    assert report["devices_ok"] == ["r1"] and FakeConn.logins == [("ro", SECRET)]


def stopped(lab, capsys, monkeypatch, *argv):
    """The error the real command stops with: exit 3, nothing on stdout, no prompt, no login."""
    monkeypatch.setattr(sys, "argv", ["snapshot.py", "--repo", str(lab.path), *argv])
    monkeypatch.setattr(sys, "stdin", None)
    with pytest.raises(SystemExit) as e:
        snapshot.main()
    cap = capsys.readouterr()
    assert e.value.code == 3 and cap.out == "" and FakeConn.logins == []
    return json.loads(cap.err.splitlines()[-1])


R2 = "  - {name: r2, host: 10.0.0.2, site: hq, device_type: cisco_ios, username: other}\n"


def add(lab, text):
    with open(lab.path / "inventory.yaml", "a", encoding="utf-8") as f:
        f.write(text)


def test_no_usable_password_stops_and_names_the_setup_skill(lab, capsys, monkeypatch):
    add(lab, R2)
    monkeypatch.delenv("NETOPS_SECRET_OTHER", raising=False)
    err = stopped(lab, capsys, monkeypatch)
    assert (err["error"], err["skill"], err["names"]) == ("no_password", "network-snapshot", ["ro", "other"])
    assert "read-only login" in err["message"] and "/network-ops:network-setup" in err["message"]
    why = err["failures"][0]["error"]         # the methods tried are still there
    assert "NETOPS_SECRET_RO" in why and "--set-credential ro" in why
    assert [p.name for p in lab.path.iterdir()] == ["inventory.yaml"]       # nothing was started
    assert stopped(lab, capsys, monkeypatch, "--health")["skill"] == "network-health-check"


def test_one_missing_password_of_two_is_that_device_s_failure(lab, capsys, monkeypatch):
    add(lab, R2)
    monkeypatch.delenv("NETOPS_SECRET_OTHER", raising=False)
    lab.store[("netops-skills", "ro")] = SECRET
    report, _ = run(lab, capsys)
    assert report["devices_ok"] == ["r1"] and [f["device"] for f in report["failures"]] == ["r2"]
    # aimed at the device with no password, nothing can be read
    assert stopped_after_login(lab, capsys, monkeypatch, "--device", "r2")["names"] == ["other"]


def stopped_after_login(lab, *args):
    FakeConn.logins = []
    return stopped(lab, *args)


@pytest.mark.parametrize("text", [None, "", "devices: []\n"])
def test_no_inventory_stops_and_names_the_setup_skill(lab, capsys, monkeypatch, text):
    inv = lab.path / "inventory.yaml"
    inv.unlink() if text is None else inv.write_text(text, encoding="utf-8")
    err = stopped(lab, capsys, monkeypatch)
    assert (err["error"], err["inventory"], err["found"]) == ("no_inventory", str(inv), text is not None)
    assert "/network-ops:network-setup" in err["message"]


def test_a_mistyped_inventory_path_is_not_a_setup_gap(lab, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["snapshot.py", "--repo", str(lab.path), "--inventory", str(lab.path / "nope")])
    with pytest.raises(SystemExit) as e:
        snapshot.main()
    assert "no inventory at" in e.value.code


def test_asked_commands_stop_the_same_way(lab, capsys, monkeypatch):
    asked = lab.path / "asked.json"
    asked.write_text(json.dumps({"devices": [{"device": "r1", "commands": ["show clock"]}]}), encoding="utf-8")
    assert stopped(lab, capsys, monkeypatch, "--run-commands", str(asked))["error"] == "no_password"


def test_secret_never_reaches_the_report(lab, capsys):
    lab.store[("netops-skills", "ro")] = SECRET
    _, out = run(lab, capsys)
    assert SECRET not in out
    assert SECRET not in (lab.path / ".snapshot" / "last-report.json").read_text()
    assert not any(SECRET in p.read_text(errors="ignore")
                   for p in lab.path.rglob("*") if p.is_file() and ".git" not in p.parts)
