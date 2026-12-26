"""prereq: what a skill says when something it needs is missing. Each skill's own command is tested in
that skill's tests; here, every skill with its packages missing, and every message.
Run: py -m pytest (repo root)."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

LIB = Path(__file__).resolve().parents[1]
SKILLS = LIB.parent / "skills"
sys.path.insert(0, str(LIB))
import prereq  # noqa: E402

COMMANDS = [
    ("network-snapshot", "network-snapshot/scripts/snapshot.py", [], ["netmiko", "keyring", "pyyaml"]),
    ("network-health-check", "network-snapshot/scripts/snapshot.py", ["--health"], ["netmiko", "keyring", "pyyaml"]),
    ("network-push", "network-push/scripts/push.py", ["preview", "sw1"], ["netmiko", "keyring", "pyyaml"]),
    ("network-diagram", "network-diagram/scripts/diagram.py", ["run"], ["pyyaml"]),
    ("network-vuln-scan", "network-vuln-scan/scripts/vulnscan.py", ["run", "--unattended"], ["pyyaml"]),
    ("network-pqc-readiness", "network-pqc-readiness/scripts/readiness.py", ["run"], ["pyyaml"]),
    *(("network-setup", f"network-setup/scripts/{name}.py", [], ["netmiko", "keyring", "pyyaml"])
      for name in ("access", "discover", "inventory")),
]


@pytest.mark.parametrize("skill, script, args, packages", COMMANDS, ids=[Path(c[1]).stem + c[0] for c in COMMANDS])
def test_missing_packages_stop_every_skill_with_the_setup_command(skill, script, args, packages, tmp_path):
    # -S leaves out site-packages: only the standard library is there. No stdin: nothing may ask.
    r = subprocess.run([sys.executable, "-S", str(SKILLS / script), *args], capture_output=True, text=True,
                       cwd=tmp_path, stdin=subprocess.DEVNULL, timeout=60)
    assert r.returncode == 3 and r.stdout == ""
    [line] = r.stderr.splitlines()
    err = json.loads(line)
    assert (err["error"], err["skill"]) == ("missing_packages", skill)
    assert [p.split(">")[0] for p in err["packages"]] == packages and err["python"] == sys.executable
    assert err["message"].startswith(f"{skill} needs ") and "/network-ops:network-setup" in err["message"]
    assert all(p in err["message"] for p in packages)


def test_a_package_already_loaded_without_a_spec_is_not_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=None))
    assert prereq.missing_packages() == []


def test_a_package_that_is_too_old_is_missing(monkeypatch):
    monkeypatch.setattr(prereq.importlib.metadata, "version", lambda name: "3.4.0" if name == "netmiko" else "99.0")
    assert [p.split(">")[0] for p in prereq.missing_packages()] == ["netmiko"]


def test_the_login_message_is_plain_words(capsys):
    with pytest.raises(SystemExit) as e:
        prereq.stop("network-snapshot", "no_password", names=["ro"])
    assert e.value.code == 3
    assert json.loads(capsys.readouterr().err)["message"] == (
        "network-snapshot needs a read-only login for your devices. Run /network-ops:network-setup and it will "
        "walk you through it.")


def test_no_snapshot_yet_does_not_send_the_user_to_setup(capsys):
    with pytest.raises(SystemExit):
        prereq.stop("network-diagram", "no_snapshot")
    said = json.loads(capsys.readouterr().err)["message"]
    assert "network-snapshot" in said and "network-setup" not in said


def test_a_skill_can_only_stop_for_what_its_definition_lists():
    with pytest.raises(ValueError):
        prereq.stop("network-diagram", "no_password", names=["ro"])
