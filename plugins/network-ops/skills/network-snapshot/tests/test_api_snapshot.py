# A snapshot run with the REST API collectors (issue #67): an FMC under the inventory's fmc: and a
# FortiGate with an api_credential are read with the same credential lookup as the SSH logins; the
# FMC's device records are committed with the snapshot, the IPS log is kept outside git, and the
# report says what each collector read. Offline: fake SSH, recorded/synthetic API answers
# (api_fakes.py), the clock pinned to the day after the built log entries.
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import api_collectors  # noqa: E402
import fmc_api  # noqa: E402
import snapshot  # noqa: E402
from api_fakes import FGT_KEY, FGT_NOW, FMC_SECRET, TOKEN, Router  # noqa: E402

INVENTORY = """\
devices:
  - {name: r1, host: 10.0.0.1, site: hq, device_type: cisco_ios, username: ro}
  - {name: fw-01, host: fw.example.net, site: hq, device_type: fortinet, username: ro,
     api_credential: fortigate-api-fw-01}
fmc:
  - {name: hq-fmc, host: fmc.example.net, site: hq, username: svc-vulnscan, credential: fmc-ro}
"""


class FakeConn:
    def __init__(self, **kw):
        pass

    def send_command(self, cmd, read_timeout=60):
        return "R1 uptime is 2 weeks, 3 days\n" if cmd == "show version" else f"output of {cmd}\n"

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    monkeypatch.setattr(snapshot.credentials.keyring, "get_password", lambda s, u: None)
    for name, secret in (("ro", "ssh-pass"), ("fmc-ro", FMC_SECRET), ("fortigate-api-fw-01", FGT_KEY)):
        monkeypatch.setenv(snapshot.credentials.env_name(name), secret)
    router = Router()
    monkeypatch.setattr(fmc_api, "urllib_transport", router)
    real = api_collectors.run
    monkeypatch.setattr(api_collectors, "run", lambda *a, **kw: real(*a, **{"now": FGT_NOW, "sleep": lambda s: None,
                                                                            **kw}))
    (tmp_path / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    args = types.SimpleNamespace(repo=str(tmp_path), inventory=None, site=None, device=None, workers=1, health=False,
                                 no_state=True)
    return types.SimpleNamespace(path=tmp_path, args=args, router=router)


def run(lab, capsys, **kw):
    for k, v in kw.items():
        setattr(lab.args, k, v)
    snapshot.run(lab.args)
    return json.loads(capsys.readouterr().out)


def git_files(repo):
    return subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True, check=True).stdout.split()


def test_a_snapshot_reads_the_fmc_and_the_fortigate_log(lab, capsys):
    rep = run(lab, capsys)
    assert rep["api"]["fmc"] == [{"name": "hq-fmc", "ok": True, "ftd_devices": 3,
                                  "read_at": "2026-11-28T00:00:00+00:00", "error": None}]
    [log] = rep["api"]["fortigate_logs"]
    assert log["ok"] and log["source"] == "disk" and log["new_rows"] == 5 and rep["api_failures"] == []
    # the FTD versions are committed like config; the log, the read times and errors are not
    files = git_files(lab.path)
    assert "hq/hq-fmc/fmc-device-records.json" in files
    assert not [f for f in files if f.startswith(".snapshot")]
    assert "A fmc-device-records.json" in rep["changed"]["hq-fmc"]
    assert (lab.path / ".snapshot" / "api" / "hq" / "fw-01" / "fortigate-ips-log.json").exists()
    assert (lab.path / ".snapshot" / "api" / "hq" / "hq-fmc" / "fmc-status.json").exists()
    # read-only: FMC's one POST is the token request; the FortiGate only gets GETs
    assert [m for m, _, _ in lab.router.fmc.requests] == ["POST"] + ["GET"] * 4
    assert {m for m, _, _ in lab.router.fgt.requests} == {"GET"}
    # no secret is written anywhere in the repo
    for p in lab.path.rglob("*"):
        if p.is_file() and ".git" not in p.parts:
            text = p.read_text(encoding="utf-8", errors="replace")
            assert FMC_SECRET not in text and FGT_KEY not in text and TOKEN not in text, p


def test_a_quiet_fmc_gives_no_change_and_a_device_target_may_be_an_ftd(lab, capsys):
    run(lab, capsys)
    rep = run(lab, capsys, device="hq-ftd-01")     # not an inventory device: only the FMC is read
    assert rep["devices_ok"] == [] and rep["api"]["fmc"][0]["ok"] and rep["api"]["fortigate_logs"] == []
    assert "hq-fmc" not in rep["changed"]
    rep = run(lab, capsys, device="r1")            # an inventory device: no FMC, no FortiGate log
    assert "api" not in rep


def test_a_failed_api_read_is_reported_and_the_snapshot_goes_on(lab, capsys):
    lab.router.fgt.status = 401
    rep = run(lab, capsys)
    assert rep["api_failures"] == [{"device": "fw-01", "collector": "fortigate_log",
                                    "error": rep["api"]["fortigate_logs"][0]["error"]}]
    assert "HTTP 401" in rep["api_failures"][0]["error"] and "r1" in rep["devices_ok"]
    assert rep["commit"]


@pytest.mark.parametrize("device", ["fw-01", None])
def test_an_api_that_can_be_read_keeps_the_run_going_without_an_ssh_password(lab, capsys, monkeypatch, device):
    monkeypatch.delenv(snapshot.credentials.env_name("ro"))
    rep = run(lab, capsys, device=device)       # fw-01: its API key works; no target: the FMC too
    assert rep["devices_ok"] == [] and rep["failures"] and rep["api"]["fortigate_logs"][0]["ok"]
