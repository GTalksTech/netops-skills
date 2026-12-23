"""VPN status on Cisco (issue #112): the detailed IKEv2 and IPsec output is device state. It is collected
only where crypto is configured and never committed, also when another skill asks for it. Uses the real
cisco_ios profile with a fake Netmiko connection. The output is HAND-WRITTEN after Cisco's samples.
Run: python -m pytest (repo root)."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402

IKE, IPSEC = "show crypto ikev2 sa detail", "show crypto ipsec sa detail"
SPI = "FAFDAD2E944DFBB9"
STATUS = f"      PQC Key Exchange: ML-KEM-768\n      Local spi: {SPI}       Remote spi: A28909CE0B7DC230\n"
CRYPTO = "crypto ikev2 proposal PROP\n group 21\ncrypto ipsec profile IPS\n set pfs\n"


class FakeConn:
    sent = []
    config = ""

    def __init__(self, **kw):
        pass

    def send_command(self, cmd, read_timeout=60):
        FakeConn.sent.append(cmd)
        if cmd.startswith("show running-config"):
            return "hostname r1\n" + FakeConn.config
        return STATUS if cmd.startswith("show crypto") else f"output of {cmd}\n"

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    FakeConn.sent, FakeConn.config = [], CRYPTO
    repo = tmp_path / "snap"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    (repo / "inventory.yaml").write_text(
        "devices:\n  - {name: r1, host: 10.0.0.1, site: hq, device_type: cisco_ios, username: ro}\n", encoding="utf-8")
    return types.SimpleNamespace(repo=repo, tmp=tmp_path, state=repo / ".snapshot" / "state" / "hq" / "r1")


def full(lab, capsys):
    snapshot.run(types.SimpleNamespace(repo=str(lab.repo), inventory=None, site=None, device=None, workers=1,
                                       health=False, no_state=False, full=False))
    return json.loads(capsys.readouterr().out)


def ask(lab, capsys, *commands):
    path = lab.tmp / "asked.json"
    path.write_text(json.dumps({"devices": [{"device": "r1", "commands": list(commands)}]}), encoding="utf-8")
    snapshot.run_asked(types.SimpleNamespace(repo=str(lab.repo), inventory=None, workers=1, run_commands=str(path)))
    return json.loads(capsys.readouterr().out)


def history(repo):
    """Everything git holds: each commit with its files and their text."""
    return subprocess.run(["git", "-C", str(repo), "log", "-p", "--all"], capture_output=True, text=True).stdout


def test_the_detailed_vpn_status_is_kept_as_state_and_never_committed(lab, capsys):
    full(lab, capsys)
    assert {IKE, IPSEC} <= set(FakeConn.sent)
    for name in ("show-crypto-ikev2-sa-detail.txt", "show-crypto-ipsec-sa-detail.txt"):
        assert "ML-KEM-768" in (lab.state / name).read_text(encoding="utf-8")
    log = history(lab.repo)
    assert "hostname r1" in log and SPI not in log and ".snapshot" not in log


def test_the_status_is_not_asked_for_where_no_crypto_is_configured(lab, capsys):
    FakeConn.config = "interface GigabitEthernet1\n ip address 10.0.0.1 255.255.255.0\n"
    full(lab, capsys)
    assert not {IKE, IPSEC} & set(FakeConn.sent)


def test_state_that_a_git_repo_already_holds_is_taken_out(lab, capsys):
    lab.state.mkdir(parents=True)
    (lab.state / "old.txt").write_text(SPI, encoding="utf-8")
    subprocess.run(["git", "-C", str(lab.repo), "add", "-f", ".snapshot"], check=True)
    full(lab, capsys)
    tracked = subprocess.run(["git", "-C", str(lab.repo), "ls-files"], capture_output=True, text=True).stdout
    assert ".snapshot" not in tracked and SPI not in history(lab.repo)


@pytest.mark.parametrize("command", [IKE, IPSEC, "show crypto ikev2 sa", "show crypto ipsec sa peer 10.0.0.9",
                                     "show crypto session detail"])
def test_vpn_status_another_skill_asked_for_is_kept_out_of_git(lab, capsys, command):
    rep = ask(lab, capsys, command, "show ip ssh")
    saved = {r["command"]: r["file"] for r in rep["saved"]["r1"]}
    assert set(saved) == {command, "show ip ssh"}
    assert SPI in (lab.state / saved[command]).read_text(encoding="utf-8")
    assert (lab.state / f"_taken-{saved[command]}").is_file()
    assert not (lab.repo / "hq" / "r1" / saved[command]).exists()
    log = history(lab.repo)
    assert "show-ip-ssh.txt" in log and SPI not in log and "crypto" not in log
