"""network-setup from an empty folder to a first snapshot and a diagram, in the order SKILL.md gives, on
a fake network of several hops. Every script is the real one; the network answers by address and records
each login and command, and the OS credential store is a dict.
Run: python -m pytest (repo root)."""
import io
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

SKILLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SKILLS / "network-setup" / "scripts"))
sys.path.insert(0, str(SKILLS / "network-snapshot" / "scripts"))
import access  # noqa: E402
import check  # noqa: E402
import credentials  # noqa: E402
import devicelogin  # noqa: E402
import discover  # noqa: E402
import inventory  # noqa: E402
import snapshot  # noqa: E402

SECRET, USER = "s3cr3t-Pa55", "svc-netops-ro"
INVALID = "% Invalid input detected at '^' marker.\n"
IOS = "Cisco IOS Software [IOSXE], Linux Software, Version 17.16.1a\n"


class NetmikoAuthenticationException(Exception):
    pass


class Network:
    def __init__(self):
        self.devices, self.logins, self.sent = {}, [], []

    def connect(self, **kw):
        self.logins.append(kw["host"])
        assert (kw["username"], kw["password"]) == (USER, SECRET)
        device = self.devices[kw["host"]]       # a KeyError here is an address nobody approved
        if device is None:
            raise NetmikoAuthenticationException("Authentication to device failed.")
        return Conn(self, device)

    def router(self, addresses, name, serial, links, neighbors=()):
        """links: [(own port, own address/mask, other name, other port, other address)]; neighbors: CDP
        entries of something that is not in the network."""
        ports = "".join(f"interface {port}\n ip address {ip.split('/')[0]} 255.255.255.252\n!\n"
                        for port, ip, *_ in links)
        config = f"hostname {name}\n!\n{ports}ip routing\nline vty 0 4\n!\nend\n"
        out = {"show version": f"{name} uptime is 2 weeks\n{IOS}Processor board ID {serial}\n",
               "show privilege": "Current privilege level is 5\n",
               "show running-config": config, "show running-config view full": config,
               "show lldp neighbors detail": "% LLDP is not enabled\n",
               "show cdp neighbors detail": "".join(
                   [cdp(other, address, port, their) for port, _, other, their, address in links]) + "".join(neighbors)}
        for a in addresses:
            self.devices[a] = {"prompt": f"{name}#", "outputs": out}


class Conn:
    def __init__(self, network, device):
        self.network, self.device = network, device

    def find_prompt(self):
        return self.device["prompt"]

    def send_command(self, cmd, read_timeout=60, **kw):
        self.network.sent.append(cmd)
        return self.device["outputs"].get(cmd, INVALID)

    def send_command_timing(self, cmd, **kw):
        return self.send_command(cmd) + self.device["prompt"]

    def is_alive(self):
        return True

    def disconnect(self):
        pass


def cdp(name, address, port, their_port, platform="cisco C9300-48P", caps="Router Switch IGMP", version=IOS):
    return (f"-------------------------\nDevice ID: {name}.lab.example\nEntry address(es):\n  IP address: {address}\n"
            f"Platform: {platform},  Capabilities: {caps}\nInterface: {port},  Port ID (outgoing port): {their_port}\n"
            f"Holdtime : 150 sec\n\nVersion :\n{version}\n\n")


@pytest.fixture
def net(monkeypatch):
    n = Network()
    g = "GigabitEthernet"
    # core-01 -- dist-01 (two links, so it is seen at two addresses), core-01 -- dist-02, dist-01 -- dist-02 (a loop)
    n.router(["10.9.0.1"], "core-01", "FDO00000001", [
        (g + "1/0/1", "10.9.1.1/30", "dist-01", g + "0/1", "10.9.0.2"),
        (g + "1/0/2", "10.9.1.5/30", "dist-01", g + "0/2", "10.9.1.6"),
        (g + "1/0/3", "10.9.1.9/30", "dist-02", g + "0/1", "10.9.0.3")], [
        cdp("SEP001122334455", "10.9.8.1", g + "1/0/8", "Port 1", "Cisco IP Phone 8841", "Host Phone", "sip88xx.14-1"),
        cdp("ap-01", "10.9.8.2", g + "1/0/9", g + "0", "cisco C9120AXI-B", "Router Trans-Bridge", "Cisco AP Software"),
        cdp("isp-rtr-01", "8.8.4.4", g + "1/0/10", g + "0/0", "cisco ASR1001-X", "Router")])
    n.router(["10.9.0.2", "10.9.1.6"], "dist-01", "FDO00000002", [
        (g + "0/1", "10.9.1.2/30", "core-01", g + "1/0/1", "10.9.1.1"),
        (g + "0/2", "10.9.1.6/30", "core-01", g + "1/0/2", "10.9.1.5"),
        (g + "0/3", "10.9.1.13/30", "dist-02", g + "0/3", "10.9.1.14"),
        (g + "0/4", "10.9.1.17/30", "acc-01", g + "0/1", "10.9.0.4"),
        (g + "0/5", "10.9.1.21/30", "locked-01", g + "0/1", "10.9.0.6")])
    n.router(["10.9.0.3"], "dist-02", "FDO00000003", [
        (g + "0/1", "10.9.1.10/30", "core-01", g + "1/0/3", "10.9.1.9"),
        (g + "0/3", "10.9.1.14/30", "dist-01", g + "0/3", "10.9.1.13"),
        (g + "0/4", "10.9.1.25/30", "acc-01", g + "0/1", "10.9.0.5")])
    # two switches, both named acc-01
    n.router(["10.9.0.4"], "acc-01", "FDO00000004", [(g + "0/1", "10.9.1.18/30", "dist-01", g + "0/4", "10.9.1.17")])
    n.router(["10.9.0.5"], "acc-01", "FDO00000005", [(g + "0/1", "10.9.1.26/30", "dist-02", g + "0/4", "10.9.1.25")])
    n.devices["10.9.0.6"] = None        # refuses the account
    n.devices["10.9.0.9"] = {"prompt": "fw-01 # ", "outputs": {
        "get system status": "Version: FortiGate-60F v7.2.5,build1517,230606 (GA.F)\n",
        "get system performance status": "Uptime: 12 days,  1 hours,  5 minutes\n",
        "show": 'config system interface\n    edit "port1"\n        set ip 10.9.0.9 255.255.255.0\n    next\nend\n'
                "config system global\n    set hostname \"fw-01\"\nend\n"}}
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=n.connect))
    monkeypatch.setattr(devicelogin.fortigate_guard, "connect", n.connect)
    for k in list(os.environ):
        if k.startswith("NETOPS_SECRET_"):
            monkeypatch.delenv(k)
    return n


def test_from_an_empty_folder_to_a_first_snapshot_and_a_diagram(net, tmp_path, monkeypatch, capsys):
    store, said = {}, []
    monkeypatch.setattr(credentials.keyring, "get_password", lambda s, u: store.get((s, u)))
    repo = tmp_path / "snapshots"

    def call(main, *argv):
        main(list(argv))
        out = capsys.readouterr()
        said.append(out.out + out.err)
        return json.loads(out.out)

    def snap(*argv):
        monkeypatch.setattr(sys, "argv", ["snapshot.py", *argv])
        snapshot.main()
        out = capsys.readouterr()
        said.append(out.out + out.err)
        return out.out

    def nexts(*argv):
        return call(check.main, *argv)["next"]

    # the basics, then the password, which has to be there before the first login
    assert nexts() == "snapshot_repo"
    snap("--set-repo", str(repo))
    assert nexts("--credential", USER) == "password"
    store[("netops-skills", USER)] = SECRET
    assert nexts("--credential", USER) == "inventory"
    assert net.logins == []

    # discovery, one approved hop at a time
    approved = ["10.9.0.1"]
    rep = call(discover.main, "--start", "10.9.0.1", "--username", USER)
    assert [(c["name"], c["address"], c["suggested"]) for c in rep["candidates"]] == [
        ("dist-01", "10.9.0.2", True), ("dist-02", "10.9.0.3", True), ("isp-rtr-01", "8.8.4.4", False)]
    assert rep["ignored"] == {"phones": 1, "access_points": 1, "hosts": 0}
    while any(c["suggested"] for c in rep["candidates"]) or any(c["addresses"] for c in rep["clashes"]):
        batch = [c["address"] for c in rep["candidates"] if c["suggested"]] + [
            a for c in rep["clashes"] for a in c["addresses"]]
        approved += batch
        rep = call(discover.main, "--approve", *batch)
        assert set(net.logins) == set(approved) and len(approved) < 8      # the loop ends
    assert sorted(d["name"] for d in rep["devices"]) == ["acc-01", "acc-01", "core-01", "dist-01", "dist-02"]
    assert approved[1:3] == ["10.9.0.2", "10.9.0.3"] and "10.9.1.6" not in approved   # dist-01's second address
    assert [(f["name"], f["status"]) for f in rep["failures"]] == [("locked-01", "login_refused")]
    [clash] = rep["clashes"]
    assert clash["name"] == "acc-01" and "serial numbers differ" in clash["why"]

    # the inventory: shown, saved, and the second acc-01 and the firewall added by hand
    save = ("--save", "--site", "hq", "--skip", "10.9.0.5")
    assert call(discover.main, *save)["written"] is False and not (repo / "inventory.yaml").exists()
    assert len(call(discover.main, *save, "--write")["add"]) == 4
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(
        b"acc-01b 10.9.0.5 cisco_ios\nfw-01 10.9.0.9 fortigate\n")))
    added = call(inventory.main, "add", "--from", "-", "--site", "hq", "--username", USER, "--write")
    assert [d["name"] for d in added["add"]] == ["acc-01b", "fw-01"]
    approved.append("10.9.0.9")

    # access: only the two new ones are tested, plus one device per platform for its commands; what that
    # one refused is tried on the platform's other devices
    before = len(net.logins)
    rep = call(access.main, "--failed", "--commands")
    assert sorted(net.logins[before:]) == ["10.9.0.1", "10.9.0.2", "10.9.0.3", "10.9.0.4", "10.9.0.5", "10.9.0.5",
                                           "10.9.0.9", "10.9.0.9"]
    assert rep["counts"] == {"ok": 2} and {c["platform"] for c in rep["commands"]} == {"cisco_ios", "fortinet"}
    done = call(check.main)
    assert done["ready"] is True
    assert {i["id"] for i in done["items"] if not i["required"]} == {"openpyxl", "cisco_psirt_key", "nvd_key", "fortigate_api_user"}

    # setup again changes nothing
    files = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file()}
    assert call(discover.main, *save, "--write")["add"] == []
    assert files == {p: p.read_bytes() for p in repo.rglob("*") if p.is_file()}

    # the first snapshot, then the diagram
    report = json.loads(snap())
    assert report["failures"] == {} or report["failures"] == []
    names = {"core-01", "dist-01", "dist-02", "acc-01", "acc-01b", "fw-01"}
    assert {p.name for p in (repo / "hq").iterdir()} == names
    drawn = subprocess.run([sys.executable, str(SKILLS / "network-diagram" / "scripts" / "diagram.py"), "run",
                            "--no-export"], capture_output=True, text=True)
    assert drawn.returncode == 0, drawn.stderr
    said.append(drawn.stdout + drawn.stderr)
    [page] = (repo / "diagrams").glob("*.drawio")
    assert all(n in page.read_text(encoding="utf-8") for n in names)

    assert set(net.logins) == set(approved)
    assert not {"8.8.4.4", "10.9.8.1", "10.9.8.2", "10.9.1.6"} & set(net.logins)
    assert net.logins.count("10.9.0.6") == 1
    assert all(c.split()[0] in ("show", "get", "display") for c in net.sent)
    assert not any(SECRET in text for text in said)
    assert not any(SECRET.encode() in p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
