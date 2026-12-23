"""Arista EOS: the real snapshot command against a fake SSH connection, judged by its JSON report, the
snapshot repo's commits and the host table. Every output here is made up in the shape EOS prints, not
copied from a switch. Run: py -m pytest (repo root)."""
import csv
import json
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402

FOLDER = "hq/leaf-a"
PROMPT = "\nleaf-a#"
CONFIG = """! Command: show running-config
! device: leaf-a (DCS-0000X, EOS-4.99.1F)
!
hostname leaf-a
!
interface Vlan40
   vrf BLUE
   ip address 10.40.0.1/24
!
router bgp 64999
!
router ospf 7
!
banner motd
-----------#
leaf-a# is monitored
Property of LAB>
-----------#
EOF
!
end
"""


class FakeEos:
    """An EOS SSH session that delivers a command's output one line at a time and, like Netmiko, stops
    as soon as what has arrived matches the expected prompt: by default the name and '#', anywhere."""
    outputs = {}

    def __init__(self, **params):
        pass

    def send_command(self, cmd, read_timeout=60, expect_string="leaf-a#"):
        stream = FakeEos.outputs.get(cmd, f"output of {cmd}\n") + PROMPT.lstrip("\n")
        got = "\n"
        for piece in stream.splitlines(keepends=True):
            for part in (piece.rstrip("\n"), piece[len(piece.rstrip("\n")):]):
                got += part
                found = re.search(expect_string, got)
                if found:
                    return got[1:found.start() + 1].rstrip("\n") + "\n"
        raise TimeoutError(f"no prompt after {cmd}")

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def eos(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeEos))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    monkeypatch.setattr(FakeEos, "outputs", {"show running-config": CONFIG})
    (tmp_path / "inventory.yaml").write_text(
        "devices:\n  - {name: leaf-a, host: 192.0.2.85, site: hq, device_type: arista_eos, username: ro}\n",
        encoding="utf-8")
    return types.SimpleNamespace(repo=tmp_path, args=types.SimpleNamespace(
        repo=str(tmp_path), inventory=None, site=None, device=None, workers=1, health=True))


def take(eos, capsys):
    snapshot.run(eos.args)
    return json.loads(capsys.readouterr().out)


def committed(eos, name):
    return subprocess.run(["git", "-C", str(eos.repo), "show", f"HEAD:{FOLDER}/{name}"],
                          capture_output=True, text=True, encoding="utf-8").stdout


@pytest.mark.parametrize("prompt", ["\nleaf-a#", "\nleaf-a>", "\nleaf-a(s1)#", "\nleaf-a(vrf:BLUE)#",
                                    "\nleaf-a[09:41:07]#", "\nkim@leaf-a#"])
def test_the_config_is_saved_whole_though_a_banner_looks_like_the_prompt(eos, capsys, monkeypatch, prompt):
    monkeypatch.setitem(globals(), "PROMPT", prompt)
    take(eos, capsys)
    saved = committed(eos, "show-running-config.txt")
    assert "Property of LAB>\n-----------#\nEOF\n" in saved and saved.endswith("!\nend\n")


LLDP = """Interface Ethernet9 detected 1 LLDP neighbors:

  Neighbor 0200.0000.0009/"Ethernet3", age 21 seconds
  Discovered 3 days, 4:05:06 ago; Last changed 1:02:03 ago
  - Chassis ID type: MAC address (4)
    Chassis ID     : 0200.0000.0009
    Port ID     : "Ethernet3"
  - Time To Live: 120 seconds
  - System Name: "spine-b"
    Enabled Capabilities: Bridge, Router

  Neighbor 0200.0000.0010/"port 1 left", age 9 seconds
"""
BGP = """BGP summary information for VRF default
Router identifier 10.9.0.1, local AS number 64999
Neighbor Status Codes: m - Under maintenance
  Description              Neighbor   V AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   PfxRcd PfxAcc PfxAdv
  To spine-b               10.9.0.2   4 64998           1204      1199    0    0    3d04h Estab   12     12     4
m In service soon          10.9.0.9   4 64995            804       799    0    0 01:04:09 Estab   1      1      1
  Old peer                 10.9.0.6   4 64997              0         0    0    0 00:13:52 Idle(NoIf)
"""
OSPF = """Neighbor ID     Instance VRF      Pri State                  Dead Time   Address         Interface
10.9.0.2        7        default  1   FULL/DR                00:00:33    10.9.1.2        Ethernet9
"""
VERSION = """Arista DCS-0000X-F
Hardware version: 01.00
Serial number: MADEUP00001
System MAC address: 0200.0000.0001

Software image version: 4.99.1F
Uptime: 5 weeks, 1 day, 2 hours and 3 minutes
Total memory: 8000000 kB
Free memory: 5123456 kB
"""
STP = """MST0
  Root ID    Priority    4096
             Address     0200.0000.0009
Interface Role       State        Cost Prio.Nbr Type
Et9       root       forwarding  2000 128.9    P2p
"""
KEYS = CONFIG.replace("router ospf 7\n", """management security
   session shared-secret profile ROTATE
      secret one 7 0822455D receive-lifetime 2031-01-01 00:00:00 2032-01-01 06:30:00 transmit-lifetime infinite
""")
TABLES = {"show lldp neighbors detail": LLDP, "show ip bgp summary vrf all": BGP, "show version": VERSION,
          "show ip ospf neighbor vrf all": OSPF, "show spanning-tree": STP, "show running-config": KEYS}


def test_a_quiet_switch_commits_nothing(eos, capsys):
    FakeEos.outputs.update(TABLES)
    rep = take(eos, capsys)
    assert rep["health"]["leaf-a"]["uptime_s"] == ((5 * 7 + 1) * 24 + 2) * 3600 + 180
    FakeEos.outputs.update({
        "show lldp neighbors detail": LLDP.replace("age 21 seconds", "age 1 second").replace("age 9 s", "age 30 s").replace(
            "3 days, 4:05:06 ago; Last changed 1:02:03", "12 days, 14:05:06 ago; Last changed 9 days, 1:02:03"),
        "show ip bgp summary vrf all": BGP.replace("1204      1199    0    0    3d04h", "31204     31199   12    3 00:59:59")
                                          .replace("00:13:52 Idle", "    4d11h Idle").replace("804       799    0    0 01:04:09", "805       801    0    0 01:05:09"),
        "show version": VERSION.replace("5 weeks, 1 day", "6 weeks, 2 days").replace("5123456", "998"),
        "show ip ospf neighbor vrf all": OSPF.replace("00:00:33", "00:00:39")})
    quiet = take(eos, capsys)
    assert quiet["commit"] is None, quiet["changed"]


@pytest.mark.parametrize("cmd,old,new", [
    ("show lldp neighbors detail", "spine-b", "spine-c"),
    ("show lldp neighbors detail", "Live: 120", "Live: 3601"),
    ("show ip bgp summary vrf all", "3d04h Estab   12     12", "3d04h Estab   12     11"),
    ("show ip bgp summary vrf all", "Idle(NoIf)", "Active"),
    ("show ip bgp summary vrf all", "4 64998", "4 64996"),
    ("show ip ospf neighbor vrf all", "FULL/DR ", "2WAY    "),
    ("show ip ospf neighbor vrf all", "10.9.1.2 ", "10.9.1.6 "),
    ("show version", "4.99.1F", "4.99.2F"),
    ("show spanning-tree", "0200.0000.0009", "0200.0000.0002"),
    ("show running-config", "06:30:00", "07:30:00"),            # a time someone configured is not a clock
])
def test_a_real_change_still_shows(eos, capsys, cmd, old, new):
    FakeEos.outputs.update(TABLES)
    take(eos, capsys)
    assert old in TABLES[cmd]
    FakeEos.outputs[cmd] = TABLES[cmd].replace(old, new)
    assert take(eos, capsys)["changed"]["leaf-a"] == [f"M {snapshot.slug(cmd)}"]


@pytest.mark.parametrize("answer", [
    "% Invalid input", "% Invalid input (privileged mode required)",
    "% Unavailable command (not supported on this hardware platform)",
    "% Authorization denied for command 'show vlan brief'"])
def test_a_refused_command_is_reported_not_saved(eos, capsys, answer):
    FakeEos.outputs["show vlan brief"] = answer + "\n"
    rep = take(eos, capsys)
    assert rep["unsupported_commands"]["leaf-a"] == ["show vlan brief"]
    assert not committed(eos, "show-vlan-brief.txt")


VRFS = """Maximum number of VRFs allowed: 64
VRF       Protocols State      Interfaces
--------- --------- ---------- ----------
default   IPv4      routing    Et9
default   IPv6      no routing
default-2 IPv4      routing    Vl41
BLUE      IPv4      routing    Vl40
BLUE      IPv6      no routing
"""
ARP_BLUE = """Address         Age (sec)  Hardware Addr   Interface
10.40.0.50        0:10:36  0050.56b3.a2c7  Vlan40, Ethernet7
"""
MACS = """Vlan    Mac Address       Type        Ports      Moves   Last Move
----    -----------       ----        -----      -----   ---------
  40    0050.56b3.a2c7    DYNAMIC     Et7        1       0:10:47 ago
"""


def test_the_host_table_places_a_host_in_its_vrf_and_on_its_port(eos, capsys):
    FakeEos.outputs.update({"show vrf": VRFS, "show ip arp vrf BLUE": ARP_BLUE, "show mac address-table": MACS})
    rep = take(eos, capsys)
    state = sorted(p.name for p in (eos.repo / ".snapshot/state" / FOLDER).glob("show-ip-arp*"))
    assert state == ["show-ip-arp-vrf-blue.txt", "show-ip-arp-vrf-default-2.txt", "show-ip-arp.txt"]
    rows = {r["ip"]: r for r in csv.DictReader(open(rep["hosts"]["file"], encoding="utf-8"))}
    host, own = rows["10.40.0.50"], rows["10.40.0.1"]
    assert (host["vrf"], host["vlan"], host["device"], host["port"], host["kind"]) == ("BLUE", "40", "leaf-a", "Et7", "host")
    assert (own["vrf"], own["device"], own["port"], own["kind"]) == ("BLUE", "leaf-a", "Vl40", "network-device")


def test_vrfs_are_found_in_the_older_table_too(eos, capsys):
    # the form in Arista's docs for older releases: indented, with a route distinguisher
    FakeEos.outputs["show vrf"] = """   Vrf         RD            Protocols       State         Interfaces
 ----------- ------------- --------------- ------------- ------------
   default     <not set>     ipv4            v4:routing    Et9
   RED         <not set>     ipv4,ipv6       v4:routing    Vl40
   TEAL        64999:7       ipv4            v4:routing    Vl41
"""
    assert take(eos, capsys)["state"]["leaf-a"]["vrfs"] == ["RED", "TEAL"]


def test_the_report_shows_the_accounts_privilege_and_what_had_no_data(eos, capsys):
    FakeEos.outputs.update({"show privilege": "Current privilege level is 15\n",
                            "show lldp neighbors detail": "% LLDP is not enabled\n",
                            "show ip bgp summary vrf all": "BGP is disabled for VRF default\n"})
    rep = take(eos, capsys)
    assert rep["privilege"]["leaf-a"] == 15
    assert rep["no_data_commands"]["leaf-a"] == ["show lldp neighbors detail", "show ip bgp summary vrf all"]
    assert not rep["unsupported_commands"].get("leaf-a")


def test_the_saved_config_is_redacted_too(eos, capsys):
    FakeEos.outputs["show startup-config"] = ("! Startup-config last modified at Mon Jan  1 00:00:00 2031 by kim\n"
                                              "radius-server key 7 0822455D0A16\n")
    take(eos, capsys)
    assert committed(eos, "show-startup-config.txt") == "radius-server key 7 <hidden>\n"
