"""Extreme EXOS: the real snapshot command against a fake SSH connection, judged by its JSON report
and the snapshot repo's commits. The outputs are from Extreme's virtual switch (EXOS-VM 33.6.1.14),
shortened. The whole recorded run is replayed by evals/lab-check; this file proves the cases one
recording can't. Run: py -m pytest (repo root)."""
import json
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402

FOLDER = "hq/EXOS-BENCH"
PROMPT = "\n* EXOS-BENCH.42 # "
CONFIG = """#
# Module devmgr configuration.
#
configure snmp sysName "EXOS-BENCH"

#
# Module ospf configuration.
#
configure ospf routerid 10.94.255.1
enable ospf
"""


class FakeExos:
    """An EXOS SSH session that ends a command's output where Netmiko does: at the first text that
    matches the expected prompt, which by default is only the switch's name."""
    outputs = {}

    def __init__(self, **params):
        pass

    def send_command(self, cmd, read_timeout=60, expect_string="EXOS-BENCH"):
        stream = FakeExos.outputs.get(cmd, f"output of {cmd}\n") + PROMPT
        end = re.search(expect_string, stream)
        assert end, f"timed out waiting for the prompt after {cmd}"
        return stream[:end.start()]

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def exos(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeExos))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    monkeypatch.setattr(FakeExos, "outputs", {"show configuration": CONFIG})
    (tmp_path / "inventory.yaml").write_text(
        "devices:\n  - {name: EXOS-BENCH, host: 192.0.2.94, site: hq, device_type: extreme_exos, username: ro}\n",
        encoding="utf-8")
    return types.SimpleNamespace(repo=tmp_path, args=types.SimpleNamespace(
        repo=str(tmp_path), inventory=None, site=None, device=None, workers=1, health=True))


def take(exos, capsys):
    snapshot.run(exos.args)
    return json.loads(capsys.readouterr().out)


def committed(exos, name):
    return subprocess.run(["git", "-C", str(exos.repo), "show", f"HEAD:{FOLDER}/{name}"],
                          capture_output=True, text=True, encoding="utf-8").stdout


def test_the_whole_config_is_saved_though_it_holds_the_switch_name(exos, capsys):
    take(exos, capsys)
    assert committed(exos, "show-configuration.txt") == CONFIG


@pytest.mark.parametrize("prompt", ["\nEXOS-BENCH.1 # ", "\n* EXOS-BENCH.120 > ", "\n* (vr VR-Peer) EXOS-BENCH.7 # ",
                                    "\n* Slot-1 EXOS-BENCH.7 # "])
def test_every_form_of_the_prompt_ends_a_command(exos, capsys, monkeypatch, prompt):
    monkeypatch.setitem(globals(), "PROMPT", prompt)
    take(exos, capsys)
    assert committed(exos, "show-configuration.txt") == CONFIG


def test_a_command_asked_for_later_is_read_whole_too(exos, capsys, tmp_path):
    FakeExos.outputs["show configuration vlan"] = CONFIG
    asked = tmp_path / "asked.json"
    asked.write_text(json.dumps({"devices": [{"device": "EXOS-BENCH", "commands": ["show configuration vlan"]}]}),
                     encoding="utf-8")
    take(exos, capsys)
    snapshot.run_asked(types.SimpleNamespace(repo=str(exos.repo), inventory=None, workers=1, run_commands=str(asked)))
    capsys.readouterr()
    assert (exos.repo / FOLDER / "show-configuration-vlan.txt").read_text(encoding="utf-8") == CONFIG


LLDP = """        Neighbor           Neighbor                           Neighbor
Port    Chassis ID         Port ID            TTL     Age     System Name
===============================================================================
1       00:0C:29:83:B0:6C  2                  120     7       EXOS-PEER
1:2     00:0C:29:83:B0:6C  1                  120     15      Not-Advertised
"""
OSPF = """Neighbor ID     Pri State              Up/Dead Time             Address         Interface
          BFD Session State 
10.94.255.2       1 FULL      /DR      00:00:02:08/00:00:00:09  10.94.0.2       LINK      
          None              
"""
BGP = """     Peer                                    AS         Weight State        InMsgs OutMsgs(InQ)  Up/Down
Ee-- 10.94.0.2                               65095      1      ESTABLISHED  5      4     (0    ) 0:0:01:55
"""
ROUTES = """Ori  Destination        Gateway         Mtr  Flags         VLAN       Duration
#d   10.94.0.0/30       10.94.0.1       1    U------um--f- LINK       0d:0h:1m:12s
#be  10.94.99.0/24      10.94.0.2       1    UG-D---um--f- LINK       0d:0h:0m:40s
"""
SWITCH = """SysName:          EXOS-BENCH
Current Time:     Tue Dec 22 17:08:47 2026
Boot Time:        Tue Dec 22 17:05:50 2026
System UpTime:    2 minutes 56 seconds
Primary ver:      33.6.1.14
"""
STP = """Name       Tag  Flags  Ports Bridge ID        Designated Root  Rt Port Rt Cost
s0         0000 EM----     1 8000000c2983b06c 80:00:00:0c:29:83:b0:6c -------       0 
"""
TABLES = {"show lldp neighbors": LLDP, "show ospf neighbor": OSPF, "show bgp neighbor": BGP,
          "show iproute": ROUTES, "show switch": SWITCH, "show stpd": STP}


def test_a_quiet_switch_commits_nothing(exos, capsys):
    FakeExos.outputs.update(TABLES)
    rep = take(exos, capsys)
    assert rep["health"]["EXOS-BENCH"]["uptime_s"] == 176
    FakeExos.outputs.update({
        "show lldp neighbors": LLDP.replace("120     7 ", "120     28").replace("120     15", "120     3 "),
        "show ospf neighbor": OSPF.replace("00:00:02:08/00:00:00:09", "12:03:44:51/00:00:00:02"),
        "show bgp neighbor": BGP.replace("5      4     (0    ) 0:0:01:55", "14210  14207 (12   ) 9:21:10:03"),
        "show iproute": ROUTES.replace("0d:0h:1m:12s", "12d:23h:59m:2s"),
        "show switch": SWITCH.replace("17:08:47", "18:22:01").replace("2 minutes 56 seconds", "1 hour 16 minutes")})
    quiet = take(exos, capsys)
    assert quiet["commit"] is None, quiet["changed"]


@pytest.mark.parametrize("cmd,old,new", [
    ("show lldp neighbors", "EXOS-PEER", "EXOS-OTHER"),
    ("show lldp neighbors", "120     7 ", "3601    7 "),
    ("show ospf neighbor", "FULL      /DR ", "2WAY      /DR "),
    ("show bgp neighbor", "ESTABLISHED", "IDLE       "),
    ("show bgp neighbor", "65095      1 ", "65095      9 "),        # weight
    ("show iproute", "10.94.0.2       1 ", "10.94.0.6       1 "),
    ("show stpd", "80:00:00:0c", "40:00:00:0c"),                     # root bridge priority: not a clock
])
def test_a_real_change_in_a_table_still_shows(exos, capsys, cmd, old, new):
    FakeExos.outputs.update(TABLES)
    take(exos, capsys)
    assert old in TABLES[cmd]
    FakeExos.outputs[cmd] = TABLES[cmd].replace(old, new)
    assert take(exos, capsys)["changed"]["EXOS-BENCH"] == [f"M {snapshot.slug(cmd)}"]


# what EXOS 33.6.1 says when it refuses a command
@pytest.mark.parametrize("answer", [
    "\nThis user does not have permissions for this command.",
    '\n\x07%% Unrecognized command:  "show sharing"\n%% Invalid input detected.',
    "\nMethod is not implemented on this platform.\n"])
def test_a_refused_command_is_reported_not_saved(exos, capsys, answer):
    FakeExos.outputs["show sharing"] = answer
    rep = take(exos, capsys)
    assert rep["unsupported_commands"]["EXOS-BENCH"] == ["show sharing"]
    assert not committed(exos, "show-sharing.txt")


def test_routes_are_saved_for_every_virtual_router(exos, capsys):
    # plain 'show iproute' answers for VR-Default only; VR-Control is internal and holds no routes
    FakeExos.outputs["show virtual-router"] = """Virtual                               Number of    Number of    Flags       
Router                                VLANs        Ports                    
--------------------------------------------------------------------------------
VR-Control                                    0            0    --------S-46
VR-Default                                    5            0    bopri-ORS-46
VR-Mgmt                                       1            0    --------S-46
Branch-7                                      2            1    bo------U-46
--------------------------------------------------------------------------------
Total VRs               :     4    Max VRs               :  1026
"""
    take(exos, capsys)
    assert committed(exos, "show-iproute.txt")
    saved = sorted(p.name for p in (exos.repo / FOLDER).glob("show-iproute-vr-*"))
    assert saved == ["show-iproute-vr-branch-7.txt", "show-iproute-vr-vr-mgmt.txt"]


def test_port_use_is_read_with_the_form_that_ends(exos, capsys):
    # 'no-refresh' is not a word 'show ports utilization' knows, and without it the screen never ends
    rep = take(exos, capsys)
    assert "show-ports-utilization-bandwidth.txt" in rep["health"]["EXOS-BENCH"]["files"]


def test_a_log_that_mentions_a_refused_command_is_still_read(exos, capsys):
    FakeExos.outputs["show log"] = ("12/22/2026 17:08:41.38 <Noti:cli.CmdNotPmt> User netops-ro: This user does not "
                                    "have permissions for this command: show configuration\n")
    assert "show-log.txt" in take(exos, capsys)["health"]["EXOS-BENCH"]["files"]
