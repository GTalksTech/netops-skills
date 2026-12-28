# Tests for "not in use" that is not "not set up": what runs with no encryption or no key. Seam: unprotected.read, with the
# skill's own platform files. test_pqc_cisco_uses.py has the whole run on a lab router. The lines are HAND-WRITTEN.
from pathlib import Path

import pytest
import yaml

import pqc_lab as lab  # noqa: F401  (puts the scripts on the path)
import unprotected

SKILL = Path(__file__).resolve().parents[1]
CISCO, FORTI = (yaml.safe_load((SKILL / "platforms" / f"{p}.yaml").read_text(encoding="utf-8")) for p in ("cisco_ios", "fortinet"))
SHOW = "show.txt"
CFG = "show-running-config-view-full.txt"


def read(tmp_path, platform, use, text, answer="not in use"):
    file = CFG if platform is CISCO else SHOW
    (tmp_path / file).write_text(text, encoding="utf-8")
    return unprotected.read({"use": use, "answer": answer}, {"folder": str(tmp_path), "live_files": {}}, platform)


@pytest.mark.parametrize("use, text, line", [
    ("snmpv3", "snmp-server location x\nsnmp-server community public RO\n", 2),
    ("routing_auth", "router ospf 1\n", 1), ("routing_auth", "router bgp 65010\n neighbor 192.0.2.1 remote-as 64500\n", 2),
    ("ntp_auth", "ntp server vrf MGMT 192.0.2.5\n", 1), ("server_connections", "logging host 192.0.2.5 vrf MGMT\n", 1),
    ("web_admin", "ip http server\nno ip http secure-server\n", 1), ("ssh", "line vty 0 4\n transport input telnet\n", 2)])
def test_a_cisco_line_that_runs_in_the_clear_is_found(tmp_path, use, text, line):
    got = read(tmp_path, CISCO, use, text)
    assert [r["line"] for r in got["lines"]] == [line] and "public" not in str(got)
    assert read(tmp_path, CISCO, use, text, answer="found") is None


@pytest.mark.parametrize("use, text", [
    ("snmpv3", "no snmp-server\nsnmp-server location x\n"), ("routing_auth", "router bgp 65010\n bgp log-neighbor-changes\n"),
    ("ntp_auth", "ntp source Vlan10\n"), ("server_connections", "logging buffered 64000\nno logging console\n"),
    ("web_admin", "no ip http server\nno ip http secure-server\n"), ("ssh", "line vty 0 4\n transport input none\n"),
    ("macsec", "router ospf 1\n")])
def test_a_cisco_feature_that_is_not_there_is_not_set_up(tmp_path, use, text):
    assert read(tmp_path, CISCO, use, text) is None


SNMP = "config system snmp community\n    edit 1\n        set name \"x\"\n    next\nend\n"
AGENT = "config system snmp sysinfo\n    set status enable\nend\n"
OSPF = "config router ospf\n    config area\n{}    end\nend\n"


@pytest.mark.parametrize("use, text, runs", [
    ("snmpv3", AGENT + SNMP, True), ("snmpv3", SNMP, False), ("snmpv3", AGENT, False),
    ("routing_auth", OSPF.format("        edit 0.0.0.0\n        next\n"), True), ("routing_auth", OSPF.format(""), False),
    ("ntp_auth", "config system ntp\n    set ntpsync enable\nend\n", True), ("ntp_auth", "config system ntp\n    set ntpsync disable\nend\n", False),
    ("server_connections", "config log syslogd setting\n    set status enable\nend\n", True),
    ("server_connections", "config log memory setting\n    set status enable\nend\nconfig log syslogd setting\n    set status disable\nend\n", False),
    ("web_admin", "config system interface\n    edit \"port1\"\n        set allowaccess ping http ssh\n    next\nend\n", True),
    ("web_admin", "config system interface\n    edit \"port1\"\n        set allowaccess ping https ssh\n    next\nend\n", False)])
def test_a_fortigate_line_counts_only_in_its_own_section(tmp_path, use, text, runs):
    assert bool(read(tmp_path, FORTI, use, text)) == runs
