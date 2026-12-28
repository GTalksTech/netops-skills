"""Topology from saved show output: parsers, neighbor / subnet / tunnel links, port-channels,
unknown neighbors, unlinked devices and spreadsheet links (lib/topology)."""
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import topology  # noqa: E402
import topo_fixture  # noqa: E402
from topology import parsers as p  # noqa: E402


def topo_of(tmp_path, **kw):
    repo = topo_fixture.build(tmp_path)
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    t = topology.read_snapshot(repo, inv, **kw)
    return topology.build_links(t)


def link(t, a, b):
    found = [l for l in t["links"] if {l["a"], l["b"]} == {a, b}]
    assert len(found) == 1, f"{a} - {b}: {found}"
    return found[0]


# ---------- parsers ----------
def test_names():
    assert p.norm_intf("Gi1/0/1") == "GigabitEthernet1/0/1"
    assert p.norm_intf("Et0/1") == "Ethernet0/1"
    assert p.short_intf("Port-channel1") == "Po1"
    assert p.short_host("core-sw-01.lab.example") == "core-sw-01"
    assert p.short_host("192.0.2.1") == "192.0.2.1"


def test_lldp_off_reads_nothing():
    assert p.lldp("% LLDP is not enabled") == []
    assert p.lldp_enabled("% LLDP is not enabled") is False


# Shortened from Arista's format: https://www.arista.com/en/um-eos/eos-link-layer-discovery-protocol
def test_lldp_arista_style():
    text = textwrap.dedent("""
        Interface Ethernet1 detected 1 LLDP neighbors:
          Neighbor 001c.7300.0001/"Ethernet2", age 12 seconds
          - Port ID     : "Ethernet2"
          - System Name: "leaf-02.lab"
        """)
    assert p.lldp(text) == [{"remote": "leaf-02", "local_intf": "Ethernet1", "remote_intf": "Ethernet2", "platform": "",
                             "address": "", "capabilities": [], "description": ""}]


LAB = Path(__file__).resolve().parents[2] / "skills" / "network-vuln-scan" / "tests" / "fixtures" / "lab-v2"


# Real IOS output. It ends in "Management address(es):", which the samples in Cisco's CDP command reference
# don't show: https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cdp/command/cdp-cr-book/cdp-cr-a1.html
def test_cdp_from_the_lab_gives_address_capabilities_and_version_text():
    [n] = p.cdp((LAB / "hq-edge-rtr-01" / "show-cdp-neighbors-detail.txt").read_text(encoding="utf-8"))
    assert (n["remote"], n["platform"], n["address"], n["capabilities"]) == (
        "isp-rtr-01", "Linux Unix", "198.51.100.1", ["Router"])
    assert n["description"].startswith("Cisco IOS Software [IOSXE]")


# No NX-OS in the lab. "Mgmt address(es):" and the rest of the layout are in Cisco's command reference:
# https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus5000/sw/interfaces/command/cisco_nexus_5000_interfaces_command_ref/show_commands.html
# The "Device ID:name(serial)" form and the capability names are in a public ntc-templates test sample:
# https://github.com/networktocode/ntc-templates/blob/master/tests/cisco_nxos/show_cdp_neighbors_detail/cisco_nxos_show_cdp_neighbors_detail.raw
NXOS_CDP = """----------------------------------------
Device ID:dc-sw-02(FDO00000001)
System Name: dc-sw-02

Interface address(es):
    IPv4 Address: 10.0.5.2
Platform: N9K-C9372TX, Capabilities: Router Switch IGMP Filtering Supports-STP-Dispute
Interface: Ethernet1/1, Port ID (outgoing port): Ethernet1/2
Holdtime: 130 sec

Version:
Cisco Nexus Operating System (NX-OS) Software, Version 7.0(3)I5(1)

Advertisement Version: 2
Mgmt address(es):
    IPv4 Address: 192.0.2.12
"""


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_cdp_prefers_the_management_address(newline):
    text = NXOS_CDP.replace("\n", newline)
    [n] = p.cdp(text)
    assert (n["remote"], n["address"], n["platform"]) == ("dc-sw-02", "192.0.2.12", "N9K-C9372TX")
    assert n["capabilities"][:2] == ["Router", "Switch"] and "NX-OS" in n["description"]
    [n] = p.cdp(text.split("Mgmt address")[0])
    assert n["address"] == "10.0.5.2"
    [n] = p.cdp(text.replace("192.0.2.12", "0.0.0.0"))
    assert n["address"] == "10.0.5.2"


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_lldp_gives_address_enabled_capabilities_and_description(newline):
    # Both layouts follow public ntc-templates test samples, cisco_ios and arista_eos show_lldp_neighbors_detail:
    # https://github.com/networktocode/ntc-templates/tree/master/tests
    # Arista's system description is also in https://www.arista.com/en/um-eos/eos-link-layer-discovery-protocol
    ios = ("Local Intf: Gi1/0/1\nChassis id: aabb.cc00.0100\nPort id: Gi0/1\nSystem Name: acc-sw-02.lab.example\n\n"
           "System Description: \nCisco IOS Software, C2960X Software, Version 15.2(7)E\nCompiled by someone\n\n"
           "Time remaining: 96 seconds\nSystem Capabilities: B,R\nEnabled Capabilities: B\n"
           "Management Addresses:\n    IP: 10.0.0.22\nVlan ID: 1\n")
    [n] = p.lldp(ios.replace("\n", newline))
    assert (n["address"], n["capabilities"], n["platform"]) == ("10.0.0.22", ["B"], "")
    assert n["description"] == "Cisco IOS Software, C2960X Software, Version 15.2(7)E Compiled by someone"
    eos = ('Interface Ethernet1 detected 1 LLDP neighbors:\n\n  Neighbor 001c.7300.0001/"Ethernet2", age 12 seconds\n'
           '  - Port ID     : "Ethernet2"\n  - System Name: "leaf-02.lab"\n'
           '  - System Description: "Arista Networks EOS version 4.13.2F running on an Arista Networks DCS-7150S-64-CL"\n'
           "  - System Capabilities : Bridge, Router\n    Enabled Capabilities: Bridge, Router\n"
           "  - Management Address Subtype: IPv4 (1)\n    Management Address        : 10.0.0.32\n")
    [n] = p.lldp(eos.replace("\n", newline))
    assert (n["address"], n["capabilities"]) == ("10.0.0.32", ["B", "R"])
    assert n["description"].startswith("Arista Networks EOS version 4.13.2F")


def test_vlan_brief_wrapped_ports_and_reserved_vlans():
    v = p.vlans(textwrap.dedent(topo_fixture.FILES[("hq", "dist-sw-01")]["show-vlan-brief.txt"]))
    assert sorted(v) == [1, 10, 20]                       # 1002 left out
    assert v[10]["ports"][-1] == "Ethernet3/0"            # from the continuation line
    assert len(v[10]["ports"]) == 5


def test_trunk_allowed_and_native():
    t = p.trunks(textwrap.dedent(topo_fixture.FILES[("hq", "dist-sw-01")]["show-interfaces-trunk.txt"]))
    assert t == {"Ethernet1/0": {"native": "99", "allowed": "10,20"}}


def test_etherchannel_members():
    e = p.etherchannels(textwrap.dedent(topo_fixture.FILES[("hq", "core-sw-01")]["show-etherchannel-summary.txt"]))
    assert e == {"Port-channel1": {"protocol": "LACP", "flags": "SU", "members": ["Ethernet0/1", "Ethernet0/2"]}}


def test_fortios_ips_ignore_nested_config():
    ips = p.fortios_ips(textwrap.dedent(topo_fixture.FILES[("hq", "fw-01")]["show.txt"]))
    assert sorted(ips) == ["port1", "port2", "port3"]
    assert p.fortios_descriptions(textwrap.dedent(topo_fixture.FILES[("hq", "fw-01")]["show.txt"])) == {"port2": "outside"}


# from the lab's Check Point R82.10, shortened; the alias, the tunnel and the broken line are HAND-WRITTEN
GAIA = """set interface eth0 comments "MGMT"
set interface eth0 state on
set interface eth0 ipv4-address 192.0.2.10 mask-length 24
set interface eth1 comments "TO-FORTIGATE"
set interface eth1 ipv4-address 198.51.100.9 mask-length 30
set interface lo ipv4-address 127.0.0.1 mask-length 8
set interface eth1 ipv4-address 198.51.100.9 mask-length 30
add interface eth1 alias 203.0.113.5/24
set interface eth2 ipv4-address not-an-address mask-length 24
add vpn tunnel 1 type numbered local 10.9.0.1 remote 10.9.0.2 peer fw-01
"""


def test_gaia_addresses_and_comments():
    assert {k: [str(i) for i, _ in v] for k, v in p.gaia_ips(GAIA).items()} == {
        "eth0": ["192.0.2.10/24"], "eth1": ["198.51.100.9/30", "203.0.113.5/24"], "vpnt1": ["10.9.0.1/32"]}
    assert p.gaia_comments(GAIA) == {"eth0": "MGMT", "eth1": "TO-FORTIGATE"}


def test_a_check_point_is_a_firewall_linked_by_its_subnet(tmp_path):
    repo = topo_fixture.build(tmp_path)
    for old in (repo / "hq" / "fw-01").iterdir():
        old.unlink()
    (repo / "hq" / "fw-01" / "show-configuration.txt").write_text(GAIA.replace("51.100.9 ", "51.100.10 "), encoding="utf-8")
    t = topology.build_links(topology.read_snapshot(repo))
    assert t["devices"]["fw-01"]["role"] == "firewall"
    assert link(t, "fw-01", "edge-rtr-01")["note"] == "198.51.100.8/30"


# ---------- links ----------
def test_subnet_links_find_what_discovery_cannot(tmp_path):
    t = topo_of(tmp_path)
    fw_edge = link(t, "fw-01", "edge-rtr-01")
    assert fw_edge["kind"] == topology.SUBNET and fw_edge["note"] == "198.51.100.8/30"
    assert link(t, "fw-01", "core-sw-01")["kind"] == topology.SUBNET
    assert link(t, "br1-rtr-01", "edge-rtr-01")["kind"] == topology.TUNNEL


def test_management_vrf_and_lans_make_no_links(tmp_path):
    t = topo_of(tmp_path)
    assert not [l for l in t["links"] if "192.168.1" in l["note"]]


def test_port_channel_is_one_link_listing_members(tmp_path):
    l = link(topo_of(tmp_path), "core-sw-01", "dist-sw-01")
    assert (l["a_intf"], l["b_intf"]) == ("Port-channel1", "Port-channel1")
    assert sorted(l["members"]) == [("Ethernet0/1", "Ethernet0/1"), ("Ethernet0/2", "Ethernet0/2")]
    assert l["kind"] == topology.NEIGHBOR


def test_lldp_link_and_unknown_neighbor(tmp_path):
    t = topo_of(tmp_path)
    assert link(t, "dist-sw-01", "acc-sw-01")["sources"] == {topology.NEIGHBOR}
    assert t["unknown_neighbors"] == ["mystery-ap"]
    assert t["devices"]["mystery-ap"]["in_inventory"] is False


def test_unlinked_device_is_kept(tmp_path):
    t = topo_of(tmp_path)
    assert topology.unlinked(t) == ["lonely-sw-01"]
    assert "lonely-sw-01" in t["devices"]


def test_roles_from_inventory_name_and_platform(tmp_path):
    d = topo_of(tmp_path)["devices"]
    assert (d["core-sw-01"]["role"], d["core-sw-01"]["role_source"]) == ("core", "inventory")
    assert d["dist-sw-01"]["role"] == "distribution" and "guessed" in d["dist-sw-01"]["role_source"]
    assert d["fw-01"]["role"] == "firewall"
    assert d["lonely-sw-01"]["role"] is None


def test_no_subnet_leaves_firewall_unlinked(tmp_path):
    repo = topo_fixture.build(tmp_path)
    t = topology.build_links(topology.read_snapshot(repo), subnets=False)
    assert "fw-01" in topology.unlinked(t)


def test_site_filter(tmp_path):
    t = topo_of(tmp_path, site="br1")
    assert sorted(t["devices"]) == ["br1-rtr-01", "lonely-sw-01"]


def test_device_without_cdp_or_lldp_is_a_gap(tmp_path):
    gaps = {g["device"]: g["gap"] for g in topo_of(tmp_path)["gaps"]}
    assert "no CDP or LLDP" in gaps["fw-01"]


# ---------- spreadsheet ----------
def test_csv_without_header(tmp_path):
    f = tmp_path / "links.csv"
    f.write_text("sw-a,Gi1/0/1,Gi1/0/2,sw-b\n", encoding="utf-8")
    t = topology.new()
    assert topology.read_csv(t, f) == 1
    l = t["links"][0]
    assert (l["a"], l["a_intf"], l["b_intf"], l["b"]) == ("sw-a", "GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "sw-b")


def test_csv_header_and_optional_columns(tmp_path):
    f = tmp_path / "links.csv"
    f.write_text("Site,Device A,Port A,Port B,Device B,VLAN,Description\n"
                 "hq,sw-a,Gi1/0/1,Gi1/0/2,sw-b,10,uplink\n", encoding="utf-8")
    t = topology.new()
    topology.read_csv(t, f)
    assert t["links"][0]["note"] == "uplink | VLAN 10"
    assert t["devices"]["sw-a"]["site"] == "hq"


def test_csv_row_without_ports_joins_existing_link(tmp_path):
    t = topo_of(tmp_path)
    f = tmp_path / "links.csv"
    f.write_text("fw-01,,,edge-rtr-01\n", encoding="utf-8")
    topology.read_csv(t, f)
    assert link(t, "fw-01", "edge-rtr-01")["sources"] == {topology.SUBNET, topology.SPREADSHEET}


def read_sheet(tmp_path, text):
    f = tmp_path / "links.csv"
    f.write_text(text, encoding="utf-8")
    t = topology.new()
    n = topology.read_csv(t, f)
    return t, n


def ends(t):
    return sorted((l["a"], l["a_intf"], l["b_intf"], l["b"]) for l in t["links"])


# The sheet that drew header words as devices before 0.3.4: its columns are all known now.
FIELD_SHEET = ("Notes, Remote Hostname, Local Interface, Site, Local Device, Remote Port\n"
               "uplink,hq-dist-sw-01,Et0/2,hq,hq-core-sw-01,Et0/1\n"
               "ap,branch1-ap-01,Et0/3,branch1,branch1-sw-01,eth0\n")


def test_csv_field_sheet_maps_by_name(tmp_path):
    t, n = read_sheet(tmp_path, FIELD_SHEET)
    assert n == 2 and sorted(t["devices"]) == ["branch1-ap-01", "branch1-sw-01", "hq-core-sw-01", "hq-dist-sw-01"]
    assert ("hq-core-sw-01", "Ethernet0/2", "Ethernet0/1", "hq-dist-sw-01") in ends(t)
    assert t["devices"]["hq-core-sw-01"]["site"] == "hq"
    sheet = t["spreadsheets"][0]
    assert sheet["columns"]["b"] == "Remote Hostname" and sheet["columns"]["description"] == "Notes"


@pytest.mark.parametrize("header", [
    "Hostname,Interface,Neighbor Interface,Neighbor",
    "A-End,A-End Port,Z-End Port,Z-End",
    "Local Device,Local Interface,Remote Interface,Remote Hostname",
    "device,port,port,device",
    "Source,Source Port,Destination Port,Destination",
    "Switch,Port,Port,Switch",
])
def test_csv_header_synonyms(tmp_path, header):
    t, n = read_sheet(tmp_path, f"{header}\nsw-a,Gi1/0/1,Gi1/0/2,sw-b\n")
    assert n == 1 and ends(t) == [("sw-a", "GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "sw-b")]


def test_csv_header_case_and_spaces(tmp_path):
    t, _ = read_sheet(tmp_path, "  DEVICE_A , Port-A ,port   b,  Device B  \nsw-a,Gi1/0/1,Gi1/0/2,sw-b\n")
    assert ends(t) == [("sw-a", "GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "sw-b")]


def test_csv_header_columns_in_any_order(tmp_path):
    t, _ = read_sheet(tmp_path, "Remote Port,Speed,Remote Device,Local Port,Local Device\n"
                                "Gi1/0/2,1G,sw-b,Gi1/0/1,sw-a\n")
    assert ends(t) == [("sw-a", "GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "sw-b")]
    assert t["links"][0]["note"] == "1G"


@pytest.mark.parametrize("text, missing", [
    # nothing known, and the first row is not a link row (no digit): never drawn as devices
    ("Cable,From Box,From Jack,To Box,To Jack,Owner\nC1,sw-a,Gi1/0/1,sw-b,Gi1/0/2,net\n",
     ["device A", "port A", "port B", "device B"]),
    # some columns known, required ones not
    ("Switch A,Uplink,Downlink,Access Point\nsw-a,Gi1/0/1,eth0,ap-01\n",
     ["port A", "port B", "device B"]),
    ("Notes,Remote Hostname,Uplink,Site,Box,Remote Port\nx,sw-b,Gi1/0/1,hq,sw-a,Gi1/0/2\n",
     ["device A", "port A"]),
    ("device_a,device_b\nsw-a,sw-b\n", ["port A", "port B"]),
])
def test_csv_unknown_headers_are_rejected(tmp_path, text, missing):
    with pytest.raises(topology.CsvLayoutError) as e:
        read_sheet(tmp_path, text)
    assert e.value.missing == missing
    assert e.value.headers == [c.strip() for c in text.splitlines()[0].split(",")]
    assert "device,port,port,device" in str(e.value) and "Nothing was drawn" in str(e.value)


def test_csv_rejection_adds_nothing(tmp_path):
    t = topo_of(tmp_path)
    before = (sorted(t["devices"]), len(t["links"]))
    f = tmp_path / "bad.csv"
    f.write_text("Notes,Remote Hostname,Uplink\nx,sw-b,Gi1/0/1\n", encoding="utf-8")
    with pytest.raises(topology.CsvLayoutError):
        topology.read_csv(t, f)
    assert (sorted(t["devices"]), len(t["links"])) == before


def test_csv_headerless_wider_than_four_is_rejected(tmp_path):
    with pytest.raises(topology.CsvLayoutError, match="more than four"):
        read_sheet(tmp_path, "sw-a,Gi1/0/1,Gi1/0/2,sw-b\nsw-c,Gi1/0/1,Gi1/0/2,sw-d,uplink\n")


def test_csv_headerless_positional_rows(tmp_path):
    t, n = read_sheet(tmp_path, "sw-a,Gi1/0/1,Gi1/0/2,sw-b\nsw-b,Gi1/0/3,eth0,ap-01\nsw-a,,,fw-01\n")
    assert n == 3 and t["spreadsheets"][0]["header"] is False
    assert sorted(t["devices"]) == ["ap-01", "fw-01", "sw-a", "sw-b"]


def test_csv_two_columns_for_one_end_is_rejected(tmp_path):
    with pytest.raises(topology.CsvLayoutError, match="two columns are device A"):
        read_sheet(tmp_path, "Device A,Local Device,Port A,Port B,Device B\nx,sw-a,Gi1,Gi2,sw-b\n")


def test_csv_binary_file_is_rejected(tmp_path):
    f = tmp_path / "links.xlsx"
    f.write_bytes(b"PK\x03\x04\x14\x00\x06\x00\x08\x00\x00\x00!\x00\xff\xfe\x80\x81")
    with pytest.raises(topology.CsvLayoutError, match="not a text CSV"):
        topology.read_csv(topology.new(), f)


# ---------- spanning tree and routing (lab-tested output: Cisco IOL rapid-PVST, OSPF, eBGP; FortiOS 7) ----------
STP_ROOT = """VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    4106
             Address     aabb.cc00.7700
             This bridge is the root
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec

  Bridge ID  Priority    4106   (priority 4096 sys-id-ext 10)
             Address     aabb.cc00.7700
             Aging Time  300 sec

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Et1/0               Desg FWD 100       128.5    P2p
"""
STP_ACCESS = """VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    4106
             Address     aabb.cc00.7700
             Cost        100
             Port        2 (Ethernet0/1)
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec

  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)
             Address     aabb.cc00.0100
             Aging Time  300 sec

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Et0/1               Root FWD 100       128.2    P2p
Et0/2               Altn BLK 100       128.3    P2p
Et0/3               Desg FWD 100       128.4    P2p Edge


VLAN0020
  Spanning tree enabled protocol rstp
  Root ID    Priority    4116
             Address     aabb.cc00.9900
             Cost        100
             Port        3 (Ethernet0/2)
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec

  Bridge ID  Priority    32788  (priority 32768 sys-id-ext 20)
             Address     aabb.cc00.0100
             Aging Time  300 sec

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Et0/1               Altn BLK 100       128.2    P2p
Et0/2               Root FWD 100       128.3    P2p
"""


def test_spanning_tree_reads_root_ports_and_blocking():
    s = p.spanning_tree(STP_ACCESS)
    assert s["mode"] == "rstp" and set(s["instances"]) == {"VLAN0010", "VLAN0020"}
    v10 = s["instances"]["VLAN0010"]
    assert not v10["root_self"] and v10["root"] == (4106, "aabb.cc00.7700")
    assert v10["bridge"] == (32778, "aabb.cc00.0100") and v10["root_port"] == "Ethernet0/1"
    assert v10["ports"]["Ethernet0/2"] == {"role": "alternate", "state": "BLK", "cost": 100}
    assert p.spanning_tree(STP_ROOT)["instances"]["VLAN0010"]["root_self"]


def test_spanning_tree_no_instance_is_read_not_missing():
    s = p.spanning_tree("No spanning tree instance exists.\n")
    assert s["none"] and not s["instances"]


def test_ospf_neighbors_cisco_and_fortios():
    cisco = """Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.10       0   FULL/  -        -- 198.51.100.10   Ethernet0/1
10.255.0.9        1   2WAY/DROTHER    00:00:31    10.0.1.2        Tunnel0
"""
    forti = """OSPF process 0, VRF default(0):
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.2        1   Full/ -         --:--:--    10.0.0.14       port3
"""
    assert p.ospf_neighbors(cisco) == [
        {"rid": "10.255.0.10", "state": "FULL", "address": "198.51.100.10", "intf": "Ethernet0/1"},
        {"rid": "10.255.0.9", "state": "2WAY", "address": "10.0.1.2", "intf": "Tunnel0"}]
    assert p.ospf_neighbors(forti) == [{"rid": "10.255.0.2", "state": "FULL", "address": "10.0.0.14", "intf": "port3"}]


def test_ospf_areas_cisco_brief_and_fortios():
    brief = """Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C
Lo0          1     0               10.255.0.1/32      1     LOOP  0/0
Et0/1        1     0.0.0.10        198.51.100.9/30    10    P2P   1/1
"""
    forti = """port2 is up, line protocol is up
  Internet Address 198.51.100.10/30, Area 0.0.0.0, MTU 1500
"""
    assert p.ospf_areas(brief) == {"Loopback0": "0", "Ethernet0/1": "10"}
    assert p.ospf_areas(forti) == {"port2": "0"}


def test_bgp_summary_states_and_wrapped_ipv6():
    text = """For address family: IPv4 Unicast
BGP router identifier 10.255.0.1, local AS number 65010
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
198.51.100.1    4        64500      12      13        5    0    0 00:10:11        3
198.51.100.5    4        64501       0       0        1    0    0 never    Idle (Admin)
10.255.0.2      4        65010       0       0        1    0    0 never    Active

For address family: IPv6 Unicast
BGP router identifier 10.255.0.1, local AS number 65010
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
2001:DB8::1
                4        64500       5       5        1    0    0 00:01:00        2
"""
    b = p.bgp_summary(text)
    assert b["asn"] == "65010" and b["rid"] == "10.255.0.1"
    assert [(x["address"], x["state"], x["prefixes"]) for x in b["peers"]] == [
        ("198.51.100.1", "Established", 3), ("198.51.100.5", "Idle (Admin)", None),
        ("10.255.0.2", "Active", None), ("2001:DB8::1", "Established", 2)]
    assert p.bgp_summary("% BGP not active\n")["peers"] == []
    committed = "198.51.100.1    4        64500  (counters) -- 3\n"     # network-snapshot's cleaned form
    assert p.bgp_summary(committed)["peers"][0]["prefixes"] == 3


def test_eigrp_neighbors_and_static_routes():
    eigrp = """EIGRP-IPv4 Neighbors for AS(100)
H   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq
                                                   (sec)         (ms)       Cnt Num
0   10.0.0.2                Et0/0                    13 00:01:02    1   100  0  3
"""
    assert p.eigrp_neighbors(eigrp) == [{"asn": "100", "address": "10.0.0.2", "intf": "Ethernet0/0"}]
    cfg = "ip route 0.0.0.0 0.0.0.0 198.51.100.5\nip route vrf MGMT 0.0.0.0 0.0.0.0 192.168.1.1\n"
    assert p.static_routes(cfg, ("MGMT",)) == 1


def _routed(t, name, ips, **kw):
    import ipaddress
    d = topology._device(name, "hq", "cisco_ios", {"name": name, "_inventory": True})
    d["ips"] = {i: [(ipaddress.ip_interface(a), "")] for i, a in ips.items()}
    d.update(kw)
    t["devices"][name] = d
    return d


def test_routing_merges_both_ends_and_names_outside_peers():
    import ipaddress
    t = topology.new()
    _routed(t, "edge", {"Ethernet0/1": "198.51.100.9/30", "Ethernet0/0": "203.0.113.2/30",
                        "Loopback0": "10.255.0.1/32"},
            ospf=[{"rid": "10.255.0.10", "state": "FULL", "address": "198.51.100.10", "intf": "Ethernet0/1"}],
            ospf_areas={"Ethernet0/1": "0"},
            bgp={"asn": "65010", "rid": "10.255.0.1", "peers": [
                {"address": "203.0.113.1", "asn": "64500", "state": "Established", "prefixes": 3, "af": "IPv4 Unicast"},
                {"address": "10.255.0.2", "asn": "65010", "state": "Active", "prefixes": None, "af": "IPv4 Unicast"}]})
    _routed(t, "fw", {"port2": "198.51.100.10/30"},
            ospf=[{"rid": "10.255.0.1", "state": "FULL", "address": "198.51.100.9", "intf": "port2"}],
            ospf_areas={"port2": "0"})
    _routed(t, "core", {"Loopback0": "10.255.0.2/32"},
            bgp={"asn": "65010", "rid": "10.255.0.2", "peers": [
                {"address": "10.255.0.1", "asn": "65010", "state": "Active", "prefixes": None, "af": "IPv4 Unicast"}]})
    r = topology.control.routing(t)
    ospf = r["subnets"][ipaddress.ip_network("198.51.100.8/30")]
    assert len(ospf) == 1 and ospf[0]["short"] == "OSPF area 0" and ospf[0]["ok"] and len(ospf[0]["ends"]) == 2
    isp = r["subnets"][ipaddress.ip_network("203.0.113.0/30")][0]
    assert isp["short"] == "eBGP 65010-64500"
    assert "203.0.113.1 AS 64500: Established, 3 prefixes received" in isp["ends"][0]
    ibgp = r["sessions"][0]
    assert (ibgp["a"], ibgp["b"]) == ("core", "edge") and ibgp["short"] == "iBGP AS 65010 (Active)"
    assert not ibgp["ok"]


def test_spanning_tree_model_root_by_mac_and_blocked_ports():
    t = topology.new()
    for name, text in (("dist", STP_ROOT), ("acc", STP_ACCESS)):
        d = topology._device(name, "hq", "cisco_ios", {"name": name, "_inventory": True})
        d["stp"], d["vlans"] = p.spanning_tree(text), {10: {"name": "USERS", "status": "active", "ports": []}}
        t["devices"][name] = d
    s = topology.control.spanning_tree(t)
    assert s["root_of"] == {"dist": ["VLAN0010"]}
    assert s["roots"]["VLAN0020"]["device"] is None and s["outside"] == ["VLAN0020"]     # root not in the snapshot
    assert s["blocked"] == {("acc", "Ethernet0/2"): ["VLAN0010"], ("acc", "Ethernet0/1"): ["VLAN0020"]}
    assert topology.control.instances_text(["VLAN0010", "VLAN0020"]) == "VLANs 10, 20"
    assert topology.control.instances_text(["VLAN0010", "VLAN0020"], ["VLAN0010", "VLAN0020"]) == "all VLANs"


def test_missing_stp_and_routing_output_are_coverage_gaps(tmp_path):
    repo = topo_fixture.build(tmp_path)
    cfg = repo / "hq" / "edge-rtr-01" / "show-running-config-view-full.txt"
    cfg.write_text(cfg.read_text(encoding="utf-8") + "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n",
                   encoding="utf-8")
    t = topology.read_snapshot(repo, yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8")))
    gaps = {(g["device"], g["gap"]) for g in t["gaps"]}
    assert ("dist-sw-01", "no spanning-tree output saved") in gaps          # a switch with VLANs
    assert ("edge-rtr-01", "OSPF is configured but no OSPF neighbor output was saved") in gaps
    assert not any(d == "br1-rtr-01" and "spanning" in g for d, g in gaps)   # a router: no VLANs, no STP gap
