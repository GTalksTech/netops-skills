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


def test_lldp_arista_style():
    text = textwrap.dedent("""
        Interface Ethernet1 detected 1 LLDP neighbors:
          Neighbor 001c.7300.0001/"Ethernet2", age 12 seconds
          - Port ID     : "Ethernet2"
          - System Name: "leaf-02.lab"
        """)
    assert p.lldp(text) == [{"remote": "leaf-02", "local_intf": "Ethernet1", "remote_intf": "Ethernet2", "platform": ""}]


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
