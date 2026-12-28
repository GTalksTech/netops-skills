"""What people write in a device list, and the platform profile it means (or None: ask).
Run: python -m pytest (repo root)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import platforms  # noqa: E402

SNAPSHOT_PROFILES = Path(__file__).resolve().parents[2] / "network-snapshot" / "platforms"


def test_every_profile_goes_by_its_own_name():
    names = {p.stem for p in SNAPSHOT_PROFILES.glob("*.yaml")}
    assert len(names) == 14 and set(platforms.PROFILES) == names
    assert {n: platforms.from_name(n) for n in names} == {n: n for n in names}


@pytest.mark.parametrize("text, profile", [
    ("ios-xe", "cisco_ios"), ("Cisco IOS", "cisco_ios"), ("Cisco IOS XE 17.9.4a", "cisco_ios"), ("IOS", "cisco_ios"),
    ("Cisco Catalyst 9300", "cisco_ios"), ("cisco ios switch", "cisco_ios"), ("cisco_xe", "cisco_ios"),
    ("nexus", "cisco_nxos"), ("NX-OS", "cisco_nxos"), ("Cisco Nexus 9000", "cisco_nxos"),
    ("Cisco ASA 5506-X", "cisco_asa"), ("asa firewall", "cisco_asa"),
    ("fortigate", "fortinet"), ("FortiGate 60F", "fortinet"), ("FortiOS v7.4.3", "fortinet"),
    ("panos", "paloalto_panos"), ("PAN-OS 11.1", "paloalto_panos"), ("Palo Alto", "paloalto_panos"),
    ("aruba cx", "aruba_aoscx"), ("AOS-CX", "aruba_aoscx"), ("HP ProCurve", "hp_procurve"), ("AOS-S", "hp_procurve"),
    ("junos", "juniper_junos"), ("Juniper", "juniper_junos"), ("arista", "arista_eos"), ("EOS 4.30.1F", "arista_eos"),
    ("Dell OS10", "dell_os10"), ("dell os 10", "dell_os10"), ("Extreme EXOS", "extreme_exos"),
    ("Huawei VRP", "huawei_vrp"), ("Check Point", "checkpoint_gaia"), ("Check Point Gaia R82", "checkpoint_gaia"),
    ("Nokia SR OS", "nokia_sros"), ("SR-OS", "nokia_sros"),
])
def test_what_people_write_finds_its_profile(text, profile):
    assert platforms.from_name(text) == profile


@pytest.mark.parametrize("text", [
    None, "", "  ", "cisco", "Cisco switch", "aruba", "HPE", "dell", "Dell OS9", "extreme", "Extreme EOS", "nokia",
    "IOS XR", "Cisco IOS-XR 7.5", "cisco ftd", "asa with firepower", "FortiSwitch", "fortinet switch",
    "Junos Evolved", "Nexus ACI", "linux", "router", "9300", "cisco ios or nexus",
])
def test_an_unknown_or_ambiguous_platform_is_none(text):
    assert platforms.from_name(text) is None
