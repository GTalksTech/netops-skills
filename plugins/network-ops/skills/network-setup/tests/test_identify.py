"""network-setup's identify: a platform, hostname and serial number from text a device sent. The Cisco
IOS samples come from the lab; the others follow the formats in each vendor's documentation.
Run: python -m pytest (repo root)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import identify  # noqa: E402

LAB = Path(__file__).resolve().parents[2] / "network-vuln-scan" / "tests" / "fixtures" / "lab-v2"
NXOS = ("Cisco Nexus Operating System (NX-OS) Software\nTAC support: http://www.cisco.com/tac\nSoftware\n"
        "  NXOS: version 9.3(5)\nHardware\n  cisco Nexus9000 C93180YC-EX chassis\n  Processor Board ID FDO00000001\n")
ASA = ("Cisco Adaptive Security Appliance Software Version 9.16(4)\nHardware:   ASA5516\nSerial Number: JAD00000001\n")
XR = "Cisco IOS XR Software, Version 7.3.2\nCopyright (c) 2013-2021 by Cisco Systems, Inc.\n"
FTD = ("-----[ ftd-01 ]-----\nModel : Cisco Firepower Threat Defense for VMware (75) Version 7.0.1\n"
       "Cisco Adaptive Security Appliance Software Version 9.16(2)\n")


@pytest.mark.parametrize("text, platform", [
    ("Cisco IOS XE Software, Version 17.09.04a\nCisco IOS Software [Cupertino], Catalyst L3 Switch Software", "cisco_ios"),
    (NXOS, "cisco_nxos"),
    (ASA, "cisco_asa"),
    (XR, None),
    (FTD, None),
    ("Arista DCS-7050TX-64-R\nSerial number: JPE00000001\nSoftware image version: 4.30.1F\n", "arista_eos"),
    ("Hostname: ex-01\nModel: ex4300-48t\nJunos: 21.4R3.15\n", "juniper_junos"),
    ("Version: FortiGate-60F v7.2.5,build1517,230606 (GA.F)\nSerial-Number: FGT60F0000000001\n", "fortinet"),
    ("hostname: pa-01\nserial: 012345678901\nsw-version: 10.1.6\napp-version: 8500-7000\n", "paloalto_panos"),
    ("ArubaOS-CX\nVersion      : FL.10.10.1000\n", "aruba_aoscx"),
    ("Image stamp:\n /ws/swbuildm/rel\n Jan 1 2021\n WC.16.08.0001\nBoot Image: Primary\n", "hp_procurve"),
    ("Dell SmartFabric OS10 Enterprise\nOS Version: 10.5.4.0\n", "dell_os10"),
    ("Switch : 800614-00-10 IMG: 22.4.1.4\nImage : ExtremeXOS version 22.4.1.4 by release-manager\n", "extreme_exos"),
    ("Huawei Versatile Routing Platform Software\nVRP (R) software, Version 5.170\n", "huawei_vrp"),
    ("TiMOS-C-20.10.R3 cpm/x86_64 Nokia 7750 SR Copyright (c)\n", "nokia_sros"),
    ("% Invalid input detected at '^' marker.", None),
    ("Linux host 5.15.0 x86_64", None),
    (NXOS + ASA, None),      # fits two platforms: no guess
    ("", None),
])
def test_platform_from_version_output(text, platform):
    assert identify.from_version(text) == platform


def test_the_lab_devices_are_recognized():
    # the edge router's sample has its serial number taken out
    for device, serial in (("hq-edge-rtr-01", None), ("hq-dist-sw-01", "2039927"), ("hq-acc-sw-01", "2039925")):
        text = (LAB / device / "show-version.txt").read_text(encoding="utf-8")
        assert identify.from_version(text) == "cisco_ios"
        assert identify.serial(text) == serial


@pytest.mark.parametrize("platform, description, expected", [
    ("Linux Unix", "Cisco IOS Software [IOSXE], Linux Software (X86_64BI_LINUX-ADVENTERPRISEK9-M)", "cisco_ios"),
    ("N9K-C93180YC-EX", "Cisco Nexus Operating System (NX-OS) Software, Version 9.3(5)", "cisco_nxos"),
    ("N9K-C93180YC-EX", "", "cisco_nxos"),
    ("cisco WS-C2960X-48TS-L", "", "cisco_ios"),
    ("cisco C9300-48P", "", "cisco_ios"),
    ("cisco ASR9K Series", "Cisco IOS XR Software, Version 7.3.2", None),
    ("AIR-CT5520-K9", "Manufacturer's Name: Cisco Systems Inc. Product Name: Cisco Controller", None),
    ("", "Juniper Networks, Inc. ex4300-48t Ethernet Switch, kernel JUNOS 21.4R3.15", "juniper_junos"),
    ("", "Palo Alto Networks PA-400 series firewall", "paloalto_panos"),
    ("", "Aruba JL635A  GL.10.04.0003", "aruba_aoscx"),
    ("", "Aruba JL253A 2930F-24G-4SFP+ Switch, revision WC.16.08.0001, ROM WC.16.01", "hp_procurve"),
    ("", "Ubuntu 22.04 LTS Linux 5.15.0", None),
])
def test_platform_from_what_a_neighbor_advertised(platform, description, expected):
    assert identify.from_neighbor(platform, description) == expected


@pytest.mark.parametrize("prompt, platform, name", [
    ("hq-edge-rtr-01#", None, "hq-edge-rtr-01"),
    ("leaf-01(config)#", None, "leaf-01"),
    ("fw-01 # ", "fortinet", "fw-01"),
    ("{master:0}\nadmin@ex-01> ", "juniper_junos", "ex-01"),
    ("admin@pa-01(active)>", "paloalto_panos", "pa-01"),
    ("*A:pe-01>config#", "nokia_sros", "pe-01"),
    ("[/]\nA:admin@pe-01#", "nokia_sros", "pe-01"),
    ("* X450-01.12 #", "extreme_exos", "X450-01"),
    ("<HUAWEI-01>", "huawei_vrp", "HUAWEI-01"),
    ("asa-01/pri/act>", "cisco_asa", "asa-01"),
    ("\x1b[24;1H\x1b[2KHP-2530# ", "hp_procurve", "HP-2530"),
    ("$(reboot)#", None, None),
    ("", None, None),
])
def test_hostname_from_a_prompt(prompt, platform, name):
    assert identify.hostname(prompt, platform) == name


def test_serial_number_where_there_is_one():
    assert identify.serial(NXOS) == "FDO00000001"
    assert identify.serial(ASA) == "JAD00000001"
    assert identify.serial("Serial number:        \nHardware MAC address: 5001.0002.0003\n") is None
    assert identify.serial("Junos: 21.4R3.15\n") is None
