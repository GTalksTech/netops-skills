"""network-setup's identify: a platform, hostname and serial number from text a device sent. Every
sample names its source. "ntc:" is a test sample from the public ntc-templates project, sent in by its
users, not a vendor document: https://github.com/networktocode/ntc-templates/tree/master/tests
Samples are shortened, and names and serial numbers are replaced.
Run: python -m pytest (repo root)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import discover  # noqa: E402
import devicelogin  # noqa: E402
import identify  # noqa: E402

LAB = Path(__file__).resolve().parents[2] / "network-vuln-scan" / "tests" / "fixtures" / "lab-v2"
PLATFORMS = Path(__file__).resolve().parents[2] / "network-snapshot" / "platforms"
# ntc: cisco_nxos/show_version/cisco_nxos_show_version6.raw
NXOS = ("Cisco Nexus Operating System (NX-OS) Software\nTAC support: http://www.cisco.com/tac\nSoftware\n"
        "  BIOS: version 07.71\n  NXOS: version 10.3(6) [Maintenance Release]\n"
        "Hardware\n  cisco Nexus9000 C93108TC-EX chassis\n  Processor Board ID FDO00000001\n")
# https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/S/asa-command-ref-S/m_show_u-show_z.html
ASA = ("Cisco Adaptive Security Appliance Software Version 8.4(1)\n"
       "Hardware:   ASA5520, 512 MB RAM, CPU Pentium 4 Celeron 2000 MHz\nSerial Number: JMX00000001\n")
# ntc: cisco_xr/show_version/cisco_xr_show_version2.raw
XR = "Cisco IOS XR Software, Version 6.5.1\n"
# unconfirmed: written from memory
FTD = ("-----[ ftd-01 ]-----\nModel : Cisco Firepower Threat Defense for VMware (75) Version 7.0.1\n"
       "Cisco Adaptive Security Appliance Software Version 9.16(2)\n")


@pytest.mark.parametrize("text, platform", [
    # ntc: cisco_ios/show_version/cisco_ios_show_version5.raw (the lab's own output is tested below)
    ("Cisco IOS XE Software, Version 16.12.04\nCisco IOS Software [Gibraltar], Catalyst L3 Switch Software", "cisco_ios"),
    (NXOS, "cisco_nxos"),
    (ASA, "cisco_asa"),
    (XR, None),
    (FTD, None),
    # ntc: arista_eos/show_version/arista_eos_show_version2.raw
    ("Arista CCS-720XP-24ZY4-F\nHardware version: 11.00\nSerial number: JPE00000001\n", "arista_eos"),
    # ntc: juniper_junos/show_version/juniper_junos_show_version_srx_cluster.raw
    ("Hostname: lab\nModel: srx1500\nJunos: 19.4R3-S1.3\n", "juniper_junos"),
    # ntc: juniper_junos/show_version/juniper_junos_show_version_ex.raw (an older one, with no "Junos:" line)
    ("Hostname: lab\nModel: ex4550-32f\nJUNOS EX  Software Suite [13.2X51-D35.3]\n", "juniper_junos"),
    # https://docs.fortinet.com/document/fortigate/6.0.0/cli-reference/869664/system-status (with a small g)
    ("Version: Fortigate-620B v4.0,build0271,100330 (MR2)\nSerial-Number: FG600B0000000001\n", "fortinet"),
    # ntc: fortinet/get_system_status/fortinet_get_system_status.raw
    ("Version: FortiGate-1500D v6.0.7,build0302,191112 (GA)\nSerial-Number: FG1K500000000001\n", "fortinet"),
    # https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics
    ("hostname: PA-850\nserial: 000000000001\nsw-version: 9.0.0-c300\napp-version: 8114-5254\n", "paloalto_panos"),
    # https://arubanetworking.hpe.com/techdocs/AOS-CX/10.14/HTML/fundamentals_4100i-6000-6100/Content/SysHW_cmds/sho-ver-10.htm
    ("ArubaOS-CX\nVersion : RL.10.13.1000S\n", "aruba_aoscx"),
    ("AOS-CX\n", "aruba_aoscx"),      # the same page, its 6100 example
    # ntc: aruba_os/show_version/aruba_os_show_version.raw (an ArubaOS-Switch, in spite of the folder's name)
    ("Image stamp:    /ws/swbuildm/rel_venice_qaoff/code/build/lvm(swbuildm_rel_venice_qaoff_rel_venice)\n"
     "                Mar 26 2018 23:16:08\n                WC.16.05.0007\n                570\nBoot Image:     Primary\n",
     "hp_procurve"),
    # https://dl.dell.com/topicspdf/dell-emc-smartfabric-os10_Users-Guide20_en-us.pdf
    ("Dell EMC Networking OS10 Enterprise\nOS Version: 10.5.2.6\nSystem Type: S5232F-ON\n", "dell_os10"),
    # https://documentation.extremenetworks.com/PDFs/EXOS/EXOS_Quick_Guide.pdf
    ("Switch : 800190-00-02 0000G-00001 Rev 2.0 BootROM: 1.0.5.5 IMG: 12.5.2.6\n"
     "Image : ExtremeXOS version 12.5.2.6 v1252b6 by release-manager\n", "extreme_exos"),
    # lab: evals/lab-check/recordings/checkpoint_gaia-R82.json, show version all
    ("Product version Check Point Gaia R82\nOS build 779\nOS edition 64-bit\n", "checkpoint_gaia"),
    # ntc: extreme_exos/show_version/extreme_exos_show_version_5320_stack.raw
    ("Image   : Extreme Networks Switch Engine version 32.7.1.9 32.7.1.9-patch1-68 by release-manager\n", "extreme_exos"),
    # ntc: huawei_vrp/display_version/huawei_vrp_display_version5.raw
    ("Huawei Versatile Routing Platform Software\nVRP (R) software, Version 5.170 (S7700 V200R010C00SPC600)\n", "huawei_vrp"),
    # "show system information": https://infocenter.nokia.com/public/7750SR207R1A/topic/com.sr.basic/html/system_show_cli.html
    ("System Name : Dut-F\nSystem Type : 7750 SR-7 7450 ESS-7\nSystem Version : B-6.0.B1-6\n", "nokia_sros"),
    # https://infocenter.nokia.com/public/7750SR140R1/topic/com.sr.basic/html/cli_usage.html (its "history" example)
    ("TiMOS-B-0.0.I2016 both/i386 ALCATEL ESS 7450 Copyright (c) 2000-2008 Alcatel-Lucent\n", "nokia_sros"),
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
    # the lab: hq-edge-rtr-01's CDP neighbor
    ("Linux Unix", "Cisco IOS Software [IOSXE], Linux Software (X86_64BI_LINUX-ADVENTERPRISEK9-M)", "cisco_ios"),
    # ntc: cisco_nxos/show_cdp_neighbors_detail/cisco_nxos_show_cdp_neighbors_detail.raw
    ("N9K-C9372TX", "Cisco Nexus Operating System (NX-OS) Software, Version 7.0(3)I5(1)", "cisco_nxos"),
    ("N9K-C9372TX", "", "cisco_nxos"),
    # ntc: cisco_ios/show_lldp_neighbors_detail/cisco_ios_show_lldp_neighbors_detail2.raw
    ("", "Cisco NX-OS(tm) n7700, Software (n7700-s2-dk9), Version 6.2(10), RELEASE SOFTWARE", "cisco_nxos"),
    # ntc: cisco_ios/show_cdp_neighbors_detail/cisco_ios_show_cdp_neighbors_detail.raw
    ("cisco WS-C2960-8TC-L", "", "cisco_ios"),
    # ntc: a platform value in the cisco_nxos/show_cdp_neighbors_detail samples
    ("C9300-48UXM", "", "cisco_ios"),
    # ntc: the platform from cisco_xr/show_cdp_neighbors_detail, the version text from cisco_xr/show_version
    ("cisco ASR9K Series", "Cisco IOS XR Software, Version 6.5.1", None),
    # unconfirmed: written from memory
    ("AIR-CT5520-K9", "Manufacturer's Name: Cisco Systems Inc. Product Name: Cisco Controller", None),
    # https://www.arista.com/en/um-eos/eos-link-layer-discovery-protocol
    ("", "Arista Networks EOS version 4.13.2F running on an Arista Networks DCS-7150S-64-CL", "arista_eos"),
    # ntc: huawei_vrp/display_lldp_neighbor (what a Juniper told a Huawei switch)
    ("", "Juniper Networks, Inc. qfx5120-48y-8c Ethernet Switch, kernel JUNOS 23.4R2-S3.9, Build date: 2024-11-19", "juniper_junos"),
    ("", "Juniper Networks, Inc. mx104 , version 13.3R1.8 Build date: 2014-04-09 22:21:10 UTC", "juniper_junos"),
    # ntc: paloalto_panos/show_lldp_neighbors_all/paloalto_panos_show_lldp_neighbors_all.raw
    ("", "Palo Alto Networks PA-3400 series firewall", "paloalto_panos"),
    # ntc: aruba_aoscx/show_lldp_neighbors-info_detail/show_lldp_neighbors-info_detail.raw
    ("", "Aruba JL635A  GL.10.13.1050", "aruba_aoscx"),
    ("", "Aruba JL319A 2930M-24G Switch, revision WC.16.11.0021, ROM WC.17.02.0007", "hp_procurve"),
    # ntc: brocade_netiron/show_lldp_neighbors_detail/brocade_netiron_show_lldp_neighbors_detail.raw
    ("", "ProCurve J9145A 2910al-24G Switch, revision W.14.", "hp_procurve"),
    # ntc: huawei_vrp/display_lldp_neighbor/huawei_vrp_display_lldp_neighbor1.raw
    ("", "Huawei Switch S6730-S24X6Q Huawei Versatile Routing Platform Software VRP (R) software, Version 5.170", "huawei_vrp"),
    # No source found for what these four tell a neighbor. Unconfirmed: written from memory
    ("", "FortiGate-60F v7.2.5,build1517,230606 (GA.F)", "fortinet"),
    ("", "Dell EMC Networking OS10 Enterprise. OS Version: 10.5.2.6", "dell_os10"),
    ("", "ExtremeXOS (X450G2-24t-10G4) version 22.4.1.4 by release-manager", "extreme_exos"),
    ("", "TiMOS-C-20.10.R3 cpm/x86_64 Nokia 7750 SR Copyright (c)", "nokia_sros"),
    ("", "Ubuntu 22.04 LTS Linux 5.15.0", None),
])
def test_platform_from_what_a_neighbor_advertised(platform, description, expected):
    assert identify.from_neighbor(platform, description) == expected


# The *A:name>config# form is in Nokia's CLI guide:
# https://infocenter.nokia.com/public/7750SR140R1/topic/com.sr.basic/html/cli_usage.html
# The other prompts that are not Cisco's are unconfirmed: written from memory.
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
    ("cp-gw-01> ", "checkpoint_gaia", "cp-gw-01"),
    ("asa-01/pri/act>", "cisco_asa", "asa-01"),
    ("\x1b[24;1H\x1b[2KHP-2530# ", "hp_procurve", "HP-2530"),
    ("$(reboot)#", None, None),
    ("", None, None),
])
def test_hostname_from_a_prompt(prompt, platform, name):
    assert identify.hostname(prompt, platform) == name


def test_serial_number_where_there_is_one():
    assert identify.serial(NXOS) == "FDO00000001"
    assert identify.serial(ASA) == "JMX00000001"
    # ntc: arista_eos/show_version/arista_eos_show_version.raw (a virtual switch has none)
    assert identify.serial("Serial number:       \nSystem MAC address:  5001.0002.0003\n") is None
    assert identify.serial("Junos: 21.4R3.15\n") is None


def test_every_platform_profile_says_what_its_discovery_rests_on():
    assert set(identify.DISCOVERY) == {f.stem for f in PLATFORMS.glob("*.yaml")}
    sources = {"lab output", "documented output", "public sample output", "unconfirmed"}
    for status in identify.DISCOVERY.values():
        assert set(status) == {"version", "neighbor", "neighbors"}
        assert {status["version"], status["neighbor"]} <= sources
        assert status["neighbors"] in ("yes", "not yet", "none")


def test_neighbors_are_yes_exactly_where_discover_can_read_them():
    for name, status in identify.DISCOVERY.items():
        usable, _ = discover.neighbor_commands(devicelogin.load_profile(name))
        assert (status["neighbors"] == "yes") == bool(usable), name


def test_the_readme_table_says_what_the_code_says():
    readme = (Path(__file__).resolve().parents[3] / "README.md").read_text(encoding="utf-8")
    for name, s in identify.DISCOVERY.items():
        cells = " | ".join(s[k].capitalize() for k in ("version", "neighbor", "neighbors"))
        assert f"(`{name}`) | {cells} |" in readme, name
