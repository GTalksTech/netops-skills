# ============================================================
# Script:       identify.py
# Purpose:      Work out a device's platform profile (the inventory's device_type), its hostname and
#               its serial number from text it sent: what it told a neighbor over CDP or LLDP, the
#               output of a version command, or its CLI prompt.
# Usage:        import identify
#               identify.from_version(text)                      # "cisco_ios", or None when unsure
#               identify.from_neighbor(platform, description)    # the same, from a CDP/LLDP entry
#               identify.unsupported(text)                       # "Cisco IOS XR": known, but no profile
#               identify.hostname("*A:pe-01>config#")            # "pe-01"
#               identify.serial(text)                            # "FDO00000001", or None
# Dependencies: The Python standard library only. Contacts nothing.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        The text is untrusted. It is only matched, and what comes back is a name from this
#               file, or a hostname or serial number checked against a strict pattern. Text that fits two
#               platforms gives None: a wrong guess would end up in the inventory.
#               Only cisco_ios and checkpoint_gaia's version text were checked against the lab. DISCOVERY says, for every platform, what
#               its patterns were checked against; each sample's source is in tests/test_identify.py.
# ============================================================
import re

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")

# How each platform names itself, in a version command and in the text it advertises. A word here that no
# sample in tests/test_identify.py shows is unconfirmed: written from memory.
PLATFORMS = {
    "cisco_ios": r"Cisco IOS Software|Cisco IOS[ -]XE|\bIOS-XE Software|\bIOS \(tm\)|Cisco Internetwork Operating System",
    "cisco_nxos": r"Cisco Nexus Operating System|\bNX-OS\b",
    "cisco_asa": r"Cisco Adaptive Security Appliance",
    "arista_eos": r"Arista Networks EOS|^Arista \S",
    "juniper_junos": r"\bJUNOS\b|^Junos: |\bJuniper Networks, Inc\. \S+ ?, version \d",
    "fortinet": r"\bForti(?:[Gg]ate|WiFi)\b",
    "paloalto_panos": r"Palo Alto Networks .*(?:firewall|PAN-OS)|^sw-version: [\s\S]*^app-version: ",
    "checkpoint_gaia": r"^Product version Check Point Gaia\b",
    "aruba_aoscx": r"\b(?:ArubaOS|AOS)-CX\b|\bAruba \S+ .*\b[A-Z]{2}\.10\.\d\d\.",
    "hp_procurve": r"\b(?:HP|HPE|Aruba|ProCurve) .*\brevision [A-Z]{1,2}\.\d\d\.|^\s*Image stamp:",
    "dell_os10": r"\bOS10\b",
    "extreme_exos": r"\bExtremeXOS\b|\bExtreme Networks Switch Engine\b",
    "huawei_vrp": r"Huawei Versatile Routing Platform|\bVRP \(R\) software",
    "nokia_sros": r"\bTiMOS-|^System Version\s*: [BC]-\d",
}
# What the patterns above were checked against, and whether a neighbor list can be read, by profile.
# version, neighbor: the text the platform is recognized from, in its version command and in what it tells
# a neighbor over CDP or LLDP:
#   "lab output"            saved from the lab
#   "documented output"     printed in a document of the vendor
#   "public sample output"  only seen in the ntc-templates test samples, which users sent in
#   "unconfirmed"           no source found: written from memory
# neighbors: "yes", "not yet" (its output has no parser, or its profile doesn't collect it) or "none" (the
# platform has none: a Cisco employee says so of the ASA and CDP, but its LLDP is unconfirmed:
# https://community.cisco.com/t5/firewalls/how-to-find-device-neighbors-from-the-asdm-interface-for-the-pix/td-p/1766886).
DISCOVERY = {
    "cisco_ios": {"version": "lab output", "neighbor": "lab output", "neighbors": "yes"},
    "cisco_nxos": {"version": "public sample output", "neighbor": "public sample output", "neighbors": "yes"},
    "cisco_asa": {"version": "documented output", "neighbor": "unconfirmed", "neighbors": "none"},
    "arista_eos": {"version": "public sample output", "neighbor": "documented output", "neighbors": "yes"},
    "juniper_junos": {"version": "public sample output", "neighbor": "public sample output", "neighbors": "not yet"},
    "fortinet": {"version": "documented output", "neighbor": "unconfirmed", "neighbors": "not yet"},
    "paloalto_panos": {"version": "documented output", "neighbor": "public sample output", "neighbors": "not yet"},
    "aruba_aoscx": {"version": "documented output", "neighbor": "public sample output", "neighbors": "not yet"},
    "hp_procurve": {"version": "public sample output", "neighbor": "public sample output", "neighbors": "not yet"},
    "dell_os10": {"version": "documented output", "neighbor": "unconfirmed", "neighbors": "not yet"},
    "extreme_exos": {"version": "documented output", "neighbor": "unconfirmed", "neighbors": "not yet"},
    "checkpoint_gaia": {"version": "lab output", "neighbor": "unconfirmed", "neighbors": "not yet"},
    "huawei_vrp": {"version": "public sample output", "neighbor": "public sample output", "neighbors": "not yet"},
    "nokia_sros": {"version": "documented output", "neighbor": "unconfirmed", "neighbors": "not yet"},
}
# Network systems with no profile. Checked first: their text can also match a platform above. Cisco IOS XR,
# HPE Comware and MikroTik match ntc-templates samples; the others are unconfirmed: written from memory.
UNSUPPORTED = {
    "Cisco IOS XR": r"Cisco IOS[ -]XR|\bIOS-XR\b",
    "Cisco FTD (its FMC is read instead)": r"Firepower Threat Defense|Secure Firewall Threat Defense",
    "Cisco wireless controller (AireOS)": r"Cisco Controller\b|\bAIR-CT\d",
    "Meraki": r"\bMeraki\b",
    "HPE Comware": r"\bComware\b",
    "FortiSwitch": r"\bFortiSwitch",
    "Cumulus Linux": r"\bCumulus Linux\b",
    "SONiC": r"\bSONiC\b",
    "VyOS": r"\bVyOS\b",
    "MikroTik RouterOS": r"\bMikroTik\b|\bRouterOS\b",
}
# Cisco model names, for a CDP neighbor whose version text says nothing. N9K-, WS-C and C9300 are in the
# ntc-templates CDP samples; the others are unconfirmed: written from memory. A Nexus N9K-C9372TX is not a
# Catalyst C9300: a C9 after a dash doesn't count.
MODELS = {
    "cisco_nxos": r"\bN[3-9]K-",
    "cisco_ios": r"\bWS-C\d|(?<!-)\bC9[2-68]\d\d(?!\d)|\bC8[235]\d\d(?!\d)|\bISR ?\d|\bASR ?1\d{3}\b|\bCSR1000V\b",
}

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[A-Za-z0-9=>]")
SERIAL = re.compile(r"^[ \t]*(?:Processor board ID|System serial number[ \t]*:|Serial[ -]number[ \t]*:|serial[ \t]*:)"
                    r"[ \t]*([A-Za-z0-9-]{4,32})(?=[\s,]|$)", re.M | re.I)


def _match(table, text):
    return [name for name, pattern in table.items() if re.search(pattern, text or "", re.M)]


def unsupported(text):
    """The name of a network system there is no platform profile for, or None."""
    return next(iter(_match(UNSUPPORTED, text)), None)


def from_version(text):
    """The platform profile that a version command's output belongs to; None when unsure."""
    found = _match(PLATFORMS, text)
    return found[0] if len(found) == 1 and not unsupported(text) else None


def from_neighbor(platform, description):
    """The platform profile of a CDP or LLDP neighbor, from its CDP platform and its version text or
    LLDP system description; None when unsure."""
    text = f"{platform or ''}\n{description or ''}"
    if unsupported(text):
        return None
    found = _match(PLATFORMS, text) or _match(MODELS, platform)
    return found[0] if len(found) == 1 else None


def looks_like_prompt(text):
    """The device is waiting for a command, not showing a banner, a question or a password request."""
    return bool(re.search(r"[>#$%]\s*$", ANSI.sub("", text or "")))


def hostname(prompt, platform=None):
    """The device's name from its CLI prompt, or None when it can't be read."""
    lines = [x.strip() for x in ANSI.sub("", prompt or "").splitlines() if x.strip()]
    if not lines:
        return None
    s = re.sub(r"^\*+\s*", "", lines[-1])                      # Nokia, EXOS: unsaved changes
    s = re.sub(r"^[<\[]([^<>\[\]]+)[>\]]$", r"\1", s)          # Huawei <name>
    s = re.sub(r"^RP/\S+?:(?=\S+#)", "", s)                    # IOS XR RP/0/RP0/CPU0:name#
    s = re.sub(r"^Slot-\d+ ", "", s)                           # an EXOS stack
    s = re.sub(r"^[A-D]:(?=\S)", "", s)                        # Nokia: the active CPM
    s = re.split(r"[>#$%(/\s]", s, maxsplit=1)[0]              # (config), an ASA context, the prompt mark
    s = s.rsplit("@", 1)[-1]                                   # Junos, PAN-OS: user@name
    if platform == "extreme_exos":
        s = re.sub(r"\.\d+$", "", s)                           # the number of the command
    return s if NAME.fullmatch(s) else None


def serial(text):
    """The serial number in a version command's output, or None: some platforms don't print one. Cisco says
    that of an ASA is its flash's, not the chassis's: https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/S/asa-command-ref-S/m_show_u-show_z.html"""
    m = SERIAL.search(text or "")
    return m.group(1) if m else None
