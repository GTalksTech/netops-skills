# ============================================================
# Module:       platforms
# Purpose:      The platform profile for what people write in a device list ("ios-xe", "Cisco IOS",
#               "nexus", "aruba cx"). Never guesses: an unknown or ambiguous name gives None, and
#               the user is asked.
# Usage:        import platforms
#               platforms.from_name("Cisco IOS XE 17.9")   # "cisco_ios"
#               platforms.from_name("cisco")               # None: IOS, NX-OS or ASA?
#               platforms.PROFILES                         # every profile name
# Author:       G Talks Tech
# Notes:        A profile is a file in network-snapshot/platforms. IOS XR, FTD, FortiSwitch and Junos
#               Evolved have none, so they are deliberately not matched to a near relative.
# ============================================================
import re
from pathlib import Path

PROFILES = tuple(sorted(p.stem for p in (Path(__file__).resolve().parents[2] / "network-snapshot" /
                                         "platforms").glob("*.yaml")))

# profile: (vendor words that may come first, what the OS or product is called,
#           whole names that only count on their own)
_NAMES = {
    "arista_eos": (("arista",), ("eos", "veos", "ceos"), ("arista", "arista networks")),
    "aruba_aoscx": (("aruba", "hpe", "hpe aruba", "hp aruba"),
                    ("cx", "aos cx", "aoscx", "arubaos cx", "arubaoscx"), ()),
    "checkpoint_gaia": (("check point", "checkpoint"), ("gaia", "gaia os", "quantum"),
                        ("check point", "checkpoint", "check point gateway", "checkpoint gateway")),
    "cisco_asa": (("cisco", "cisco systems"), ("asa", "asav", "adaptive security appliance"), ()),
    "cisco_ios": (("cisco", "cisco systems"),
                  ("ios", "ios xe", "iosxe", "xe", "catalyst", "catalyst ios xe", "catalyst ios"), ()),
    "cisco_nxos": (("cisco", "cisco systems"), ("nxos", "nx os", "nexus", "nexus nxos", "nexus nx os"), ()),
    "dell_os10": (("dell", "dell emc"), ("os10", "os 10", "smartfabric os10"), ()),
    "extreme_exos": (("extreme", "extreme networks"), ("exos", "extremexos", "switch engine"), ()),
    "fortinet": (("fortinet",), ("fortigate", "fortios", "forti os", "fortigate fortios"), ("fortinet",)),
    "hp_procurve": (("hp", "hpe", "aruba", "hpe aruba"),
                    ("procurve", "provision", "aos s", "arubaos switch", "aos switch", "osswitch"), ()),
    "huawei_vrp": (("huawei",), ("vrp", "cloudengine"), ("huawei",)),
    "juniper_junos": (("juniper", "juniper networks"), ("junos", "junos os", "srx", "qfx"),
                      ("juniper", "juniper networks", "juniper mx", "juniper ex")),
    "nokia_sros": (("nokia", "alcatel lucent"), ("sros", "sr os", "timos"), ()),
    "paloalto_panos": (("palo alto", "paloalto", "palo alto networks"), ("panos", "pan os"),
                       ("palo alto", "paloalto", "palo alto networks")),
}
_TABLE = {"fortinet switch": None}        # a FortiSwitch, which has no profile
for _profile, (_vendors, _products, _whole) in _NAMES.items():
    _TABLE.update({n: _profile for n in _whole + _products})
    _TABLE.update({f"{v} {n}": _profile for v in _vendors for n in _products})

# what may follow the name and changes nothing: a version, a model number, the kind of box
_TAIL = re.compile(r"v?[a-z]{0,2}\d\w*|[a-z]|switch|router|firewall")


def from_name(text):
    """The profile name for what someone wrote, or None when it is unknown or could be several."""
    words = re.findall(r"[a-z0-9]+", str(text or "").lower())
    if "_".join(words) in PROFILES:
        return "_".join(words)
    while words:
        name = " ".join(words)
        if name in _TABLE:
            return _TABLE[name]
        if not _TAIL.fullmatch(words[-1]):
            return None
        words.pop()
    return None
