# ============================================================
# Script:       vpnpolicy.py
# Purpose:      Whether no firewall policy on a FortiGate names a VPN tunnel. Such a tunnel does not come up, so the engineer
#               checks whether it is still needed before any work on it.
# Usage:        read = vpnpolicy.Policies(lines)       # the lines of the saved show.txt, or None when it is not saved
#               read.none_for("to-branch")             # True only when that is certain
# Author:       G Talks Tech
# Notes:        "at least one security policy where one of the interfaces is a VPN tunnel interface" is needed:
#               https://community.fortinet.com/fortigate-3/
#               troubleshooting-tip-log-message-ignoring-request-to-establish-ipsec-sa-no-policy-configured-99872
#               (read 2026-12-26 with a web tool). The same page has a tunnel that a policy reaches through a zone.
#               So a policy can name a tunnel by another name: a zone, SD-WAN or an interface on top of it. Any setting
#               outside the VPN and routing sections that names the tunnel is taken as a possible use, and so is a policy
#               for any interface. A disabled policy counts as a use too: someone still knows about the tunnel.
# ============================================================
import re

TABLE = "firewall policy"
NOT_A_USE = ("vpn ipsec ", "router ")
FREE_TEXT = ("name", "alias", "description", "comment", "comments")
WORD = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')


class Policies:
    def __init__(self, lines):
        self.used, self.any, self.found = set(), False, False
        stack, quoted = [], False
        for raw in lines or []:
            ln, inside = raw.strip(), quoted
            quoted ^= len(re.findall(r'(?<!\\)"', ln)) % 2 == 1
            if inside:                                  # the rest of a value that runs over several lines
                continue
            word, _, rest = ln.partition(" ")
            if word == "config":
                stack.append(rest.strip())
            elif word == "end" and stack:
                stack.pop()
            elif word == "edit":
                self.found |= bool(stack) and stack[-1] == TABLE
            elif word == "set" and not any(s.startswith(NOT_A_USE) for s in stack):
                key, *values = [a or b for a, b in WORD.findall(rest)] or [""]
                if key not in FREE_TEXT:
                    self.used.update(values)
                    self.any |= key in ("srcintf", "dstintf") and "any" in values
        self.whole = not stack and not quoted

    def none_for(self, tunnel):
        """True when the policies are saved whole and nothing that could be a use names this tunnel."""
        return self.found and self.whole and not self.any and tunnel not in self.used


def text(unused):
    """The sentence for [(device, tunnel)] that no policy names, or ""."""
    by_device = {}
    for device, tunnel in dict.fromkeys(unused):
        by_device.setdefault(device, []).append(tunnel)
    return " ".join(f"No firewall policy on {d} uses {' or '.join(t)}, and a FortiGate does not bring up a VPN without one. Find out "
                    f"whether {'it is' if len(t) == 1 else 'they are'} still needed before you change anything."
                    for d, t in by_device.items())
