# ============================================================
# Script:       tlsinspection.py
# Purpose:      Whether a firewall opens TLS traffic. A FortiGate, from its saved config: an enabled policy has to use a
#               profile that does. Every FortiGate has a built-in profile that opens traffic, so a profile alone proves nothing.
# Usage:        got = tlsinspection.read("fortinet", folder)   # {"state", "why", "lines"}; None: no reader for the platform
# Author:       G Talks Tech
# Notes:        Reads files only. findings.py rejects an answer that does not agree with the state.
#               "off" needs the full policy table, whole, with every profile in it settled. show leaves out every setting
#               at its default, so it can prove "on" and never "off".
#               Words: https://docs.fortinet.com/document/fortigate/7.6.5/cli-reference/116695140/config-firewall-ssl-ssh-profile
#               (read 2026-12-24 with a web tool). The three built-in names (BUILT_IN) are (unverified).
#               A Check Point gateway's answer is one line that network-snapshot reads from its management server.
#               A virtual server that ends TLS itself (firewall vip, ssl-mode) is not read here.
# ============================================================
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from devicefacts.mask import mask
from snapshotfiles import CHECKPOINT_VPN, is_current, slug

ON, OFF, UNKNOWN = "on", "off", "unknown"
SHOW = slug("show")
POLICY, PROXY, PROFILE, GROUP = TABLES = (
    "firewall policy", "firewall proxy-policy", "firewall ssl-ssh-profile", "firewall profile-group")
BUILT_IN = {"deep-inspection": True, "certificate-inspection": False, "no-inspection": False, "": False}
OPENS = re.compile(r"set (status|inspect-all) deep-inspection$")


def _command(table):
    return f"show full-configuration {table}"


def _tables(path):
    """{table: [entry]} of the tables above in one saved file, and the ones whose end is not there. An entry is {vdom, name,
    lines: [(number, text, the section inside the entry it sits in)]}. VDOMs close with "end" and no "next"."""
    out, stack, quoted = {}, [], False
    for n, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        ln, inside = " ".join(raw.split()), quoted
        quoted ^= len(re.findall(r'(?<!\\)"', ln)) % 2 == 1
        if inside:                                  # the rest of a value that runs over several lines
            continue
        word, _, rest = ln.partition(" ")
        if word == "config":
            stack.append((word, rest, None))
            if rest in TABLES:
                out.setdefault(rest, [])
        elif word == "edit":
            if stack and stack[-1][0] == "edit":
                stack.pop()
            entry = {"vdom": next((s[1] for s in stack if s[0] == "edit"), None), "name": rest.strip('"'), "lines": []}
            if stack and stack[-1][1] in TABLES:
                out[stack[-1][1]].append(entry)
            stack.append((word, rest.strip('"'), entry))
        elif word == "next":
            if stack and stack[-1][0] == "edit":
                stack.pop()
        elif word == "end":
            while stack and stack.pop()[0] != "config":
                pass
        else:
            at = next((i for i, s in enumerate(stack) if s[0] == "config" and s[1] in TABLES), None)
            if at is not None and len(stack) > at + 1:
                stack[at + 1][2]["lines"].append((n, ln, stack[at + 2][1] if len(stack) > at + 2 else None))
    return out, {s[1] for s in stack if s[0] == "config"}


class _FortiGate:
    def __init__(self, folder):
        self.files = {}
        for name in [slug(_command(t)) for t in TABLES] + [SHOW]:
            path = Path(folder) / name
            self.files[name] = _tables(path) if is_current(path) else ({}, set())

    def _entries(self, table):
        """[(file, entries, whether every setting is printed)] of a table: the full output first, then show."""
        full, (show, _) = slug(_command(table)), self.files[SHOW]
        got, cut = self.files[full]
        rows = [(full, got[table], table not in cut)] if table in got else []
        return rows + ([(SHOW, show[table], False)] if table in show else [])

    def _find(self, table, name, vdom):
        """[(entry, whether a line missing from it means the default is not to open)], the one in the same VDOM first."""
        for _, entries, whole in self._entries(table):
            same = sorted((e for e in entries if e["name"] == name), key=lambda e: e["vdom"] != vdom)
            if same:
                yield same[0], whole

    def _opens(self, name, vdom):
        """Whether a profile opens TLS traffic, or None when the saved output does not settle it. SSH is not TLS."""
        found = list(self._find(PROFILE, name, vdom))
        if any(OPENS.match(t) for e, _ in found for _, t, section in e["lines"] if section != "ssh"):
            return True
        return False if any(whole for _, whole in found) else BUILT_IN.get(name)

    def _policy(self, entry, whole):
        """(whether an enabled policy opens traffic, the line that names its profile or group, what to look up if not known)."""
        own = {t.split()[1]: (n, t, t.split(" ", 2)[2].strip('"')) for n, t, section in entry["lines"]
               if section is None and re.match(r"set \S+ \S", t)}
        if own.get("status", (0, "", ""))[2] == "disable":
            return False, None, None
        profile, group = own.get("ssl-ssh-profile"), own.get("profile-group")
        if group and group[2] and own.get("profile-type", (0, "", "group"))[2] == "group":
            for e, all_shown in self._find(GROUP, group[2], entry["vdom"]):
                name = next((t.split(" ", 2)[2].strip('"') for _, t, _ in e["lines"]
                             if t.startswith("set ssl-ssh-profile ")), None)
                if name is not None or all_shown:
                    return self._opens(name or "", entry["vdom"]), group, (PROFILE, name)
            return None, group, (GROUP, group[2])
        if profile:
            return self._opens(profile[2], entry["vdom"]), profile, (PROFILE, profile[2])
        return False if whole else None, None, None

    def read(self):
        lines, open_ = [], []
        for table in (POLICY, PROXY):
            for file, entries, whole in self._entries(table):
                for e in entries:
                    opens, at, look = self._policy(e, whole)
                    if opens:
                        lines.append({"file": file, "line": at[0], "text": mask(at[1])})
                    elif opens is None and look and look not in open_:
                        open_.append(look)
        if lines:
            return {"state": ON, "why": "an enabled policy opens TLS traffic", "lines": lines}
        why = self._not_whole(POLICY) or self._not_whole(PROXY) or next(
            (f"the saved output does not show whether {name} ({table}) opens traffic: {_command(table)} does"
             for table, name in open_), None)
        return {"state": UNKNOWN if why else OFF, "why": why or "no enabled policy uses a profile that opens TLS traffic",
                "lines": []}

    def _not_whole(self, table):
        """Why this policy table can't show that nothing opens traffic, or None. Proxy policies count when show has some."""
        full, shown = slug(_command(table)), len(self.files[SHOW][0].get(table, []))
        got, cut = self.files[full]
        if table == PROXY and not shown:
            return None
        if table not in got:
            return f"{full} is not saved, or holds no policy table ({_command(table)})"
        if table in cut:
            return f"the saved {full} is cut short"
        return f"{SHOW} has more policies than {full}" if shown > len(got[table]) else None


class _CheckPoint:
    """Whether a gateway has HTTPS Inspection on. Its own files don't say it: the management server does, in one line."""
    def __init__(self, folder):
        self.path = Path(folder) / slug(CHECKPOINT_VPN)

    def read(self):
        if not is_current(self.path):
            return {"state": UNKNOWN, "why": f"{self.path.name} is not saved, and only the management server knows this", "lines": []}
        for n, raw in enumerate(self.path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = re.fullmatch(r"\s*(https-inspection (true|false))\s*", raw)
            if m:
                on = m.group(2) == "true"
                return {"state": ON if on else OFF, "why": f"HTTPS Inspection is {'on' if on else 'off'} on this gateway",
                        "lines": [{"file": self.path.name, "line": n, "text": m.group(1)}]}
        return {"state": UNKNOWN, "why": "the management server did not say whether HTTPS Inspection is on", "lines": []}


READERS = {"fortinet": _FortiGate, "checkpoint_gaia": _CheckPoint}


def read(platform, folder):
    reader = READERS.get(platform)
    return reader(folder).read() if reader else None
