# ============================================================
# Script:       beforeupgrade.py
# Purpose:      What an upgrade can take away on a device, read from its saved config, and the words that say to check it
#               first. Today that is SSL VPN on a FortiGate: newer FortiOS releases remove its tunnel mode.
# Usage:        row = beforeupgrade.read(device, platform)   # None: nothing to check, or it is known to be off
#               beforeupgrade.text(rows)                     # one warning for the devices of these rows
# Author:       G Talks Tech
# Notes:        The facts are in the platform file (before_upgrade). They name no release: the engineer reads the
#               vendor's page and the release notes of the release they upgrade to.
#               Off is said only when a saved section shows it. A section that is missing or cut short is "not known": the
#               model may not have it, or the snapshot account may not see it.
# ============================================================
import re

import findings as fd
from nextstep import names

ON, OFF, NOT_KNOWN = "on", "off", "not known"


def _sections(device, file, name):
    """[(the section's own lines, whether its end is saved)] for each time a saved FortiOS file has 'config <name>'. A
    line of a table entry counts as the section's own, a line of a section inside it does not."""
    out, depth, own = [], 0, []
    for ln in (" ".join(x.split()) for x in fd._saved_lines(device, file) or []):
        if not depth:
            if ln == f"config {name}":
                depth, own = 1, []
                out.append([own, False])
        elif ln.startswith("config "):
            depth += 1
        elif ln == "end":
            depth -= 1
            out[-1][1] = not depth
        elif depth == 1:
            own.append(ln)
    return out


def _has(lines, rx):
    return any(re.search(rx, ln) for ln in lines)


def _state(device, facts):
    """Whether it is in use, from the first saved file that has its section."""
    for file in facts["files"]:
        found = _sections(device, file, facts["section"])
        if any(_has(own, facts["listens"]) and not _has(own, facts["is_off"]) for own, _ in found):
            return ON
        if found:
            return OFF if all(whole or _has(own, facts["is_off"]) for own, whole in found) else NOT_KNOWN
    return NOT_KNOWN


def _mode(device, facts):
    """Whether the mode that goes away is on. Off needs the file that prints defaults."""
    found = [(file, s) for file in facts["files"] for s in _sections(device, file, facts["section"])]
    if any(_has(own, facts["is_on"]) for _, (own, _) in found):
        return ON
    full = [s for file, s in found if file == facts["shows_defaults"]]
    return OFF if full and all(whole for _, whole in full) else NOT_KNOWN


def read(device, platform):
    """{device, state, mode, facts} when an upgrade of this device needs a check first, or None."""
    facts = platform.get("before_upgrade")
    state = _state(device, facts) if facts else OFF
    if state == OFF:
        return None
    return {"device": device["name"], "state": state, "mode": _mode(device, facts["mode"]) if state == ON else NOT_KNOWN,
            "facts": {"lost": facts["mode"]["name"], **{k: facts[k] for k in ("what", "risk", "page", "check_with")}}}


def text(rows):
    """The warning for these rows: what is in use where, what an upgrade does to it, and where to read more."""
    if not rows:
        return ""
    facts = rows[0]["facts"]
    what, lost, out = facts["what"], facts["lost"], []
    for mode, said in ((ON, f", and its saved settings allow {lost}"), (OFF, f", with {lost} off in its saved settings"),
                       (NOT_KNOWN, f". The saved output does not show whether it uses {lost}")):
        if on := [r["device"] for r in rows if r["state"] == ON and r["mode"] == mode]:
            out.append(f"{what} is in use on {names(on, 8)}{said}.")
    if unsure := [r["device"] for r in rows if r["state"] == NOT_KNOWN]:
        out.append(f"Check whether {what} is in use on {names(unsure, 8)}: the saved output does not show it.")
    why = "If it is, the" if len(rows) == len(unsure) else f"{facts['risk']}, so the"
    return " ".join(out) + (f" {why} upgrade can cut off remote users. First read {facts['page']} and the release notes of the "
                            "release you upgrade to.")


def again(rows):
    """The short form for an item after the one that has the whole warning."""
    return f"The {rows[0]['facts']['what']} check on {names([r['device'] for r in rows], 8)} comes before this upgrade too: see above." \
        if rows else ""
