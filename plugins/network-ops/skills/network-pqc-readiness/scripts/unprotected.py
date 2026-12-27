# ============================================================
# Script:       unprotected.py
# Purpose:      Tells apart the two things "not in use" can mean: the feature is not set up at all, or it runs with no
#               protection, such as plain syslog. The report must never read as "this is unencrypted, leave it alone".
# Usage:        unprotected.read(finding, device, platform)   # {"name", "what", "lines"}, or None: no saved line shows it running
# Author:       G Talks Tech
# Notes:        Reads saved files only. It changes no answer, no status and no order: this is no quantum risk, and the audit is
#               no security review. It names what a use it looked at anyway turned out to be.
#               The patterns are in the platform file (without_protection, in a use). They are matched on a line with the
#               FortiOS sections it sits in before it: "system ntp / set ntpsync enable".
# ============================================================
import re

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from devicefacts.mask import mask
from snapshotfiles import slug

import findings as fd

MAX_LINES = 5                           # of one device: enough to find it, not a listing


def _placed(lines):
    """[(line number, the line, the line with the FortiOS sections it sits in before it)]."""
    out, stack = [], []
    for n, raw in enumerate(lines, 1):
        ln = " ".join(raw.split())
        if ln.startswith("config "):
            stack.append(ln[len("config "):])
        elif ln == "end" and stack:
            stack.pop()
        elif ln:
            out.append((n, ln, " / ".join([*stack, ln])))
    return out


def read(f, device, platform):
    facts = platform["uses"].get(f["use"], {}).get("without_protection")
    if f["answer"] != fd.NOT_IN_USE or not facts:
        return None
    for file in [slug(c) for c in platform["uses"][f["use"]]["commands"]]:
        placed = _placed(fd._saved_lines(device, file) or [])
        if not all(any(re.search(rx, at) for _, _, at in placed) for rx in facts.get("only_with", [])):
            continue
        lines = [{"file": file, "line": n, "text": mask(ln)} for n, ln, at in placed if re.search(facts["runs"], at)]
        if lines:
            return {"name": facts["name"], "what": facts["what"], "lines": lines[:MAX_LINES]}
    return None


def table(findings):
    """[{name, what, devices}]: what runs with no encryption or no key, once for each thing."""
    out = {}
    for f in findings:
        if f["unprotected"]:
            row = out.setdefault(f["use"], {"name": f["unprotected"]["name"], "what": f["unprotected"]["what"], "devices": []})
            row["devices"].append(f["device"])
    return list(out.values())
