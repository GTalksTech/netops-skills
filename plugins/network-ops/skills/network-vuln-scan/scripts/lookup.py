# ============================================================
# Script:       lookup.py
# Purpose:      One finding from a saved report, by its ID (a CVE or an event finding) and
#               optionally one device (issue #64): what the model reads to answer a follow-up
#               question, so it never loads the whole report into its context.
# Author:       G Talks Tech
# Notes:        Read-only. Looks in every section a call can sit in: findings, accepted risk,
#               unconfirmed, not affected, and not affected by version.
# ============================================================
import json
from pathlib import Path

SECTIONS = ("findings", "accepted_risk", "unconfirmed", "not_affected")


def _on(entry, device):
    """The entry with only that device's call (None when the device has none); all of it without one.
    An event finding names its devices in its detail only, so it is returned whole."""
    if not device:
        return entry
    if entry.get("device") and entry["device"] != device:       # accepted risk: one device per entry
        return None
    devs = [x for x in entry.get("devices") or [] if x.get("device") == device]
    if "devices" in entry and not devs:
        return None
    return {**entry, "devices": devs} if "devices" in entry else entry


def find(rep, fid, device=None):
    """[{section, finding}] for fid (case-insensitive) in rep, narrowed to device when given."""
    want = str(fid).strip().upper()
    out = []
    for section in SECTIONS:
        for f in rep.get(section) or []:
            if want not in (str(f.get("id", "")).upper(), str(f.get("cve") or "").upper()):
                continue
            hit = _on(f, device)
            if hit is not None:
                out.append({"section": section, "finding": hit})
    for row in rep.get("not_affected_by_version") or []:
        if device and row.get("device") != device:
            continue
        for c in row.get("cves") or []:
            if str(c.get("id", "")).upper() == want:
                out.append({"section": "not_affected_by_version",
                            "finding": {**{k: v for k, v in row.items() if k != "cves"}, "cve": c}})
    return out


def finding(report_path, fid, device=None):
    """What 'vulnscan.py finding' prints: the report it read, and each match with its section."""
    path = Path(report_path).expanduser()
    try:
        rep = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return {"report": str(path), "error": f"cannot read the report ({type(e).__name__}): run the scan first"}
    hits = find(rep, fid, device)
    out = {"report": str(path), "generated": rep.get("generated"), "id": fid, "device": device, "matches": hits}
    if not hits:
        out["note"] = (f"{fid} is not in this report" + (f" for {device}" if device else "") + ": the advisory data "
                       "has no version match for it on the devices scanned (or the ID or device name is mistyped)")
    return out
