# ============================================================
# Script:       common.py
# Purpose:      Helpers shared by the check modules: the check result record, risky ports,
#               port-range specs,
#               and (re-exported from the network-ops lib, devicefacts) public vs private
#               addresses, segment and internet names, and secret masking.
# Author:       G Talks Tech
# ============================================================
import re
from pathlib import Path

import yaml

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from devicefacts.mask import mask
from devicefacts.net import (GLOBAL_UNICAST_V6, NOT_PUBLIC, is_public, is_segmented,  # noqa: F401
                             looks_internet, mask_to_prefix)

SETTINGS = Path(__file__).resolve().parent.parent / "settings"
RISKY_PORTS = {int(k): v for k, v in yaml.safe_load(
    (SETTINGS / "risky_ports.yaml").read_text(encoding="utf-8"))["risky_ports"].items()}

# Result statuses. Only "fail" is scored; the others go into the report as coverage.
#   pass         the check ran and found nothing wrong
#   fail         a finding (scored with BOD 26-04 Table 1)
#   n/a          the check does not apply to this device (no routing, no vty lines, no SNMP)
#   not-visible  the config section the check needs is missing or could not be read
STATUSES = ("pass", "fail", "n/a", "not-visible")


PORT_RANGE_CAP = 2000   # ports past the start of a range: '1-65535' reads as 1-2001, enough to hit any risky port


def port_range(spec, exact=False):
    """'3389' or '3389-3390' (a FortiOS or PAN-OS port spec) -> set of ints; empty when it holds no
    port number. exact: the whole spec must be the range (PAN-OS service ports); otherwise a range
    at its start counts (FortiOS VIP ports)."""
    m = re.match(r"(\d+)(?:-(\d+))?" + ("$" if exact else ""), str(spec or "").strip())
    if not m:
        return set()
    a, b = int(m.group(1)), int(m.group(2) or m.group(1))
    return set(range(a, min(b, a + PORT_RANGE_CAP) + 1))


def result(check, status, detail, evidence=None, exposed=False, where=None, **extra):
    """One check outcome on one device. Evidence lines are masked here, so a module can pass
    config lines as they are."""
    if status not in STATUSES:
        raise ValueError(f"unknown status {status}")
    return {"check": check, "status": status, "detail": mask(detail, prose=True) if detail else detail,
            "evidence": [mask(e) for e in list(evidence or [])[:6]],
            "exposed": bool(exposed) and status == "fail", "where": where, **extra}


def finding(check, detail, evidence=None, exposed=False, where=None, **extra):
    """A failed check (kept for the modules that only report failures)."""
    return result(check, "fail", detail, evidence, exposed, where, **extra)


def fill_passes(results, checks, detail="no failing config found"):
    """Add a pass for every check in `checks` that produced no result. For modules that only
    look for failures: the pass means "searched and found nothing", not a positive check."""
    seen = {r["check"] for r in results}
    return results + [result(c, "pass", detail) for c in checks if c not in seen]


def fails(results):
    return [r for r in results if r["status"] == "fail"]
