# ============================================================
# Script:       accepted_risk.py
# Purpose:      Accepted risk for the vulnerability scan (issue #37, spec #16 stories 53-54): an
#               affected CVE on a device that the owner decided to accept, written down in
#               <snapshot repo>/vuln-exceptions.yaml with a reason and a required expiry date. It
#               leaves the findings and the priority counts but stays listed in its own report
#               section, with its call and proof.
# Author:       G Talks Tech
# Notes:        Basis: NIST SP 800-53 Rev. 5 CA-5 (plan of action and milestones) and RA-7 (risk
#               response): an accepted risk is written down, has an owner and gets looked at again.
#               An entry with no expiry (or a bad date, or a missing field) is rejected; an expired
#               one stops applying. Both are reported, never silently dropped. Only affected CVE
#               calls are accepted: unconfirmed and not-affected calls, and event findings (attempts
#               seen in your logs), are never hidden. The parked config checks keep their own
#               exceptions.yaml (seccheck.py); this file never reads it.
# ============================================================
import datetime as dt
import re

import yaml

FILE = "vuln-exceptions.yaml"
REQUIRED = ("cve", "device", "reason", "expires")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def load(repo, today=None):
    """The exceptions file in the snapshot repo: {file, active, rejected, expired}, or None when the
    repo has none. An entry that is not applied says why (rejected: its problem; expired: its date)."""
    path = repo / FILE
    if not path.exists():
        return None
    today = today or dt.date.today()
    out = {"file": str(path), "active": [], "rejected": [], "expired": []}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    except (OSError, yaml.YAMLError) as e:
        out["rejected"].append({"entry": None, "cve": None, "device": None,
                                "problem": f"{FILE} could not be read ({type(e).__name__}): no accepted risk applied"})
        return out
    if not isinstance(raw, list):
        raw = [raw]
    for n, w in enumerate(raw, 1):
        if not isinstance(w, dict):
            out["rejected"].append({"entry": n, "cve": None, "device": None, "problem": "not a mapping"})
            continue
        bad = {"entry": n, "cve": str(w.get("cve") or "") or None, "device": str(w.get("device") or "") or None}
        missing = [k for k in REQUIRED if not w.get(k)]
        if missing:
            out["rejected"].append({**bad, "problem": f"missing {', '.join(missing)}"
                                    + (" (an expiry date is required)" if "expires" in missing else "")})
            continue
        if not CVE_ID.match(str(w["cve"]).strip()):
            out["rejected"].append({**bad, "problem": f"cve '{w['cve']}' is not a CVE ID (CVE-YYYY-NNNN)"})
            continue
        try:
            exp = w["expires"]
            if isinstance(exp, dt.datetime):        # a YAML timestamp: its date
                exp = exp.date()
            elif not isinstance(exp, dt.date):
                exp = dt.date.fromisoformat(str(exp))
        except ValueError:
            out["rejected"].append({**bad, "problem": f"expires '{w['expires']}' is not a date (YYYY-MM-DD)"})
            continue
        e = {"entry": n, "cve": str(w["cve"]).strip(), "device": str(w["device"]).strip(),
             "reason": str(w["reason"]).strip(), "expires": exp.isoformat(),
             "owner": str(w["owner"]) if w.get("owner") else None}
        (out["expired"] if exp < today else out["active"]).append(e)
    return out


def apply(findings, loaded, regroup):
    """Split the affected CVE calls an active exception matches out of the findings. Returns (kept
    findings, accepted, exceptions report). regroup(finding, devices): the finding over some of its
    devices, as the scan builds it. accepted: one entry per CVE and device, the finding over that
    device alone with 'device' and 'accepted' (reason, expires, owner). report: the JSON
    'exceptions' (None without a file): file, applied, rejected, expired, unused."""
    if loaded is None:
        return findings, [], None
    used, kept, accepted = set(), [], []
    for f in findings:
        if f.get("type") != "cve":
            kept.append(f)
            continue
        stay = []
        for x in f["devices"]:
            match = [w for w in loaded["active"] if w["cve"] == f["id"] and w["device"] in ("*", x["device"])]
            if not match:
                stay.append(x)
                continue
            used |= {w["entry"] for w in match}     # overlapping entries all count as used
            w = next((w for w in match if w["device"] == x["device"]), match[0])   # the device's own first
            accepted.append({**regroup(f, [x]), "device": x["device"],
                             "accepted": {k: w[k] for k in ("reason", "expires", "owner")}})
        if len(stay) == len(f["devices"]):
            kept.append(f)
        elif stay:
            kept.append(regroup(f, stay))
    report = {"file": loaded["file"], "applied": len(accepted), "rejected": loaded["rejected"],
              "expired": loaded["expired"], "unused": [w for w in loaded["active"] if w["entry"] not in used]}
    return kept, accepted, report


def label(x):
    return f"{x.get('cve') or 'entry ' + str(x.get('entry'))} on {x.get('device') or '?'}"


def problems(report):
    """One line per accepted-risk entry that is not applied, for the report notes and the section."""
    if not report:
        return []
    return ([f"accepted-risk entry for {label(x)} rejected: {x['problem']}" for x in report["rejected"]]
            + [f"accepted-risk entry for {label(x)} expired on {x['expires']}: no longer applied, the CVE counts again"
               for x in report["expired"]]
            + [f"accepted-risk entry for {label(x)} matches no affected CVE in this run: remove it from {FILE} if it is "
               "no longer needed" for x in report["unused"]])
