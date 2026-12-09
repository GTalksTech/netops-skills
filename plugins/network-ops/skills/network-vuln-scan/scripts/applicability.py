# ============================================================
# Script:       applicability.py
# Purpose:      The call on one CVE that matches one device's version: affected, unconfirmed or
#               not affected, with its proof (the version line and the config lines that decided
#               it) and the links to the CVE record and the vendor advisory. Unconfirmed calls
#               carry the vendor's condition, workaround and the commands that settle it by hand.
# Author:       G Talks Tech
# Notes:        Works from the device facts (lib/devicefacts) and settings/conditions.yaml. A
#               feature the saved output cannot show (unknown, or not read for the platform) is
#               never taken as off: it makes the call unconfirmed.
# ============================================================
import re
from pathlib import Path

import yaml

import advisories
import devicefacts

AFFECTED, UNCONFIRMED, NOT_AFFECTED = "affected", "unconfirmed", "not affected"
CVE_RECORD = "https://www.cve.org/CVERecord?id={}"
SETTINGS = Path(__file__).resolve().parent.parent / "settings"


def load_conditions():
    """{device_type: {features: {name: {check, workaround}}, by_cve: {CVE: advisory entry},
    config_check: [the command that shows the whole config, for a CVE with no known condition]}}"""
    raw = yaml.safe_load((SETTINGS / "conditions.yaml").read_text(encoding="utf-8")) or {}
    out = {}
    for plat, v in raw.items():
        by_cve = {}
        for aid, a in (v.get("advisories") or {}).items():
            for cid in a.get("cves", []):
                by_cve[cid] = {**a, "id": aid}
        out[plat] = {"features": v.get("features") or {}, "by_cve": by_cve,
                     "config_check": v.get("config_check") or []}
    return out


def named_features(rec, pcfg, entry=None):
    """The features a CVE's condition names: from its condition-map entry when it has one, else
    from the feature keywords (platforms.yaml) found in its title, description and conditions."""
    if entry is not None:
        return list(entry.get("features") or [])
    text = f"{rec.get('title', '')} {rec.get('description', '')} {rec.get('configurations', '')}"
    return [f for f, rx in (pcfg.get("features") or {}).items() if re.search(rx, text, re.I)]


def advisory_link(rec, pcfg, entry=None):
    """The vendor advisory: the condition-map entry's, else the first CVE reference on the
    vendor's advisory site (advisory_ref in platforms.yaml), else the first https reference, else
    the vendor's advisory page."""
    if entry and entry.get("url"):
        return entry["url"]
    refs = [r for r in rec.get("refs") or [] if str(r).startswith("https://")]
    rx = pcfg.get("advisory_ref")
    vendor = [r for r in refs if rx and re.search(rx, r)]
    return (vendor or refs or [pcfg.get("psirt")])[0]


def links(rec, pcfg, entry=None):
    return {"cve": CVE_RECORD.format(rec["id"]), "advisory": advisory_link(rec, pcfg, entry)}


def call(rec, dev, pcfg, conds, labels, matched_by="version data"):
    """The call on one version-matched CVE on one device.

    rec: the cached CVE record; dev: the device facts; pcfg: the merged platform settings;
    conds: load_conditions()[device_type] (or {}); labels: feature -> readable name; matched_by:
    which version data listed the release (advisories.match).
    Returns {status, named, proof: {version, version_match, condition, lines}, links, and for an
    unconfirmed call: unknown, conditions, workaround, check_commands; on a depth: version platform
    whose CVE names a feature, lead: the call full depth would make from the same output}."""
    pcfg = advisories.for_device(pcfg, dev)     # by_os: classic IOS is at depth: version
    entry = (conds.get("by_cve") or {}).get(rec["id"])
    named = named_features(rec, pcfg, entry)
    feats = dev.get("features") or {}
    known = [f for f in named if feats.get(f, {}).get("state") in (devicefacts.ON, devicefacts.OFF)]
    unknown = [f for f in named if f not in known]
    on = [f for f in known if feats[f]["state"] == devicefacts.ON]
    lab = lambda fs: " / ".join(labels.get(f, f) for f in fs)  # noqa: E731
    full = pcfg.get("depth") == "full"
    version_only = not full     # depth: version, or none set: every match unconfirmed until full depth
    lead_call = None

    def lines(fs):
        return [ln for f in fs for ln in feats[f].get("evidence") or []]

    def details(fs):
        why = [(labels.get(f, f), feats.get(f, {}).get("detail") or "not in the saved output") for f in fs]
        return why[0][1] if len(why) == 1 else "; ".join(f"{n}: {d}" for n, d in why)

    if on:
        status, cond, proof_lines = AFFECTED, f"{lab(on)} is on: {details(on)}", lines(on)
    elif named and not unknown and entry is None and full:
        # the feature came from keywords in the CVE text, not the vendor's condition: an off
        # feature is a lead, never a proven not affected (review 2026-12-05)
        status, proof_lines = UNCONFIRMED, lines(known)
        cond = (f"the CVE text names {lab(known)}, which is off ({details(known)}), but the vendor's condition "
                "is not mapped yet: check the advisory's vulnerable products section")
    elif named and not unknown:
        status, cond, proof_lines = NOT_AFFECTED, f"{lab(known)} is off: {details(known)}", lines(known)
    elif named:
        status, proof_lines = UNCONFIRMED, lines(known)
        cond = f"the saved output cannot show whether {lab(unknown)} is on: {details(unknown)}" \
            + (f"; {lab(known)} is off" if known else "")
    elif entry is not None:
        status, cond, proof_lines = AFFECTED, "the advisory names no configuration condition: every " \
                                              "configuration on an affected release is affected", []
    else:   # at version depth the call below replaces this condition with the version-only one
        status, proof_lines = UNCONFIRMED, []
        cond = "the scan has no condition it can check for this CVE: read the advisory's vulnerable " \
               "products section and check the device for it"
    no_condition = entry is not None and not named     # the advisory names none: version decides
    if version_only and not no_condition:
        # Not at full depth yet (platforms.yaml): the condition is the user's to check. What the
        # saved output suggests stays in the proof as a lead, never as the call.
        lead = ({AFFECTED: f"{lab(on)} looks on: {details(on)}" if on else "",
                 NOT_AFFECTED: f"{lab(known)} looks off: {details(known)}"}.get(status) or
                (cond if named else ""))
        status, lead_call = UNCONFIRMED, (status if named else None)   # no feature read: no lead
        who = " ".join(x for x in (pcfg.get("vendor", "this platform"), dev.get("os")) if x)   # "Cisco IOS"
        cond = f"not judged yet: the advisory cache holds no vendor advisory text for this CVE on {who} " \
               "(cached before the scan kept it): run the scan online so the model judges it; until then " \
               "check the vendor's condition by hand" + (f". The saved output suggests: {lead}" if lead else "")

    # Where the condition came from: the vendor's condition mapped from its advisory, keywords in
    # the CVE text (a heuristic: say so), or nothing (version only).
    basis = ("vendor advisory condition (conditions.yaml)" if entry is not None else
             "feature named in the CVE text (keyword match, not yet mapped from the advisory)" if named else
             "version only")
    out = {"status": status, "named": named,
           "proof": {"version": dev.get("version_evidence"),
                     "version_match": f"{dev.get('version')} is listed as affected ({matched_by})",
                     "condition": cond, "basis": basis, "lines": proof_lines},
           "links": links(rec, pcfg, entry)}
    if lead_call:
        out["lead"] = lead_call     # the call full depth would make from the same output, unproven
    if status == UNCONFIRMED:
        fcfg = conds.get("features") or {}
        checks = [c for f in (unknown or named) for c in (fcfg.get(f) or {}).get("check", [])]
        work = [w for f in (unknown or named) if (w := (fcfg.get(f) or {}).get("workaround"))]
        out.update({"unknown": unknown,
                    "conditions": (entry or {}).get("condition") or rec.get("configurations") or
                    "see the vulnerable products section of the advisory",
                    # the vendor's own wording first, then the feature's off switch from conditions.yaml
                    "workaround": rec.get("workarounds") or " ".join(dict.fromkeys(work)) or
                    "see the workarounds section of the advisory",
                    "check_commands": list(dict.fromkeys(checks)) or conds.get("config_check") or []})
    return out
