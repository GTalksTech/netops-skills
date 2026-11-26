# ============================================================
# Script:       scoring.py
# Purpose:      Two ranking methods over the same CISA decision factors (internet exposure,
#               exploitation, automatable, technical impact):
#               - priority(): P1 to P4 by fixed rules plus a 0-100 score inside each priority
#                 (NIST SP 800-30 bands), EPSS only as the tie-breaker. Used by network-vuln-scan
#                 (issue #21).
#               - score(): the CISA BOD 26-04 Table 1 deadline model, kept for the parked config
#                 checks (seccheck.py, future network-hardening-audit).
# Author:       G Talks Tech
# Notes:        Method and sources: SCORING.md in the skill folder. Keep the two in step.
# ============================================================

# ---------- priority P1 to P4 (network-vuln-scan) ----------
PRIORITIES = ["P1", "P2", "P3", "P4"]
# Score band per priority, from NIST SP 800-30 Rev. 1 Appendix I semi-quantitative values
# (Very High 96-100, High 80-95, Moderate 21-79, Low 5-20, Very Low 0-4). P4 spans Low and Very Low.
PRIORITY_BANDS = {"P1": (96, 100), "P2": (80, 95), "P3": (21, 79), "P4": (0, 20)}
PRIORITY_ACTION = {
    "P1": "Fix now",
    "P2": "Fix next",
    "P3": "Plan the fix",
    "P4": "Fix at the next planned upgrade",
}
# Position inside a band: how many of the decision factors hold, then magnitude (a CVE's severity:
# the vendor's rating, refined by its CVSS score; an event finding's volume). Weights sum to 1.
# EPSS is never part of it (FIRST: no universal EPSS threshold, never multiply it by CVSS).
POSITION_WEIGHTS = {"targeted": 0.15, "exploited": 0.20, "exposed": 0.20, "automatable": 0.10,
                    "total": 0.10, "magnitude": 0.25}


def priority(exposed, exploited, automatable, total, targeted=False):
    """The fixed rules (SCORING.md). Returns {priority, rule}: the rule names the drivers that set it."""
    exposed, exploited, automatable, total, targeted = map(bool, (exposed, exploited, automatable, total, targeted))
    if targeted:
        return {"priority": "P1", "rule": "targeted: this network's logs show attempts at it"}
    if exploited and exposed:
        return {"priority": "P1", "rule": "actively exploited and reachable from the internet"}
    if exploited:
        return {"priority": "P2", "rule": "actively exploited, not reachable from the internet"}
    if exposed and automatable and total:
        return {"priority": "P2", "rule": "reachable from the internet, automatable, total control"}
    if exposed:
        return {"priority": "P3", "rule": "reachable from the internet, not known exploited"}
    if total:
        return {"priority": "P3", "rule": "total control, not reachable from the internet"}
    return {"priority": "P4", "rule": "not exploited, not reachable from the internet, partial impact"}


# Asset criticality (SSVC Mission Prevalence levels, set per device in the inventory): how much the
# business depends on the device. Steps it moves a priority: never more than one (spec #16, story 27).
CRITICALITY = {"essential": -1, "support": 0, "minimal": 1}


def adjust(p, criticality, exposed, exploited, targeted):
    """Move the rule's priority one level for an essential (up) or minimal (down) device. A P1 that
    is actively exploited and reachable from the internet, or targeted here, is never dropped.
    Untagged (None) or support: no change."""
    if criticality is None:
        return p
    if criticality not in CRITICALITY:
        raise ValueError(f"asset criticality must be one of {', '.join(CRITICALITY)}, not {criticality!r}")
    step = CRITICALITY[criticality]
    i = PRIORITIES.index(p["priority"])
    new = min(max(i + step, 0), len(PRIORITIES) - 1)
    if step > 0 and p["priority"] == "P1" and (targeted or (exploited and exposed)):
        return {**p, "rule": p["rule"] + f" (kept at P1 on a {criticality} device: never dropped)"}
    if new == i:
        return p
    verb = "raised" if new < i else "lowered"
    return {"priority": PRIORITIES[new], "rule": p["rule"] + f" ({verb} to {PRIORITIES[new]}: {criticality} device)"}


def prioritize(exposed, exploited, automatable, total, targeted=False, magnitude=1.0, epss=None, cap=None,
               criticality=None):
    """Priority, score and drivers for one finding on one device.
    magnitude: 0..1, the CVE's severity (CVSS base score / 10) or an event finding's volume.
    epss: 0..1 percentile, kept only as the tie-breaker (sort_key), never in the score.
    cap: never above this priority (house rule: a blocked spike, a not-affected call). Applied after
    criticality, so criticality never lifts a finding past its cap.
    criticality: the device's asset criticality (essential, support, minimal) or None (untagged)."""
    p = adjust(priority(exposed, exploited, automatable, total, targeted), criticality, exposed, exploited, targeted)
    if cap and PRIORITIES.index(p["priority"]) < PRIORITIES.index(cap):
        p = {"priority": cap, "rule": p["rule"] + f" (capped at {cap})"}
    lo, hi = PRIORITY_BANDS[p["priority"]]
    mag = min(max(float(magnitude if magnitude is not None else 1.0), 0.0), 1.0)
    w = POSITION_WEIGHTS
    t = (w["targeted"] * bool(targeted) + w["exploited"] * bool(exploited) + w["exposed"] * bool(exposed)
         + w["automatable"] * bool(automatable) + w["total"] * bool(total) + w["magnitude"] * mag)
    return {"priority": p["priority"], "score": round(lo + (hi - lo) * min(t, 1.0)),
            "action": PRIORITY_ACTION[p["priority"]], "rule": p["rule"],
            "epss_percentile": epss,
            "inputs": {"publicly_exposed": bool(exposed), "actively_exploited": bool(exploited),
                       "targeted": bool(targeted), "automatable": bool(automatable),
                       "technical_impact": "total" if total else "partial", "criticality": criticality},
            "drivers": {"criticality": criticality or "not tagged",
                        "exposure": "reachable from the internet" if exposed else "not reachable from the internet",
                        "exploitation": "targeted on this network" if targeted else
                        "actively exploited" if exploited else "not known exploited",
                        "automatable": "yes" if automatable else "no",
                        "technical_impact": "total control" if total else "partial"}}


def sort_key(s):
    """Highest first: score, then EPSS percentile as the tie-breaker. Score bands never overlap in
    either method, so this is also priority (or deadline) order."""
    return -s["score"], -float(s.get("epss_percentile") or 0)


# ---------- BOD 26-04 deadlines (parked config checks) ----------

# BOD 26-04, Appendix A, Table 1: Remediation Timelines (CISA, 2026-06-10).
# key: (publicly_exposed, in_kev, automatable, total_control) -> deadline
BOD_26_04 = {
    (True, True, True, True): "3d+triage",
    (True, True, True, False): "3d",
    (True, True, False, True): "3d+triage",
    (True, True, False, False): "14d",
    (True, False, True, True): "3d",
    (True, False, True, False): "14d",
    (True, False, False, True): "14d",
    (True, False, False, False): "60d",
    (False, True, True, True): "3d+triage",
    (False, True, True, False): "14d",
    (False, True, False, True): "14d",
    (False, True, False, False): "14d",
    (False, False, True, True): "60d",
    (False, False, True, False): "60d",
    (False, False, False, True): "upgrade",
    (False, False, False, False): "upgrade",
}

# Score band per deadline: (floor, ceiling). Bands never overlap, so a higher score always
# means a shorter deadline.
BANDS = {
    "3d+triage": (90, 100, "Fix within 3 days and check the device for compromise"),
    "3d": (80, 89, "Fix within 3 days"),
    "14d": (60, 79, "Fix within 14 days"),
    "60d": (35, 59, "Fix within 60 days"),
    "upgrade": (0, 34, "Fix at the next planned upgrade"),
}
ORDER = ["3d+triage", "3d", "14d", "60d", "upgrade"]
# A config or event finding has no software upgrade to wait for: the lowest band is a change in
# the next maintenance window. Same band and score, different words (SCORING.md).
MAINTENANCE_WINDOW = "Fix in the next maintenance window"


def deadline(exposed, kev, automatable, total):
    return BOD_26_04[(bool(exposed), bool(kev), bool(automatable), bool(total))]


def score(exposed, kev, automatable, total, tiebreak=0.0, cap=None, cve=True):
    """tiebreak: 0..1 position inside the band (EPSS percentile for CVEs, check weight for
    config findings, volume for events). cap: never above this deadline band (house rule).
    cve=False (config and event findings) words the lowest band as a maintenance window."""
    d = deadline(exposed, kev, automatable, total)
    if cap and ORDER.index(d) < ORDER.index(cap):
        d = cap
    lo, hi, words = BANDS[d]
    if d == "upgrade" and not cve:
        words = MAINTENANCE_WINDOW
    t = min(max(float(tiebreak or 0), 0.0), 1.0)
    return {"score": round(lo + (hi - lo) * t), "deadline": d, "action": words,
            "inputs": {"publicly_exposed": bool(exposed), "known_exploited": bool(kev),
                       "automatable": bool(automatable),
                       "technical_impact": "total" if total else "partial"}}


# ---------- severity: the vendor's rating, else CVSS (issue #23) ----------
# The CVSS v3/v4 qualitative bands (FIRST). Cisco's SIR, Fortinet's, Palo Alto's, HPE's and
# SonicWall's ratings use the same words and, by their own policies, the same bands by default.
RATING_BANDS = {"Critical": (9.0, 10.0), "High": (7.0, 8.9), "Medium": (4.0, 6.9), "Low": (0.1, 3.9),
                "None": (0.0, 0.0)}
RATING_WORDS = {"informational": "None", "info": "None", "none": "None", "moderate": "Medium",
                "important": "High"}


def rating_word(rating):
    """A vendor's rating in the CVSS words ('CRITICAL', 'Informational' -> 'Critical', 'None'), or
    None when it is not one of them."""
    r = str(rating or "").strip().lower()
    word = RATING_WORDS.get(r, r.capitalize())
    return word if word in RATING_BANDS else None


def cvss_rating(score):
    """The CVSS qualitative rating of a base score."""
    s = float(score)
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low" if s > 0 else "None"


def severity(rec):
    """How bad the vulnerability is in the vendor's product: the vendor's own rating when it
    publishes one (vendor_severity), else the CVSS base score with its vector. Returns {rating,
    source, basis: 'vendor' | 'cvss' | 'none', cvss, vector, text}."""
    cv = rec.get("cvss") or {}
    score, vector = cv.get("score"), cv.get("vector")
    vs = rec.get("vendor_severity") or {}
    word = rating_word(vs.get("rating"))
    cvss_txt = (f"CVSS {score}" + (f" ({vector})" if vector else "")) if score is not None else ""
    if word:
        return {"rating": word, "source": vs.get("source") or "vendor", "basis": "vendor", "cvss": score,
                "vector": vector, "urgency": vs.get("urgency"),
                "text": f"{word} ({vs.get('source') or 'vendor'})" + (f"; {cvss_txt}" if cvss_txt else "")}
    if score is not None:
        return {"rating": cvss_rating(score), "source": f"CVSS {cv.get('version') or ''}".strip(), "basis": "cvss",
                "cvss": score, "vector": vector,
                "text": f"{cvss_rating(score)} from {cvss_txt} (the vendor gives no rating of its own)"}
    return {"rating": None, "source": None, "basis": "none", "cvss": None, "vector": None,
            "text": "no vendor rating and no CVSS score: assumed worst"}


def severity_disagreements(rec):
    """Where the sources differ on how bad it is, in words: the vendor's rating against the CVSS
    band of the score used, and the vendor's CVSS score against CVE.org's copy."""
    out = []
    sev = severity(rec)
    if sev["basis"] == "vendor" and sev["cvss"] is not None and cvss_rating(sev["cvss"]) != sev["rating"]:
        out.append(f"{sev['source']} rates it {sev['rating']}; its CVSS base score {sev['cvss']} is "
                   f"{cvss_rating(sev['cvss'])}: the vendor's rating is used")
    org = (rec.get("cve_org_cvss") or {}).get("score")
    mine = (rec.get("cvss") or {}).get("score")
    if org is not None and mine is not None and float(org) != float(mine):
        out.append(f"{rec.get('source') or 'the vendor'} scores it CVSS {mine}; CVE.org's copy scores it "
                   f"CVSS {org}" + (f" ({cvss_rating(org)})" if cvss_rating(org) != cvss_rating(mine) else ""))
    return out


def magnitude(sev):
    """0..1 for the score inside a priority: the CVSS base score / 10, held inside the band of the
    vendor's rating when the vendor rates it (its midpoint when there is no score). Neither: 1.0."""
    score = sev.get("cvss")
    if sev.get("basis") == "vendor":
        lo, hi = RATING_BANDS[sev["rating"]]
        s = (lo + hi) / 2 if score is None else min(max(float(score), lo), hi)
        return s / 10
    return float(score) / 10 if score is not None else 1.0


def from_cvss(vector):
    """Fallback when CISA Vulnrichment has no SSVC answer for a CVE.
    Automatable ~ network attack, no privileges, no user interaction (CISA SSVC guide notes
    automatable exploits are network-reachable without a user). Total control ~ high
    confidentiality AND integrity impact. Returns (automatable, total) or (None, None)."""
    if not vector:
        return None, None
    m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    av, pr, ui = m.get("AV"), m.get("PR"), m.get("UI")
    automatable = av == "N" and pr == "N" and ui in ("N",)
    c, i = m.get("C", m.get("VC")), m.get("I", m.get("VI"))
    total = c == "H" and i == "H"
    return automatable, total
