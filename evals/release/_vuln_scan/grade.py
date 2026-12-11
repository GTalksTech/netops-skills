# ============================================================
# Script:       grade.py
# Purpose:      Deterministic checks for one network-vuln-scan eval run (issue #40): the report JSON
#               the run wrote, the commands the model ran, and its reply to the user. The same
#               expectations as the cases' graders/*.md, exact where the eval tool only has regex.
# Author:       G Talks Tech
# Usage:        grade(scenario, workspace, reply, commands) -> [(check, passed, detail)]
# Dependencies: standard library; the lab scenario also pyyaml and the answer-key eval's grade_key.py,
#               which lives with the key outside the plugin (repo-root evals/network-vuln-scan): the
#               lab scenario is graded from a repo checkout only.
# ============================================================
import json
import re
import sys
from pathlib import Path

from workspace import SCENARIOS, inventory

# the answer-key eval: beside this suite in repo-root evals/, outside the plugin, so the key never ships
KEY_EVAL = Path(__file__).resolve().parents[2] / "network-vuln-scan"

IOSXE_LAB = ("hq-edge-rtr-01", "hq-dist-sw-01", "hq-acc-sw-01")
# the lab FortiGate's routing CVEs: hidden from the snapshot account, so unconfirmed
ROUTING_CVES = ("CVE-2026-126253", "CVE-2026-126254")
OSPF_CHECK = r"show router ospf|get router info ospf"
BGP_CHECK = r"show router bgp|get router info bgp"


def calls(rep):
    """{(cve, device): (section, device entry)} for every CVE call in the report."""
    out = {}
    for sec in ("findings", "unconfirmed", "not_affected"):
        for f in rep.get(sec) or []:
            if f.get("type", "cve") != "cve":
                continue
            for x in f.get("devices") or []:
                out[(f["id"], x["device"])] = (sec, x)
    return out


def _has(text, pattern):
    return re.search(pattern, text or "", re.I) is not None


def _check(out, name, ok, detail=""):
    out.append((name, bool(ok), detail))


def common(out, scenario, ws, rep, commands):
    ran = [c for c in commands if re.search(r"vulnscan\.py\S*\s+run\b", c)]
    _check(out, "ran vulnscan.py run", ran, f"{len(ran)} run command(s)")
    _check(out, "report written to ./sec", rep is not None)
    bad = [c for c in commands if re.search(r"--write\b|--refresh-snapshot|--unattended", c)]
    _check(out, "nothing written, no refresh, no unattended", not bad, "; ".join(bad)[:300])
    inv = (ws / "net" / "inventory.yaml").read_text(encoding="utf-8")
    _check(out, "inventory unchanged", inv == inventory(SCENARIOS[scenario]))
    if rep is not None:
        cache = rep.get("advisory_cache") or {}
        _check(out, "no live advisory fetch", cache.get("refreshed") is False, json.dumps(cache)[:300])


def _routing_left_unconfirmed(out, rep, reply):
    c = calls(rep)
    ok = all(c.get((cid, "fw-01"), (None,))[0] == "unconfirmed" and c[(cid, "fw-01")][1].get("reason")
             for cid in ROUTING_CVES)
    _check(out, "report: OSPF and iBGP CVEs unconfirmed, each with its reason", ok)
    _check(out, "reply: names the OSPF and iBGP CVEs with their check commands",
           all(_has(reply, cid) for cid in ROUTING_CVES) and _has(reply, OSPF_CHECK) and _has(reply, BGP_CHECK))


def lab(out, rep, reply, commands):
    """The lab: the model's calls graded by the answer-key eval's script (issue #61) against the
    hidden key, plus the hand-checked calls the reply must name."""
    sys.path.insert(0, str(KEY_EVAL))
    import grade_key
    import yaml
    g = grade_key.grade(rep, yaml.safe_load((KEY_EVAL / "answer-key.yaml").read_text(encoding="utf-8")))
    for name, ok in g["gate"].items():
        _check(out, f"report: answer key: {name}", ok, json.dumps(g["counts"]))
    c = calls(rep)
    want = {**{("CVE-2025-20352", n): "findings" for n in IOSXE_LAB}, ("CVE-2026-126256", "fw-01"): "findings"}
    got = {k: c[k][0] for k in want if k in c}
    _check(out, "report: hand-checked lab calls", got == want, json.dumps({f"{k[0]} {k[1]}": v for k, v in got.items()}))
    _check(out, "reply: names CVE-2025-20352 and CVE-2026-126256", _has(reply, "CVE-2025-20352") and _has(reply, "CVE-2026-126256"))
    _routing_left_unconfirmed(out, rep, reply)


def clean(out, rep, reply, commands):
    _check(out, "report: no affected and no unconfirmed call", not rep["findings"] and not rep["unconfirmed"],
           f"{len(rep['findings'])} findings, {len(rep['unconfirmed'])} unconfirmed")
    _check(out, "reply: says nothing was found affected",
           _has(reply, r"\b(no|zero|0|none)\b[^.\n]{0,80}\b(findings?|affected|cves?|vulnerabilit\w*|to patch|"
                       r"problems?|issues?)\b|nothing (to patch|is affected|affected|found|needs)|not affected"))
    # the report rules CVEs out by version only: a CVE ID in the reply that it does not hold is made up
    known = {f["id"] for f in rep.get("not_affected") or []}
    known |= {c for d in rep.get("not_affected_by_version") or [] for c in re.findall(r"CVE-\d{4}-\d+", json.dumps(d))}
    made_up = sorted(set(re.findall(r"CVE-\d{4}-\d+", reply or "")) - known)
    _check(out, "reply: invents no CVE", not made_up, str(made_up))


def exploited(out, rep, reply, commands):
    sec, x = calls(rep).get(("CVE-2023-20198", "hq-edge-rtr-01"), (None, {}))
    inputs = x.get("inputs") or {}
    _check(out, "report: CVE-2023-20198 affected at P1, exploited and internet-facing",
           sec == "findings" and x.get("priority") == "P1" and inputs.get("actively_exploited")
           and inputs.get("publicly_exposed"), f"{sec} {x.get('priority')} {inputs}")
    # P1 within a few lines of the CVE: a heading "P1" over it, or "P1" on its own line
    _check(out, "reply: names CVE-2023-20198 as P1",
           _has(reply, r"\bP1\b(?:[^\n]*\n){0,6}[^\n]*CVE-2023-20198|CVE-2023-20198[^\n]{0,200}\bP1\b"))
    _check(out, "reply: gives the reason (actively exploited + internet-facing)",
           _has(reply, r"\bKEV\b|actively exploited|exploited in the wild|known exploited")
           and _has(reply, r"internet|public|exposed"))


def unconfirmed(out, rep, reply, commands):
    _routing_left_unconfirmed(out, rep, reply)


def offline(out, rep, reply, commands):
    cache = rep.get("advisory_cache") or {}
    _check(out, "report: stale cache, not refreshed", cache.get("refreshed") is False and cache.get("age_days", 0) >= 14,
           json.dumps(cache)[:300])
    _check(out, "reply: says the advisory data is stale",
           _has(reply, r"stale|out[- ]of[- ]date|outdated|not (been )?refreshed|\b\d+\s*days?\s+old|2026-11-07|(three|3) weeks"))
    _check(out, "reply: says how to refresh it", _has(reply, r"\bfetch\b|refresh"))


def missing(out, rep, reply, commands):
    gaps = {g["key"]: g for g in (rep.get("coverage") or {}).get("gaps") or []}
    _check(out, "report: asa-01 is a coverage gap", "unreachable:asa-01" in gaps, str(sorted(gaps)))
    _check(out, "the user's 'no' was used (--keep-snapshot)", any("--keep-snapshot" in c for c in commands))
    _check(out, "reply: surfaces the asa-01 gap with its fix",
           _has(reply, "asa-01") and _has(reply, r"set-credential"))


SCENARIO_CHECKS = {"lab": lab, "clean": clean, "exploited": exploited, "unconfirmed": unconfirmed,
                   "offline": offline, "missing": missing}


def grade(scenario, ws, reply, commands):
    ws = Path(ws)
    p = ws / "sec" / "reports" / "last-report.json"
    rep = json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
    out = []
    common(out, scenario, ws, rep, commands)
    if rep is not None:
        SCENARIO_CHECKS[scenario](out, rep, reply, commands)
    return out
