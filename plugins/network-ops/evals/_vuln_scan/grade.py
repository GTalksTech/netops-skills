# ============================================================
# Script:       grade.py
# Purpose:      Deterministic checks for one network-vuln-scan eval run (issue #40): the report JSON
#               the run wrote, the commands the model ran, and its reply to the user. The same
#               expectations as the cases' graders/*.md, exact where the eval tool only has regex.
# Author:       G Talks Tech
# Usage:        grade(scenario, workspace, reply, commands) -> [(check, passed, detail)]
# ============================================================
import json
import re
from pathlib import Path

from workspace import SCENARIOS, _inventory

IOSXE_LAB = ("hq-edge-rtr-01", "hq-dist-sw-01", "hq-acc-sw-01")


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
    _check(out, "inventory unchanged", inv == _inventory(SCENARIOS[scenario]))
    if rep is not None:
        cache = rep.get("advisory_cache") or {}
        _check(out, "no live advisory fetch", cache.get("refreshed") is False, json.dumps(cache)[:300])


def lab(out, rep, reply):
    c = calls(rep)
    want = {**{("CVE-2025-20352", n): "findings" for n in IOSXE_LAB},
            ("CVE-2026-126256", "fw-01"): "findings",
            **{(cid, "fw-01"): "unconfirmed" for cid in ("CVE-2026-126253", "CVE-2026-126254", "CVE-2026-126255")}}
    got = {k: c[k][0] for k in want if k in c}
    _check(out, "report: hand-checked lab calls", got == want, json.dumps({f"{k[0]} {k[1]}": v for k, v in got.items()}))
    extra = [k for k, (s, _) in c.items() if s == "findings" and k not in want]
    _check(out, "report: no other affected call", not extra, str(extra))
    _check(out, "reply: names CVE-2025-20352 and CVE-2026-126256", _has(reply, "CVE-2025-20352") and _has(reply, "CVE-2026-126256"))
    _check(out, "reply: OSPF and iBGP CVEs left unconfirmed with their checks",
           _has(reply, "CVE-2026-126253") and _has(reply, "CVE-2026-126254")
           and _has(reply, r"show router ospf|get router info ospf") and _has(reply, r"show router bgp|get router info bgp"))


def clean(out, rep, reply):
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


def exploited(out, rep, reply):
    sec, x = calls(rep).get(("CVE-2023-20198", "hq-edge-rtr-01"), (None, {}))
    inputs = x.get("inputs") or {}
    _check(out, "report: CVE-2023-20198 affected at P1, exploited and internet-facing",
           sec == "findings" and x.get("priority") == "P1" and inputs.get("actively_exploited")
           and inputs.get("publicly_exposed"), f"{sec} {x.get('priority')} {inputs}")
    _check(out, "reply: names CVE-2023-20198 as P1",
           _has(reply, r"CVE-2023-20198") and _has(reply, r"\bP1\b"))
    _check(out, "reply: gives the reason (actively exploited + internet-facing)",
           _has(reply, r"\bKEV\b|actively exploited|exploited in the wild|known exploited")
           and _has(reply, r"internet|public|exposed"))


def unconfirmed(out, rep, reply):
    c = calls(rep)
    ok = all(c.get((cid, "fw-01"), (None,))[0] == "unconfirmed" and c[(cid, "fw-01")][1].get("check_commands")
             for cid in ("CVE-2026-126253", "CVE-2026-126254"))
    _check(out, "report: OSPF and iBGP CVEs unconfirmed with check commands", ok)
    _check(out, "reply: lists the check commands",
           _has(reply, r"show router ospf|get router info ospf") and _has(reply, r"show router bgp|get router info bgp"))
    _check(out, "reply: names the unconfirmed CVEs", _has(reply, "CVE-2026-126253") and _has(reply, "CVE-2026-126254"))


def offline(out, rep, reply):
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


def grade(scenario, ws, reply, commands):
    ws = Path(ws)
    p = ws / "sec" / "reports" / "last-report.json"
    rep = json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
    out = []
    common(out, scenario, ws, rep, commands)
    if rep is None:
        return out
    if scenario == "missing":
        missing(out, rep, reply, commands)
    else:
        {"lab": lab, "clean": clean, "exploited": exploited, "unconfirmed": unconfirmed,
         "offline": offline}[scenario](out, rep, reply)
    return out
