#!/usr/bin/env python3
# ============================================================
# Script:       seccheck.py
# Purpose:      PARKED. The full network-security-check pipeline as it stood before the split
#               into network-vuln-scan (ADR 0001, issue #17): CVEs plus the configuration
#               hardening checks and the FortiGate IPS signature age check. Kept, inactive, for
#               the future network-hardening-audit and network-lifecycle-check skills. The
#               end-of-support checks (LIFECYCLE-EOS, LIFECYCLE-SOON in settings/checks.yaml) no
#               longer run: their vendor date table left the skill (issue #62); the lifecycle skill
#               will take its dates at run time, as support.py does. SKILL.md does not point
#               here and the vulnerability scan (vulnscan.py) never imports this file; only the
#               tests run it.
# Usage:        python seccheck.py run [--repo DIR] [--out DIR] [--events FILE ...]
#                                      [--site S | --device D] [--no-cves]
#               python seccheck.py check-settings
# Dependencies: Python 3.9+, pyyaml.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Never connects to a network device and never changes config. Scoring method:
#               SCORING.md. Sources for every check: research/sources.md. The CVE, event and
#               device-reading code lives in vulnscan.py and the shared device-facts library
#               (plugins/network-ops/lib/devicefacts); the vendor_*.py modules hold the checks.
# ============================================================
import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fgt_hardening  # noqa: E402
import pluginlib  # noqa: E402,F401  (puts the network-ops lib on the path)
import report  # noqa: E402
import rollup as fleet  # noqa: E402
import scoring  # noqa: E402
import vendor_asa  # noqa: E402
import vendor_fortios  # noqa: E402
import vendor_ios  # noqa: E402
import vendor_junos  # noqa: E402
import vendor_panos  # noqa: E402
import vulnscan  # noqa: E402
import devicefacts  # noqa: E402  (after pluginlib, which puts it on the path)
from common import STATUSES, fails, result  # noqa: E402
from vulnscan import cve_inputs, event_findings, load_devices, snapshot_info  # noqa: E402,F401  (cve_inputs: tests)

PLANES = ("management", "control", "data", "l2", "visibility", "lifecycle")
VALIDATED = ("lab-v2", "fixture")
ZT_PILLARS = ("identity", "devices", "networks", "applications", "data", "visibility")
STALE_SIGNATURE_DAYS = 30   # house rule, SCORING.md: FortiGuard pushes IPS updates daily
# Config checks per reader in lib/devicefacts/platforms.yaml (config: parser).
CHECKERS = {"ios": vendor_ios, "fortios": vendor_fortios, "panos": vendor_panos, "asa": vendor_asa,
            "junos_set": vendor_junos}


def load_settings():
    return vulnscan.load_platforms(), vulnscan.load_all_checks()


def check_device(dev, repo, platforms):
    """One device's facts (lib/devicefacts) plus its config check results: findings (fails)
    and results (every status), from its snapshot."""
    out = devicefacts.read_device(dev, repo, platforms)
    parsed = out.pop("_parsed", None)
    out["findings"], out["results"] = [], []
    if "vendor" not in out or not (repo / out["site"] / out["name"]).exists():
        return out      # skipped before its snapshot was read
    pcfg = platforms[out["platform"]]
    mod = CHECKERS.get(pcfg["config"]["parser"])
    if parsed and mod:
        facts = parsed["facts"]
        seen = len(facts["notes"])
        try:
            out["results"] = mod.check(parsed["text"], facts, parsed["dev"])
        except Exception as e:  # one config a check cannot read never stops the run
            out["notes"].append(f"config checks failed on {pcfg['config']['file']} ({type(e).__name__}: {e}): "
                                "skipped. Please report this with a sanitized copy of the config.")
        out["notes"] += facts["notes"][seen:]       # notes the checks made
        if not facts["interfaces"]:
            # Nothing the parser read can be trusted as a pass when it found no interfaces.
            out["results"] = [r if r["status"] == "fail" else
                              {**r, "status": "not-visible", "detail": "config parsed to no interfaces"}
                              for r in out["results"]]
        out["findings"] = fails(out["results"])
    elif not mod:
        out["notes"].append("no config checks for this platform yet (CVE matching only)")
    else:   # the config is missing or could not be read: the note above says which
        out["notes"].append("config checks skipped: the config could not be read")
    vf = repo / out["site"] / out["name"] / pcfg["version"]["file"]
    if out["platform"] == "fortinet" and vf.exists():
        m = re.search(r"^IPS-DB:\s*\S+\((\d{4}-\d{2}-\d{2})", vf.read_text(encoding="utf-8", errors="replace"), re.M)
        try:
            when = dt.date.fromisoformat(m.group(1)) if m else None
        except ValueError:
            when = None
        if when:
            taken = fgt_hardening.snapshot_date(vf.parent, vf)   # the snapshot day, not today
            age = (taken - when).days
            stale = age > STALE_SIGNATURE_DAYS
            r = result("FGT-IPS-STALE", "fail" if stale else "pass", f"IPS-DB dated {m.group(1)}, {age} days old "
                       "when the snapshot was taken", [m.group(0)], exposed=out["internet_facing"])
            if stale:
                out["findings"].append(r)
        else:
            r = result("FGT-IPS-STALE", "not-visible", f"no IPS-DB date in {vf.name}")
        out["results"].append(r)
    out["result_counts"] = {st: sum(1 for r in out["results"] if r["status"] == st) for st in STATUSES}
    return out


def build(args):
    repo = Path(args.repo).expanduser()
    out_dir = Path(args.out).expanduser()
    platforms, checks = load_settings()
    devices = load_devices(repo, args.site, args.device)
    facts = [check_device(d, repo, platforms) for d in devices]
    by_name = {f["name"]: f for f in facts}
    notes = []

    # ---------- events first: attack attempts raise the CVE findings they hit ----------
    ev_summary = vulnscan.read_events(args, out_dir, notes)
    attacked = set((ev_summary or {}).get("cve_events", {}))

    # ---------- CVEs ----------
    cache = None if args.no_cves else vulnscan.advisories.load(out_dir / "advisories")
    if not args.no_cves and cache is None:
        notes.append("no advisory cache: run 'vulnscan.py fetch' first. CVE matching skipped.")
    findings, cve_groups = vulnscan.cve_findings(facts, platforms, cache, attacked, notes,
                                                 vulnscan.modelcalls.Session(repo, out_dir,
                                                                             vulnscan.coverage.refused_commands(repo)),
                                                 ranking="deadline")

    # ---------- config findings ----------
    for d in facts:
        for f in d["findings"]:
            c = checks[f["check"]]
            # House rules (SCORING.md): the exploitation a config check cites happened against
            # internet-reachable devices, so it only counts when this one is reachable too; and a
            # misconfiguration alone is not evidence of compromise, so never "+ forensic triage".
            s = scoring.score(f["exposed"], c["known_exploited"] and f["exposed"], c["automatable"],
                              c["total_control"], c["weight"], cap="3d", cve=False)
            findings.append({"type": "config", "id": f["check"], "title": c["title"], "device": d["name"],
                             "detail": f["detail"], "evidence": f["evidence"], "where": f.get("where"),
                             "why_it_matters": c["why"], "fix": c["fix"], "sources": c["sources"],
                             "plane": c.get("plane"), "controls": c.get("controls", []),
                             "validated": c.get("validated"),
                             "why": {"publicly_exposed": d.get("exposure_reason") if f["exposed"] else
                                     "not reachable from a public network per this config"}, **s})

    # ---------- event findings ----------
    if ev_summary:
        findings += event_findings(ev_summary, checks, cve_groups, by_name, cache, ranking="deadline")

    findings.sort(key=lambda f: (-f["score"], f["id"]))
    findings, accepted = apply_waivers(findings, load_waivers(repo, notes), notes)
    # House rules 11-13 (SCORING.md): dependent checks fold into their parent, advisory checks
    # move to hygiene, and counts_unique counts a check failing on 3+ devices as one problem.
    findings = fleet.fold_dependents(findings, checks)
    findings, hygiene = fleet.split_tiers(findings, checks)
    unique = fleet.unique(findings)
    rep = {"generated": dt.datetime.now().isoformat(timespec="seconds"), "repo": str(repo),
           "snapshot": snapshot_info(repo),
           "advisory_cache": {"fetched": cache["fetched"], "kev_version": cache["kev_version"]} if cache else None,
           "devices": [{k: v for k, v in d.items() if k != "findings"} for d in facts],
           "counts": fleet.counts(findings), "counts_unique": fleet.counts(unique),
           "result_counts": {st: sum(d.get("result_counts", {}).get(st, 0) for d in facts) for st in STATUSES},
           "upgrade_plan": vulnscan.upgrade_plan(findings, facts, platforms, ranking="deadline"),
           "findings": findings, "findings_unique": unique, "hygiene": hygiene, "accepted_risk": accepted,
           "events": vulnscan._ev_light(ev_summary), "notes": notes}
    rep.update(report.analysis(rep, checks))   # R9: summary, posture grid, control map
    return rep


# ---------- accepted risk (exceptions.yaml) ----------
# NIST SP 800-53r5 CA-5 (plan of action and milestones) and RA-7 (risk response): a finding the
# owner decides to accept is recorded with a reason and a date to look at it again. It is never
# dropped: the report lists it under "Accepted risk", outside the deadline counts.
def load_waivers(repo, notes, today=None):
    """Active waivers from <repo>/exceptions.yaml. Bad and expired entries are skipped with a note."""
    f = repo / "exceptions.yaml"
    if not f.exists():
        return []
    today = today or dt.date.today()
    try:
        raw = yaml.safe_load(f.read_text(encoding="utf-8")) or []
    except yaml.YAMLError as e:
        notes.append(f"exceptions.yaml could not be read ({type(e).__name__}): no waivers applied")
        return []
    if isinstance(raw, dict):
        raw = raw.get("exceptions") or []
    out = []
    for n, w in enumerate(raw if isinstance(raw, list) else [], 1):
        if not isinstance(w, dict):
            notes.append(f"exceptions.yaml entry {n} is not a mapping: ignored")
            continue
        missing = [k for k in ("check", "device", "reason", "expires") if not w.get(k)]
        if missing:
            notes.append(f"exceptions.yaml entry {n} is missing {', '.join(missing)}: ignored")
            continue
        try:
            exp = w["expires"] if isinstance(w["expires"], dt.date) else dt.date.fromisoformat(str(w["expires"]))
        except ValueError:
            notes.append(f"exceptions.yaml entry {n}: expires '{w['expires']}' is not YYYY-MM-DD: ignored")
            continue
        label = f"{w['check']} on {w['device']}"
        if exp < today:
            notes.append(f"waiver for {label} expired on {exp}: no longer applied, the finding counts again")
            continue
        out.append({"check": str(w["check"]), "device": str(w["device"]), "reason": str(w["reason"]),
                    "expires": exp.isoformat(), "owner": w.get("owner"), "label": label})
    return out


def apply_waivers(findings, waivers, notes):
    """Split config findings matched by an active waiver into the accepted list. CVE and event
    findings are never waived: they are cleared by patching or by blocking the attack."""
    kept, accepted, used = [], [], set()
    for f in findings:
        w = next((w for w in waivers if f["type"] == "config" and w["check"] == f["id"]
                  and w["device"] in ("*", f["device"])), None)
        if w:
            used.add(w["label"])
            accepted.append({**f, "accepted": {k: w[k] for k in ("reason", "expires", "owner")}})
        else:
            kept.append(f)
    notes += [f"waiver for {w['label']} matches no finding in this run: remove it from exceptions.yaml"
              for w in waivers if w["label"] not in used]
    return kept, accepted


def markdown(rep, checks):
    """The markdown report. Kept here for callers of the old name: report.py renders it."""
    return report.markdown(rep, checks)


def main():
    ap = argparse.ArgumentParser(description="PARKED full security check (CVEs and config checks).")
    ap.add_argument("action", choices=["run", "check-settings"])
    ap.add_argument("--repo", default="~/network-snapshots", help="network-snapshot repo")
    ap.add_argument("--out", default="~/network-security", help="advisory cache and reports")
    ap.add_argument("--site")
    ap.add_argument("--device")
    ap.add_argument("--events", nargs="*", help="exported IPS / threat event files")
    ap.add_argument("--bucket-minutes", type=int, default=60)
    ap.add_argument("--no-cves", action="store_true", help="skip CVE matching")
    args = ap.parse_args()
    platforms, checks = load_settings()
    if args.action == "check-settings":
        return check_settings(platforms, checks)
    rep = build(args)
    out, stamp, _ = vulnscan.write_reports(rep, checks, args.out)
    print(json.dumps({"report_json": str(out / f"{stamp}.json"), "counts": rep["counts"],
                      "findings": len(rep["findings"]), "notes": rep["notes"]}, indent=1, default=str))


def check_settings(platforms, checks):
    keys = set(re.findall(r"^\| ([a-z0-9-]+) \|", (HERE.parent / "research" / "sources.md").read_text(
        encoding="utf-8"), re.M))
    bad = []
    for cid, c in checks.items():
        for k in ("title", "why", "fix", "known_exploited", "automatable", "total_control", "weight", "sources",
                  "plane", "validated"):
            if k not in c:
                bad.append(f"{cid}: missing {k}")
        if "plane" in c and c["plane"] not in PLANES:
            bad.append(f"{cid}: plane '{c['plane']}' is not one of {', '.join(PLANES)}")
        if "validated" in c and c["validated"] not in VALIDATED:
            bad.append(f"{cid}: validated '{c['validated']}' is not one of {', '.join(VALIDATED)}")
        if c.get("tier", "standard") not in fleet.TIERS:
            bad.append(f"{cid}: tier '{c['tier']}' is not one of {', '.join(fleet.TIERS)}")
        for p in c.get("suppressed_by") or []:
            if p == cid or p not in checks:
                bad.append(f"{cid}: suppressed_by '{p}' is not another check in checks.yaml")
            elif checks[p].get("suppressed_by"):
                bad.append(f"{cid}: suppressed_by '{p}', which is itself suppressed by a check (no chains)")
        bad += [f"{cid}: control '{x}' is not an 800-53 ID like AC-17 or SC-7(5)"
                for x in c.get("controls", []) if not re.match(r"^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$", str(x))]
        if c.get("zt_pillar") not in (None, *ZT_PILLARS):
            bad.append(f"{cid}: zt_pillar '{c['zt_pillar']}' is not one of {', '.join(ZT_PILLARS)}")
        bad += [f"{cid}: source '{s}' not in research/sources.md" for s in c.get("sources", []) if s not in keys]
    for p, cfg in platforms.items():
        for k in ("vendor", "kind", "version", "config", "cpe", "cna_product"):
            if k not in cfg and not (k in ("version", "config") and cfg.get("source") == "fmc"):   # FTD via FMC
                bad.append(f"platform {p}: missing {k}")
    print("\n".join(bad) or f"OK: {len(checks)} checks, {len(platforms)} platforms, every check sourced")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
