#!/usr/bin/env python3
# ============================================================
# Script:       vulnscan.py
# Purpose:      Read-only vulnerability scan for network devices. Works from files only: the
#               configs and show-command output that network-snapshot saved, a local cache of
#               public advisory data (CVE.org, NVD, CISA KEV, FIRST EPSS, vendor advisories; Cisco's
#               openVuln API with the user's PSIRT key, read through lib/credentials), and
#               optional firewall event exports. Finds the CVEs that affect the versions you run
#               and gives each one a priority P1 to P4 and a 0-100 score inside it (SCORING.md).
# Usage:        python vulnscan.py fetch [--repo DIR] [--out DIR]
#               python vulnscan.py run   [--repo DIR] [--out DIR] [--events FILE ...]
#                                        [--site S | --device D] [--offline]
#                                        [--refresh-snapshot | --keep-snapshot] [--unattended]
#                                        [--judged]   (second pass, after the model wrote its calls)
#                                        [--scan-folder DIR]   (the answer to the first-run question)
#                                        [--run-missing | --skip-missing]   (the answer to the
#                                        missing-output question)
#               python vulnscan.py tag  [--repo DIR] --device D [--criticality C] [--exposure E]
#                                        [--write]   (only after the user approved the tag)
#               python vulnscan.py profile --platform P --add-command "show ..."
#                                        [--write]   (only after the user approved the command)
#               python vulnscan.py finding --id CVE-ID [--device D] [--repo DIR] [--out DIR]   (one
#                                        finding from the scan folder's last report, for a follow-up)
#               A missing prerequisite (packages, snapshot repo, inventory, a first snapshot) exits
#               3 with one JSON line on stderr (lib/prereq).
# Dependencies: Python 3.9+, pyyaml; openpyxl optional (the Excel workbook; without it, a CSV).
#               fetch needs HTTPS to the public sources above.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Never contacts a network device or its management API and never changes config.
#               network-snapshot holds all device access (issue #67): the FTD versions its FMC
#               collector read (<repo>/<site>/<fmc>/fmc-device-records.json) and the FortiGate IPS
#               log its log collector kept (<repo>/.snapshot/api/...) are read from the snapshot
#               repo like any other saved output (lib/snapshotfiles). Configuration
#               hardening, end-of-support and IPS-age checks are parked for network-hardening-audit
#               and network-lifecycle-check (ADR 0001, seccheck.py): this scan does not call the
#               check modules (vendor_*.py, ios_*.py, fgt_hardening.py, lifecycle checks) or score
#               config findings. The end-of-security-support warning and the upgrade target's
#               train choice (issue #24) take their dates at run time: endoflife.date, else the
#               model reading the vendor's page, else a coverage gap (support.py, issue #62).
#               Version, model, exposure and feature states come from the
#               shared device-facts library, plugins/network-ops/lib/devicefacts (issue #18).
#               Coverage gaps and their run history (<out>/history/coverage-gaps.json): coverage.py.
#               'run' refreshes the advisories first (offline: the cache, with its age), asks when the
#               snapshot is older than the network's limit and runs network-snapshot's script only on
#               yes or with --unattended (freshness.py); changes since the last run: changes.py.
#               Accepted risk (<repo>/vuln-exceptions.yaml, required expiry): accepted_risk.py. The
#               JSON report's keys follow the HTML section order (report.ordered). Every run writes
#               the JSON, the HTML and the Excel workbook (workbook.py; a CSV without openpyxl).
#               Every call is the model's (ADR 0004; issue #57, every platform since #60, the only
#               path since #61: the skill ships no per-CVE data): 'run' gathers each match's
#               evidence (the advisory's check commands
#               run on the saved output), writes <out>/calls/to-judge.json and, when matches wait
#               for the model's call, says so; the model writes <out>/calls/calls.json and runs
#               the same command with --judged, which checks every quote (modelcalls.py).
#               A match with no accepted call is unconfirmed with one reason, what closes it and,
#               when the model said something, its lead (issue #58).
#               A call unconfirmed because the snapshot lacks a check command's output: an
#               interactive run asks once to run those exact read-only commands; on yes
#               network-snapshot's runner runs them and saves the output with the snapshot, and the
#               waiting calls are judged again; never in an unattended run (missingoutput.py, #66).
# ============================================================
import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pluginlib  # noqa: E402,F401  (puts the network-ops lib on the path)
import prereq  # noqa: E402  (what this skill needs, and how it stops when something is missing)
prereq.require_packages("network-vuln-scan")    # before the first import that needs one

import yaml  # noqa: E402

import accepted_risk  # noqa: E402
import advisories  # noqa: E402
import changes  # noqa: E402
import coverage  # noqa: E402
import events as events_mod  # noqa: E402
import fgt_logs  # noqa: E402  (the FortiGate IPS log network-snapshot saved)
import fixoptions  # noqa: E402  (fix options with the model's cited trade-offs, the upgrade-path note)
import freshness  # noqa: E402
import missingoutput  # noqa: E402  (ask before running a check command the snapshot has no output of)
import modelcalls  # noqa: E402  (the run-time path: evidence, the model's calls and their check)
import scanfolder  # noqa: E402  (where this network's scan data lives, chosen on the first run)
import report  # noqa: E402
import rollup as fleet  # noqa: E402
import scoring  # noqa: E402
import support  # noqa: E402  (end of security support, looked up at run time)
import tags  # noqa: E402
import versions  # noqa: E402
import workbook  # noqa: E402  (the Excel workbook, or its CSV fallback)
import lookup  # noqa: E402  (one finding from the last report, for follow-up questions)
import devicefacts  # noqa: E402  (after pluginlib, which puts it on the path)
import snapshotfiles  # noqa: E402  (where network-snapshot saves what its API collectors read)
import snapshotrepo  # noqa: E402  (which snapshot repo: --repo, --network, else the one chosen on first use)

SETTINGS = HERE.parent / "settings"
SNAPSHOT_SCRIPT = HERE.parent.parent / "network-snapshot" / "scripts" / "snapshot.py"
EVENT_CHECK = re.compile(r"^EV-")   # the only entries in settings/checks.yaml the scan uses
# The general features (settings/platforms.yaml features): never one invented for a single advisory
FEATURE_LABELS = {"http_server": "the web UI (ip http server)", "smart_install": "Smart Install",
                  "snmp": "SNMP", "webvpn": "AnyConnect / WebVPN", "mgmt_http": "ASDM (http server)",
                  "sslvpn": "SSL VPN", "admin_web": "the admin web interface",
                  "globalprotect": "GlobalProtect", "ike": "IKE / IPsec VPN",
                  "mgmt_web": "the management web interface", "jweb": "J-Web",
                  "ssl_vpn": "Remote Access SSL VPN (crypto ssl policy)", "nxapi": "NX-API",
                  "ers_api": "the ISE ERS API", "ssh": "SSH"}


def load_platforms():
    """Per device_type: how to read the device (shared, lib/devicefacts/platforms.yaml) merged
    with how to match its CVEs (settings/platforms.yaml). Only types in both are returned."""
    read = devicefacts.load_platforms()
    cve = yaml.safe_load((SETTINGS / "platforms.yaml").read_text(encoding="utf-8"))
    return {p: {**read[p], **c} for p, c in cve.items() if p in read}


def load_all_checks():
    return yaml.safe_load((SETTINGS / "checks.yaml").read_text(encoding="utf-8"))


def load_checks():
    """The event checks the scan reports. Config checks in the same file are parked."""
    return {k: v for k, v in load_all_checks().items() if EVENT_CHECK.match(k)}


def load_devices(repo, site=None, device=None):
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    defaults = inv.get("defaults", {})
    devs = [{**defaults, **d} for d in inv["devices"]]
    if site:
        devs = [d for d in devs if d.get("site") == site]
    if device:
        devs = [d for d in devs if d["name"] == device]
    return devs


def load_inventory(repo):
    return yaml.safe_load((Path(repo) / "inventory.yaml").read_text(encoding="utf-8")) or {}


def fmc_entries(inventory, site=None, device=None):
    """The inventory's FMC entries in scope, and the problems with any entry left out: the same
    scope network-snapshot reads them in (devicefacts.fmc.in_scope)."""
    return devicefacts.fmc.in_scope(inventory, site, device)


def fmc_status(repo, entry):
    """When network-snapshot last tried and last read one FMC, and the error of the last try:
    {fmc, attempted_at, read_at, devices, error}, or None when it never tried."""
    return snapshotfiles.read_json(snapshotfiles.api_state_path(repo, entry["site"], entry["name"],
                                                                snapshotfiles.FMC_STATUS))


def fmc_records(repo, entry):
    """One FMC's FTD device records as network-snapshot committed them, with the time it read them
    ('collected', from its status), or None when it never read them."""
    saved = snapshotfiles.read_json(snapshotfiles.fmc_records_path(repo, entry["site"], entry["name"]))
    if saved is None:
        return None
    return {**saved, "collected": (fmc_status(repo, entry) or {}).get("read_at")}


def ftd_facts(inventory, repo, platforms, site=None, device=None):
    """Device facts for the FTDs each FMC in scope manages, from the device records network-snapshot
    saved at its last FMC read, with their inventory tags (the fmc entry's ftd:)."""
    defaults, out = inventory.get("defaults") or {}, []
    for e in fmc_entries(inventory, site, device)[0]:
        for rec in devicefacts.fmc.read(e, fmc_records(repo, e), platforms, defaults):
            if device and rec["name"] != device:
                continue
            tags.read(devicefacts.fmc.ftd_entry(e, rec["name"], defaults), rec)
            rec.pop("_parsed", None)
            out.append(rec)
    return out


def fmc_state(inventory, repo, site=None, device=None):
    """One line per FMC in scope for the report and the coverage gaps: {name, host, site, port,
    username, account, verify_tls, tried, error, read_at, devices, server_version}. tried: network-
    snapshot has tried to read it; error: what its last try got; read_at: its last good read."""
    entries, problems = fmc_entries(inventory, site, device)
    out = []
    for e in entries:
        saved = fmc_records(repo, e) or {}
        st = fmc_status(repo, e) or {}
        out.append({"name": e["name"], "host": e["host"], "site": e["site"], "port": e.get("port"),
                    "username": e["username"], "account": str(e.get("credential") or e["username"]),
                    "verify_tls": e.get("verify_tls") is not False, "tried": bool(st.get("attempted_at")),
                    "error": st.get("error") or None, "read_at": saved.get("collected"),
                    "devices": len(saved.get("devices") or []) if saved else None,
                    "server_version": saved.get("server_version")})
    return out, problems


def device_facts(dev, repo, platforms):
    """What the scan keeps about one device: the shared device facts (lib/devicefacts), with
    the parsed config dropped, and the device's inventory tags (asset criticality, exposure) with
    suggestions for the missing ones (tags.py). No config check is run."""
    out = devicefacts.read_device(dev, repo, platforms)
    tags.read(dev, out)
    out.pop("_parsed", None)
    return out


def cve_inputs(hit, dev, pcfg, cache, attacked, named=None):
    """Priority inputs for one CVE on one device, with the reason for each. named: the features
    its condition names (modelcalls.named_features); found from the CVE text when None.
    Returns (exposed, actively exploited, targeted, automatable, total, why, feature_off, named)."""
    rec = hit["record"]
    cid = rec["id"]
    why = {}
    kev = cid in cache["kev"] or bool(rec.get("kev_adp"))
    if kev:
        why["actively_exploited"] = "CISA KEV" + (" (ransomware use: Known)" if
                                                 cache["kev"].get(cid, {}).get("knownRansomwareCampaignUse") == "Known" else "")
    elif rec.get("vendor_exploited"):
        kev, why["actively_exploited"] = True, "vendor advisory reports exploitation"
    targeted = cid in attacked
    if targeted:
        why["targeted"] = "attack attempts seen in your IPS events"
    ssvc = rec.get("ssvc") or {}
    if "automatable" in ssvc and "technical_impact" in ssvc:
        auto, total = ssvc["automatable"] == "yes", ssvc["technical_impact"] == "total"
        why["automatable"] = why["technical_impact"] = "CISA Vulnrichment"
    else:
        auto, total = scoring.from_cvss((rec.get("cvss") or {}).get("vector"))
        if auto is None:
            auto, total = True, True
            why["automatable"] = why["technical_impact"] = "no CISA or CVSS data: assumed worst case"
        else:
            why["automatable"] = why["technical_impact"] = "derived from CVSS vector (no CISA answer yet)"

    vector = (rec.get("cvss") or {}).get("vector") or ""
    av = dict(p.split(":", 1) for p in vector.split("/") if ":" in p).get("AV")
    if named is None:
        named = modelcalls.named_features(rec, pcfg)
    feats = dev.get("features", {})
    # A feature the saved output cannot show (state unknown, or not read for this platform) is
    # never taken as off or as internal: the CVE is ruled down to "feature off" or "on, but not on
    # an internet-facing interface" only when every feature it names is known. One known feature
    # reachable from the internet decides it either way.
    known = [f for f in named if feats.get(f, {}).get("state") in (devicefacts.ON, devicefacts.OFF)]
    unknown = [f for f in named if f not in known]
    on = [f for f in known if feats[f]["state"] == devicefacts.ON]
    feature_off = False
    if known and (not unknown or any(feats[f]["internet"] for f in known)):
        exposed = any(feats[f]["internet"] for f in known)
        lab = lambda fs: " / ".join(FEATURE_LABELS.get(f, f) for f in fs)  # noqa: E731
        if exposed:
            why["publicly_exposed"] = f"{lab([f for f in known if feats[f]['internet']])} is reachable on an " \
                                      "internet-facing interface"
        elif on:
            why["publicly_exposed"] = f"{lab(on)} is on, but not on an internet-facing interface"
        else:
            feature_off = True
            why["publicly_exposed"] = f"the affected feature ({lab(known)}) looks off in the config"
    else:
        exposed = bool(dev.get("internet_facing"))
        why["publicly_exposed"] = dev.get("exposure_reason", "")
    if av in ("A", "L", "P") and exposed:
        # CVSS: Adjacent attacks can't cross a routed boundary; Local and Physical need access
        # to the device itself. Not reachable from the internet, whatever the device faces.
        exposed = False
        why["publicly_exposed"] = {"A": "attack vector Adjacent: the attacker must be on the same network segment",
                                   "L": "attack vector Local: the attacker needs a session on the device",
                                   "P": "attack vector Physical: the attacker needs the device in hand"}[av]
    return exposed, kev, targeted, auto, total, why, feature_off, named


def score_cve(ranking, inputs, rec, epss, why, off, criticality=None):
    """Priority and score for one CVE call (ranking 'priority', network-vuln-scan), or the BOD 26-04
    deadline (ranking 'deadline', the parked seccheck.py, where attempts count as known exploited).
    A not-affected call is capped at the lowest level: it is listed, never counted. criticality:
    the device's asset criticality from the inventory (priority ranking only), None when untagged."""
    exposed, kev, targeted, auto, total = inputs
    if ranking == "deadline":
        if targeted:
            why["known_exploited"] = "; ".join(x for x in (why.get("actively_exploited"), why["targeted"]) if x)
        elif kev:
            why["known_exploited"] = why["actively_exploited"]
        return scoring.score(exposed, kev or targeted, auto, total, epss.get("percentile", 0),
                             cap="upgrade" if off else None)
    severity = scoring.severity(rec)        # the vendor's rating, else CVSS with its vector
    sev, why["severity"] = scoring.magnitude(severity), severity["text"]
    why["criticality"] = (f"set in inventory (criticality: {criticality})" if criticality else
                          "not tagged in the inventory: priority not adjusted")
    return scoring.prioritize(exposed, kev, auto, total, targeted, magnitude=sev, epss=epss.get("percentile"),
                              cap=scoring.PRIORITIES[-1] if off else None, criticality=criticality)


def cve_title(rec, cache):
    """KEV name, else the vendor's title, else the first sentence of the description."""
    kev = cache["kev"].get(rec["id"])
    if kev:
        return kev["vulnerabilityName"]
    title = rec.get("title") or ""
    if title and not title.startswith(rec.get("description", "")[:40]):
        return title
    return re.split(r"(?<=[a-z0-9)])\. ", rec.get("description", ""), maxsplit=1)[0][:160]


def signature_maps(cache):
    """({IPS signature ID: CVEs}, {signature name, lower case: CVEs}) from the advisory cache: the
    threat IDs Palo Alto lists, and the FortiGuard IPS signature names Fortinet's workarounds give."""
    ids, names = {}, {}
    for rec in (cache or {}).get("records", {}).values():
        for sid in rec.get("sig_ids", []):
            ids.setdefault(sid, set()).add(rec["id"])
        for name in advisories.sig_names(rec.get("workarounds")):
            names.setdefault(name, set()).add(rec["id"])
    return ids, names


def read_event_files(args, out_dir, notes):
    """(summary, events) from the exported event files (--events), with signatures mapped to CVEs.
    (None, []) without event files."""
    if not getattr(args, "events", None):
        return None, []
    evs = []
    for f in args.events:
        evs += events_mod.read_events(f)
    ids, names = signature_maps(advisories.load(out_dir / "advisories"))
    for e in evs:
        e["cves"] = sorted(set(e["cves"]) | ids.get(e["sig_id"], set())
                           | names.get(e["signature"].strip().rstrip(".").lower(), set()))
    if not evs:
        notes.append("event files given, but no IPS/threat events could be read from them")
    return (events_mod.summarize(evs, args.bucket_minutes) if evs else None), evs


def read_events(args, out_dir, notes):
    """Event summary from the exported files, with signatures mapped to CVEs. None without events."""
    return read_event_files(args, out_dir, notes)[0]


# ---------- FortiGate IPS log, as network-snapshot read it (issues #36, #67) ----------
def fortigate_reads(devices, repo):
    """Per FortiGate in scope: its API entry (None: no api_credential), the log network-snapshot
    saved for it (None: never read) and its entries. Returns ([{name, host, entry, saved,
    entries}], problems with the inventory's API settings)."""
    entries, problems = devicefacts.fortigate_api.entries(devices)
    by = {e["name"]: e for e in entries}
    out = []
    for d in devices:
        if d.get("device_type") != "fortinet":
            continue
        saved = fgt_logs.load(repo, d) if d["name"] in by else None
        out.append({"name": d["name"], "host": d.get("host"), "entry": by.get(d["name"]), "saved": saved,
                    "entries": fgt_logs.entries_of(saved)})
    return out, problems


def fortigate_entries(fgts):
    """Every log entry this run can use: what network-snapshot kept of each FortiGate's IPS log."""
    return [e for f in fgts for e in f["entries"]]


def fortigate_evidence(fgts, affected, maps):
    """The log entries that name a CVE a device here is affected by, as events, and one report line
    per FortiGate. Entries that match nothing are dropped."""
    evs, rows = [], []
    for f in fgts:
        saved = f["saved"] or {}
        last = saved.get("last_read") or {}
        row = {"name": f["name"], "host": f["host"], "configured": f["entry"] is not None,
               "account": (f["entry"] or {}).get("credential"), "port": (f["entry"] or {}).get("port"),
               "tried": bool(saved.get("attempted_at")), "error": saved.get("error") or None,
               "read_at": saved.get("read_at"), "source": saved.get("source"),
               "window_from": _ms_text(saved.get("window_from_ms")), "window_to": _ms_text(last.get("now_ms")),
               "rows": len(f["entries"]) if saved else None, "matched": 0, "evidence": 0,
               "truncated": bool(last.get("truncated")), "partial": bool(last.get("partial"))}
        if f["entry"] is not None:
            kept = fgt_logs.match(f["entries"], *maps, affected)
            row["matched"] = row["evidence"] = len(kept)
            evs += fgt_logs.as_events(kept)
        rows.append(row)
    return evs, rows


def _ms_text(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).isoformat(timespec="seconds") if ms else None


def version_rule_outs(d, pcfg, ruled):
    """One device's version rule-outs for the not-affected appendix: the CVEs the advisory cache
    lists for its platform whose affected ranges leave its running version out, each with its proof
    (the device's version line, the version data that decided and its ranges) and links."""
    pcfg = advisories.for_device(pcfg, d)
    return {"device": d["name"], "version": d["version"], "version_evidence": d.get("version_evidence"),
            "count": len(ruled),
            "cves": [{"id": r["cve"], "ruled_out_by": r["ruled_out_by"], "affected": r["affected"],
                      "links": modelcalls.links(r["record"], pcfg)}
                     for r in sorted(ruled, key=lambda r: r["cve"])]}


def cve_findings(facts, platforms, cache, attacked, notes, judge, ranking="priority", ruled_out=None):
    """One finding per CVE, listing every device it affects. Returns (findings, groups by CVE).
    judge: the run's model calls (modelcalls.Session), which decides every version match (ADR
    0004): the model's call when it passes the quote check, else unconfirmed with its reason.
    ranking: 'priority' (P1-P4, this scan) or 'deadline' (BOD 26-04, the parked seccheck.py).
    ruled_out: a list that gets each device's version rule-outs (version_rule_outs), when given."""
    cve_groups, findings = {}, []
    if not cache:
        return findings, cve_groups
    age = coverage.cache_age_days(cache)
    if age > coverage.STALE_DAYS:
        notes.append(f"advisory cache is {age} days old: run fetch again for current KEV and EPSS")
    for d in facts:
        if not d.get("version"):
            continue
        pcfg = platforms[d["platform"]]
        if pcfg.get("cve_matching") == "manual":
            d["notes"].append(f"{pcfg['vendor']} CVE records aren't machine-readable: check version "
                              f"{d['version']} by hand at {pcfg['psirt']}")
            continue
        if d["platform"] not in cache["platform_cves"]:
            d["notes"].append("no advisory data for this platform in the cache: run fetch again")
            continue
        hits, stats = advisories.match(d, pcfg, cache)
        ruled = stats.pop("ruled_out", [])
        stats["ruled_out_by_version"] = len(ruled)
        d["cve_stats"] = stats
        if ruled_out is not None and ruled:
            ruled_out.append(version_rule_outs(d, pcfg, ruled))
        fixed = fixed_releases(hits, d["version"], pcfg, cache, d["platform"])
        for h in hits:
            cid = h["cve"]
            c = judge.decide(h, d, pcfg)
            # attempts count as targeted only where the device is affected (spec #16 story 37)
            seen = attacked if c["status"] == modelcalls.AFFECTED else ()
            *inputs, why, _, named = cve_inputs(h, d, pcfg, cache, seen, c["named"])
            off = c["status"] == modelcalls.NOT_AFFECTED
            epss = cache["epss"].get(cid, {})
            # Unconfirmed: scored as if the condition held (the priority it would have if confirmed).
            # On the run-time path it names no feature: the device's own exposure, the worst case.
            s = score_cve(ranking, inputs, h["record"], epss, why, off, d.get("criticality"))
            g = cve_groups.setdefault(cid, {"type": "cve", "id": cid, "title": cve_title(h["record"], cache),
                                            "record": h["record"], "epss": epss, "links": c["links"],
                                            "kev": cache["kev"].get(cid), "devices": []})
            entry = {"device": d["name"], "version": d["version"], "model": d.get("model"),
                     "matched_by": h["matched_by"], "feature_off": off,
                     "features_named": named, "why": why, **s,
                     **{k: v for k, v in c.items() if k not in ("named", "links")},
                     "fixed_releases": fixed[cid]}
            if h.get("disagree"):
                entry["source_disagreements"] = h["disagree"]
            if h.get("first_fixed") is not None:
                entry["first_fixed"] = h["first_fixed"]
            g["devices"].append(entry)
    for g in cve_groups.values():
        rec = g.pop("record")
        findings.append(_cve_finding({**g, "cvss": rec.get("cvss"), "severity": scoring.severity(rec),
                                      "disagreements": disagreements(rec, g["devices"]),
                                      "published": rec.get("published"),
                                      "refs": rec.get("refs"), "vendor_exploited": rec.get("vendor_exploited"),
                                      "conditions": rec.get("configurations") or None,
                                      "workaround": rec.get("workarounds") or None,
                                      "attacks_seen": g["id"] in attacked and any(
                                          x["status"] == modelcalls.AFFECTED for x in g["devices"])},
                                     g["devices"]))
    return findings, cve_groups


def disagreements(rec, devices):
    """Where the advisory sources disagree for one CVE: on how bad it is (the record) and on the
    versions (each device's match), as [{about: severity | versions, text, devices}]."""
    out = [{"about": "severity", "text": t, "devices": []} for t in scoring.severity_disagreements(rec)]
    by_text = {}
    for x in devices:
        for t in x.get("source_disagreements") or []:
            by_text.setdefault(t, []).append(x["device"])
    out += [{"about": "versions", "text": t, "devices": ds} for t, ds in by_text.items()]
    return out


def _cve_finding(f, devices):
    """One CVE finding over these device entries: the top-level score, priority (or deadline),
    inputs and drivers are the worst device's."""
    devices = sorted(devices, key=scoring.sort_key)
    best = devices[0]
    keys = ("score", "action", "inputs", "why", "priority", "deadline", "rule", "drivers", "epss_percentile")
    return {**f, "devices": devices, **{k: best[k] for k in keys if k in best}}


def split_calls(findings):
    """Split CVE findings by the call on each device: (affected findings, unconfirmed, not
    affected). A CVE affected on one device and ruled out on another appears in both lists, each
    with its own devices. Other findings stay with the affected ones."""
    out = {modelcalls.AFFECTED: [], modelcalls.UNCONFIRMED: [], modelcalls.NOT_AFFECTED: []}
    for f in findings:
        if f["type"] != "cve":
            out[modelcalls.AFFECTED].append(f)
            continue
        for status, lst in out.items():
            devs = [x for x in f["devices"] if x["status"] == status]
            if devs:
                lst.append(cve_subset(f, devs))
    for lst in out.values():
        lst.sort(key=lambda f: (*scoring.sort_key(f), f["id"]))
    return out[modelcalls.AFFECTED], out[modelcalls.UNCONFIRMED], out[modelcalls.NOT_AFFECTED]


def by_priority(findings, field="priority"):
    """A CVE finding whose devices sit at different priorities becomes one finding per priority, each
    over the devices at that priority (spec #16 stories 19 and 52): the sections and the summary
    counts then follow each device's own priority, not the worst device's. Other findings pass."""
    out = []
    for f in findings:
        bands = list(dict.fromkeys(x[field] for x in f.get("devices") or [])) if f["type"] == "cve" else []
        if len(bands) < 2:
            out.append(f)
            continue
        out += [cve_subset(f, [x for x in f["devices"] if x[field] == b]) for b in bands]
    return out


def cve_subset(f, devs):
    """One CVE finding over some of its device entries, keeping only those devices' version
    disagreements (severity ones hold for every device)."""
    names = {x["device"] for x in devs}
    dis = [{**d, "devices": [n for n in d["devices"] if n in names]} for d in f.get("disagreements") or []
           if d["about"] != "versions" or names & set(d["devices"])]
    return _cve_finding({**f, "disagreements": dis} if "disagreements" in f else f, devs)


def _release_state(release, rec, pcfg):
    """Whether a release is affected by one CVE, read from its record the way advisories.match
    reads the running version: the vendor's version data, then CVE.org's copy, then NVD CPE data."""
    state, _ = versions.affected_by(release, rec.get("affected") or [], pcfg["cna_product"])
    if state == "unknown" and rec.get("cve_org_affected") is not None:
        state, _ = versions.affected_by(release, rec["cve_org_affected"], pcfg["cna_product"])
    if state == "unknown":
        state = versions.affected_by_cpe(release, rec.get("cpe", []), pcfg.get("cpe", []))
    return state


def _clears_candidate(release, hit, pcfg, cache=None, platform=None):
    """Whether a candidate release named by the advisory data is proven to clear one hit.
    When Cisco's Software Checker gave first_fixed releases, same-train releases follow
    versions.clears(); a release on another train is cleared only when cached openVuln data for
    that release does not list the CVE (and the CVE's own record does not mark it affected).
    Without first_fixed (no key, or another vendor), the CVE's own affected list decides
    (_release_state == 'unaffected'), never overriding an openVuln answer that lists the CVE."""
    cid, rec = hit["cve"], hit["record"]
    ov = advisories.openvuln_answer({"platform": platform, "version": release}, cache) \
        if (cache and platform) else None
    if hit.get("first_fixed"):
        own = versions.first_per_train(hit["first_fixed"])
        if any(versions.train(f) == versions.train(release) for f in own):
            return versions.clears(release, own)
        if ov is None or cid in ov:
            return False
        return _release_state(release, rec, pcfg) != "affected"
    if ov is not None and cid in ov:
        return False
    return _release_state(release, rec, pcfg) == "unaffected"


def fixed_releases(hits, version, pcfg, cache=None, platform=None):
    """{CVE: its first fixed release per train, newer than the running version} for one device's
    hits. The candidates are every release the hits' advisory data names as a fix (Cisco's Software
    Checker first fixed releases, the end of an affected range); each CVE keeps those its own data
    clears: Cisco's first fixed on the same train, a cross-train candidate proven clear by cached
    openVuln data, else its record lists the release as not affected. Releases built for other hardware
    are left out (versions.fits_hardware). [] when its data names none (the report then shows its workaround)."""
    def named(h):
        if h.get("first_fixed"):
            return h["first_fixed"]
        rec = h["record"]
        return versions.fix_points((rec.get("affected") or []) + (rec.get("cve_org_affected") or []),
                                   pcfg["cna_product"], rec.get("cpe"), pcfg.get("cpe", []))
    every = list(dict.fromkeys(r for h in hits for r in named(h)))
    pool = [r for r in every if versions.cmp(r, version) > 0
            and versions.fits_hardware(r, version, pcfg.get("hardware_lock"), every)]
    out = {}
    for h in hits:
        ok = [r for r in pool if _clears_candidate(r, h, pcfg, cache, platform)]
        out[h["cve"]] = versions.first_per_train(ok)
    return out


def _today():
    return dt.date.today()


def support_warning(d, look, platforms):
    """The one-line warning for a device whose release no longer receives security fixes, with the
    date it rests on and where and when that date was looked up (support.Lookup), or None.
    Planning for end of support is the later network-lifecycle-check (ADR 0001): this is only the
    warning."""
    pc = advisories.for_device(platforms.get(d.get("platform")), d)
    return support.warning(d, look.device(d, pc, advisories.platform_label(pc, d)))


def _no_target_reason(device, with_fix, pcfg, cache):
    """Plain-English reason why no single named release could be proven to clear every CVE in
    with_fix ({cve: [fixed releases newer than running]})."""
    by_train = {}
    for rs in with_fix.values():
        for r in rs:
            tr = versions.train(r)
            if tr not in by_train or versions.cmp(r, by_train[tr]) > 0:
                by_train[tr] = r
    parts = []
    for tr in sorted(by_train):
        cand = by_train[tr]
        unclear = sorted(c for c, rs in with_fix.items() if not versions.clears(cand, rs))
        if not unclear:
            continue
        entry = advisories.openvuln_entry(device.get("platform"), cand, cache)
        ov = advisories.openvuln_answer({"platform": device.get("platform"), "version": cand}, cache) \
            if cache else None
        affected, unverified = [], []
        for c in unclear:
            rec = ((cache or {}).get("records") or {}).get(c)
            if (ov is not None and c in ov) or (rec and _release_state(cand, rec, pcfg) == "affected"):
                affected.append(c)
            else:
                unverified.append(c)
        bits = []
        if affected:
            bits.append(f"is still affected by {', '.join(affected)}")
        if unverified:
            err = (entry or {}).get("error")
            bits.append(f"could not be verified for {', '.join(unverified)} ({err})" if err else
                        f"is not proven to clear {', '.join(unverified)}")
        parts.append(f"{cand} {' and '.join(bits)}")
    trains = ", ".join(".".join(map(str, tr)) for tr in sorted(by_train))
    if not parts:
        return "no single named release can be proven to clear every CVE"
    return f"no single named release can be proven to clear every CVE (fixes span trains {trains}: {'; '.join(parts)})"


def upgrade_plan(findings, facts, platforms, ranking="priority", today=None, look=None, paths=None, cache=None):
    """Per device: how many CVEs, how many in KEV, the worst priority (or deadline) among them, and
    one upgrade target: the release that fixes every affected CVE on it (versions.upgrade_target),
    with the per-CVE fixed releases as proof, the workaround of each CVE no fixed release covers,
    the warning when the running release no longer receives security fixes and, with paths
    (fixoptions.UpgradePaths), the note on a step upgrade or hotfix for the move (issue #63)."""
    field, order = ("deadline", scoring.ORDER) if ranking == "deadline" else ("priority", scoring.PRIORITIES)
    look = look or support.Lookup(None, today or _today())
    rollup = []
    for d in facts:
        mine = [(f, x) for f in findings if f["type"] == "cve" for x in f["devices"] if x["device"] == d["name"]]
        if not mine:
            continue
        by = {b: sum(1 for _, x in mine if x[field] == b) for b in order}
        worst = next(b for b in order if by[b])

        pc = advisories.for_device(platforms.get(d["platform"]), d)
        label = advisories.platform_label(pc, d)

        def state(r):
            return look.state(pc, r, label)
        fixed = {f["id"]: x.get("fixed_releases") or [] for f, x in mine}
        t = versions.upgrade_target(d["version"], fixed, state)
        # the vendor's workaround text: the record's, else the unconfirmed call's, else where to look
        work = {f["id"]: f.get("workaround") or x.get("workaround") or "see the workarounds section of the advisory"
                for f, x in mine}
        cves = {f["id"]: f for f, _ in mine}
        target_past = state(t["target"]) == "past" if t["target"] else False
        with_fix = {c: [r for r in rs if versions.cmp(r, d["version"]) > 0] for c, rs in fixed.items()}
        with_fix = {c: rs for c, rs in with_fix.items() if rs}
        no_target = None if t["target"] else (
            f"no fixed release in the advisory data: check {platforms[d['platform']].get('psirt') or 'the vendor advisory'}"
            if not with_fix else _no_target_reason(d, with_fix, pc, cache))
        rollup.append({"device": d["name"], "version": d["version"], "model": d.get("model"), "cves": len(mine),
                       "kev": sum(1 for f, _ in mine if f["kev"]), f"by_{field}": by, "worst": worst,
                       "feature_off": sum(1 for _, x in mine if x["feature_off"]),
                       "upgrade_to": t["target"],
                       "no_target_reason": no_target,
                       "clears": len(mine) - len(t["no_fix"]) if t["target"] else 0,
                       "upgrade_options": t["options"],
                       "upgrade_to_past_support": target_past,
                       "fixed_per_cve": {c: rs for c, rs in sorted(fixed.items()) if rs},
                       "no_fixed_release": [{"cve": c, "workaround": work[c],
                                             "advisory": (cves[c].get("links") or {}).get("advisory")}
                                            for c in t["no_fix"]],
                       "end_of_security_support": support_warning(d, look, platforms),
                       "upgrade_path": paths.note(pc, label, d["name"], d["version"], t["target"]) if paths else None,
                       "check_fixed_release": platforms[d["platform"]].get("psirt")})
    rollup.sort(key=lambda r: (order.index(r["worst"]), -r["kev"], -r["cves"]))
    return rollup


def build(args):
    """The scan: device facts, then events, then CVEs, then what the run could not get (coverage
    gaps, compared with the run history in out_dir). No config check is run or reported."""
    repo = Path(args.repo).expanduser()
    out_dir = Path(args.out).expanduser()
    platforms, checks = load_platforms(), load_checks()
    devices = load_devices(repo, args.site, args.device)
    facts = [device_facts(d, repo, platforms) for d in devices]
    notes = []
    inventory = load_inventory(repo)
    fmc, problems = fmc_state(inventory, repo, args.site, args.device)
    notes += problems + [f"FMC {f['name']}: its certificate is not checked (verify_tls: false in the inventory)"
                         for f in fmc if not f["verify_tls"]]
    for r in ftd_facts(inventory, repo, platforms, args.site, args.device):     # FTDs, from FMC
        if any(r["name"] == f["name"] for f in facts):
            notes.append(f"FTD {r['name']} (FMC {r['managed_by']}) has the name of an inventory device: left out")
        else:
            facts.append(r)
    by_name = {f["name"]: f for f in facts}
    ev_summary, file_evs = read_event_files(args, out_dir, notes)  # attack attempts raise the CVEs they hit
    cache = None if args.no_cves else advisories.load(out_dir / "advisories")
    if not args.no_cves and cache is None:
        notes.append("no advisory cache: run 'vulnscan.py fetch' first. CVE matching skipped.")
    maps = signature_maps(cache)
    fgts, fgt_problems = fortigate_reads(devices, repo)     # IPS log, as network-snapshot read it
    notes += fgt_problems + [f"FortiGate {f['name']}: the API certificate is not checked (verify_tls: false in the "
                             "inventory)" for f in fgts if f["entry"] and f["entry"].get("verify_tls") is False]
    attacked = set((ev_summary or {}).get("cve_events", {})) | \
        {c for e in fortigate_entries(fgts) for c in fgt_logs.cves_for(e, *maps)}
    by_version = []     # the not-affected appendix's version rule-outs, per device
    judge = modelcalls.Session(repo, out_dir, coverage.refused_commands(repo))
    findings, _ = cve_findings(facts, platforms, cache, attacked, notes, ruled_out=by_version, judge=judge)
    judge.save()        # the calls that passed the check, for later runs (a scheduled one too)
    notes += judge.problems
    args.to_judge = judge.document()    # scan() writes it once the report is written
    findings, unconfirmed, not_affected = split_calls(findings)
    # attempts count only against CVEs a device here is affected by
    affected = {f["id"]: f for f in findings if f["type"] == "cve"}
    api_evs, fgt_rows = fortigate_evidence(fgts, affected, maps)
    if ev_summary or api_evs:
        summ = ev_summary or {"signature_spikes": [], "source_spikes": [], "not_blocked": {}}
        # spikes and not-blocked read the exported files only: the API keeps matched entries alone
        summ = {**summ, "cve_events": events_mod.by_cve(file_evs + api_evs)}
        findings += event_findings(summ, checks, affected, by_name, cache)
    # accepted risk after the event findings: attempts at an accepted CVE still raise their P1
    findings, accepted, exceptions = accepted_risk.apply(findings, accepted_risk.load(repo), cve_subset)
    notes += accepted_risk.problems(exceptions)
    findings = by_priority(findings)    # a CVE at P1 on one device and P2 on two is listed under each
    findings.sort(key=lambda f: (*scoring.sort_key(f), f["id"]))
    # each CVE finding's fix options, with the model's cited trade-offs (issue #63)
    trade = fixoptions.TradeOffs(out_dir)
    fixoptions.attach([findings, unconfirmed], (cache or {}).get("records"), trade)
    trade.save()        # the trade-offs that passed the check, for later runs (issue #65)
    findings, hygiene = fleet.split_tiers(findings, checks)
    unique = fleet.unique(findings)
    count = lambda fs: fleet.counts(fs, "priority", scoring.PRIORITIES)  # noqa: E731
    generated = dt.datetime.now().isoformat(timespec="seconds")
    today = _today()
    look = support.Lookup(out_dir, today)    # endoflife.date, then the model's reads of vendor pages
    support_warnings = [{"device": d["name"], "version": d["version"], **w} for d in facts if d.get("version")
                        for w in [support_warning(d, look, platforms)] if w]
    notes += look.problems
    if look.document():     # vendor pages for the model to read, in the same to-judge.json
        args.to_judge["end_of_support"] = look.document()
    paths = fixoptions.UpgradePaths(out_dir, today)
    plan = upgrade_plan(findings, facts, platforms, today=today, look=look, paths=paths, cache=cache)
    notes += trade.problems + paths.problems
    if trade.document() or paths.document():    # trade-offs to write and upgrade-path pages to read
        args.to_judge["advisories"] = {**args.to_judge.get("advisories", {}), **trade.advisories}
        args.to_judge["fix_options"] = {k: v for k, v in (("trade_offs", trade.document()),
                                                           ("upgrade_paths", paths.document())) if v}
    rep = {"kind": "vuln-scan", "ranking": "priority", "generated": generated,
           "repo": str(repo), "snapshot": snapshot_info(repo),
           "advisory_cache": {"fetched": cache["fetched"], "kev_version": cache["kev_version"],
                              "age_days": coverage.cache_age_days(cache)} if cache else None,
           "devices": [{k: v for k, v in d.items() if k != "findings"} for d in facts],
           "counts": count(findings), "counts_unique": count(unique),
           "upgrade_plan": plan,
           "end_of_security_support": support_warnings,
           "findings": findings, "findings_unique": unique, "unconfirmed": unconfirmed,
           "not_affected": not_affected, "not_affected_by_version": by_version, "hygiene": hygiene,
           "accepted_risk": sorted(accepted, key=lambda f: (*scoring.sort_key(f), f["id"], f["device"])),
           "exceptions": exceptions,
           "fmc": fmc, "events": _ev_light(ev_summary), "fortigate_logs": fgt_rows, "notes": notes,
           "untagged": tags.untagged(facts),
           "model_calls": {**judge.summary(), "end_of_support_to_read": len(look.asks),
                           "end_of_support_file": str(look.path) if look.path else None,
                           **trade.summary(), **paths.summary()},
           "lab_tested": lab_tested_section(facts, platforms, judge.held),
           "setup_tips": coverage.setup_tips(facts, cache),
           "coverage": coverage_report(facts, devices, unconfirmed, cache, platforms, repo, out_dir, generated,
                                       args.no_cves, fmc, fgt_rows, look.unknown)}
    rep.update(report.analysis(rep, checks))
    return rep


def lab_tested_section(facts, platforms, held=0):
    """Which platforms the model's calls are lab-tested on (every one the settings name), which
    platforms of this run are not, with their devices, how many not-affected calls were held on
    them, and how to report a wrong call (issue #60, spec #16 story 71)."""
    lab = []
    for p, c in platforms.items():
        for over in [{}] + list((c.get("by_os") or {}).values()):
            pc = {**advisories.for_device(c, {}), **over}
            if advisories.lab_tested(pc):
                lab.append(advisories.platform_label(pc, platform=p))
    others = {}
    for d in facts:
        pcfg = platforms.get(d.get("platform"))
        if not d.get("version") or not pcfg or pcfg.get("cve_matching") == "manual":
            continue
        pc = advisories.for_device(pcfg, d)
        if not advisories.lab_tested(pc):
            others.setdefault(advisories.platform_label(pc, d), []).append(d["name"])
    return {"platforms": sorted(dict.fromkeys(lab)),
            "not_lab_tested": [{"platform": k, "devices": v} for k, v in sorted(others.items())],
            "held": held, "report_wrong_call": modelcalls.REPORT_WRONG_CALL}


def scope(devices, fmc=None):
    """The names a run checked: its devices, and each FMC it read (an FMC gap is checked only then)."""
    return [d["name"] for d in devices] + [f["name"] for f in fmc or [] if f.get("tried")]


def coverage_report(facts, devices, unconfirmed, cache, platforms, repo, out_dir, at, no_cves=False, fmc=None,
                    fgt=None, no_support_date=()):
    """What the run could not get, each with its fix, compared with the last run (coverage.py).
    fgt: each FortiGate's IPS log as network-snapshot read it (fortigate_evidence)."""
    snap = coverage.load_snapshot_report(repo)
    gaps = coverage.gaps(facts, devices, unconfirmed, cache, platforms, snap,
                         repo, no_cves, fmc=fmc, fgt=fgt)
    gaps = coverage.with_support_gaps(gaps, no_support_date)     # no end-of-support date (support.py)
    snap_scope = None if snap is None else set(snap.get("devices_ok") or []) | \
        {f.get("device") for f in snap.get("failures") or []}
    cov = coverage.compare(gaps, coverage.load_history(out_dir), scope(facts, fmc), snap_scope, at)
    cov["proposals"] = coverage.proposals(cov["gaps"])
    cov["snapshot_report"] = {k: snap.get(k) for k in ("taken", "target", "commit")} if snap else None
    cov["history"] = str(coverage.history_path(out_dir))
    return cov


def snapshot_info(repo):
    """Commit and date of the snapshot repo's HEAD, read with git (read-only). None if not a repo."""
    try:
        out = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%h|%cI"], capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode or "|" not in out.stdout:
        return None
    commit, date = out.stdout.strip().split("|", 1)
    return {"commit": commit, "date": date}


def event_findings(summ, checks, cve_groups, by_name, cache, ranking="priority"):
    """One finding per attack campaign. A signature tied to a CVE a device here is affected by becomes
    one EV-TARGETS-VULNERABLE finding (targeted: P1) that carries its spike and not-blocked counts;
    spikes and not-blocked findings are only kept for what is left. ranking as in cve_findings."""
    out = []
    ip_owner = {ip: n for n, d in by_name.items() for ip in d.get("interface_ips", [])}
    kev = (cache or {}).get("kev", {})

    def add(check, detail, exposed, kev_, auto, total, tiebreak, cap=None, targeted=False, **extra):
        c = checks[check]
        if ranking == "deadline":
            s = scoring.score(exposed, kev_ or targeted, auto, total, tiebreak, cap, cve=False)
        else:
            # House rule 6: a spike where every event was blocked is at most P3 (was 60 days). House
            # rule 6a: an event that targets no CVE a device here is affected by is at most P2: P1
            # is for vulnerabilities on this network, not attempts at someone else's software.
            s = scoring.prioritize(exposed, kev_, auto, total, targeted, magnitude=tiebreak,
                                   cap="P3" if cap == "60d" else None if targeted else "P2")
        out.append({"type": "event", "id": check, "title": c["title"], "detail": detail,
                    "why_it_matters": c["why"], "fix": c["fix"], "sources": c["sources"], **s, **extra})

    covered_sigs = set()
    for cid, e in summ["cve_events"].items():
        g = cve_groups.get(cid)
        if not g:
            continue
        covered_sigs |= set(e["signatures"])
        devs = [x["device"] for x in g["devices"]]
        hit_dev = sorted({ip_owner[t] for t, _ in e["targets"] if ip_owner.get(t) in devs})
        spike = next((sp for sp in summ["signature_spikes"] if sp["key"] in e["signatures"]), None)
        not_blocked = e["count"] - e["blocked"]
        top_in = max(g["devices"], key=lambda x: x["score"])["inputs"]
        add("EV-TARGETS-VULNERABLE",
            f"{e['count']} attempt(s) at {cid} ({e['signatures'][0]}); affected: {', '.join(devs)}"
            + (f", aimed at {', '.join(hit_dev)} directly" if hit_dev else "")
            + (f"; {not_blocked} NOT blocked" if not_blocked else "; all blocked")
            + (f"; seen in {', '.join(e['logs'])}" if e.get("logs") else ""),
            e["public_source"], top_in.get("actively_exploited", False), top_in["automatable"],
            top_in["technical_impact"] == "total", 1.0, targeted=True, cve=cid, targets=e["targets"],
            sources_seen=e["sources"], spike=spike, evidence=e.get("evidence") or [])

    campaign_srcs = {s for sp in summ["signature_spikes"] if sp["key"] in covered_sigs for s, _ in sp["sources"]}
    for sig, e in summ["not_blocked"].items():
        if sig in covered_sigs:
            continue
        add("EV-NOT-BLOCKED", f"'{sig}' ({e['severity']}) seen {e['count']} time(s), action "
            f"{'/'.join(e['actions']) or 'none'}; targets {', '.join(t for t, _ in e['targets'])}",
            e["public_source"], any(c in kev for c in e["cves"]), True, e["severity"] == "critical",
            min(e["count"] / 100, 1), signature=sig, targets=e["targets"], sources_seen=e["sources"],
            cves=e["cves"])
    for kind, key in (("signature_spikes", "EV-SPIKE-SIGNATURE"), ("source_spikes", "EV-SPIKE-SOURCE")):
        for sp in summ[kind]:
            if (key == "EV-SPIKE-SIGNATURE" and sp["key"] in covered_sigs) or \
                    (key == "EV-SPIKE-SOURCE" and sp["key"] in campaign_srcs):
                continue
            what = f"'{sp['key']}'" if key == "EV-SPIKE-SIGNATURE" else \
                f"source {sp['key']} ({sp['distinct_signatures']} different signatures)"
            base = (f"not seen in the {sp['history_buckets']} hour(s) before" if sp["new"] else
                    f"normal {sp['median']:g} per hour, modified z {sp['z'] if sp['z'] is not None else 'n/a'}")
            add(key, f"{what}: {sp['count']} events {sp['start'][5:16]} to {sp['end'][11:16]} ({base}); "
                + ("all blocked" if sp["all_blocked"] else f"{sp['count'] - sp['blocked']} NOT blocked"),
                sp["public_source"], any(c in kev for c in sp["cves"]), True,
                any(s == "critical" for s in sp.get("severities", [])),
                min(sp["count"] / 1000, 1), cap="60d" if sp["all_blocked"] else None, spike=sp)
    return out


def _ev_light(s):
    if not s:
        return None
    return {k: s[k] for k in ("events", "rows", "buckets", "bucket_minutes", "first", "last", "top_signatures")}


def refresh_advisories(args, platforms):
    """Refresh the advisory cache for the platforms in the inventory (needs the internet)."""
    repo = Path(args.repo).expanduser()
    devices = load_devices(repo)
    ftd = ftd_facts(load_inventory(repo), repo, platforms)       # FTDs, as network-snapshot last read them
    types = {d.get("device_type") for d in devices} | {r["platform"] for r in ftd}
    used = sorted(p for p in types & set(platforms) if platforms[p].get("cve_matching") != "manual")
    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    support.fetch(platforms, used, Path(args.out).expanduser() / "advisories", log,   # keeps the last answer on error
                  today=_today())
    return advisories.fetch(platforms, used, Path(args.out).expanduser() / "advisories", args.cves,
                            args.max_age_days, log=log, versions_in_use=cisco_versions(devices, repo, platforms, ftd),
                            creds=credential_lookup(repo, log), running=running_versions(devices, repo, platforms))


def running_versions(devices, repo, platforms):
    """{platform: [software versions]} of the inventory's devices whose vendor reader takes the fixed
    releases from the advisory (advisories.FIXES_SOURCES). Only compared here, never sent."""
    out = {}
    for d in devices:
        p = d.get("device_type")
        if (platforms.get(p) or {}).get("advisory_source") in advisories.FIXES_SOURCES:
            v = devicefacts.read_device(d, repo, platforms).get("version")
            if v:
                out.setdefault(p, []).append(v)
    return out


def cisco_versions(devices, repo, platforms, ftd=()):
    """{platform: [software versions]} of the Cisco devices in the inventory and of the FTDs read
    from FMC (ftd: their device facts): what Cisco's openVuln is asked about when the user has a
    PSIRT key. Only the version string is ever sent."""
    out = {}
    for d in devices:
        p = d.get("device_type")
        if p in platforms and advisories.is_cisco(platforms[p]):
            v = devicefacts.read_device(d, repo, platforms).get("version")
            if v:
                out.setdefault(p, []).append(v)
    for r in ftd:
        if r.get("version") and advisories.is_cisco(platforms.get(r["platform"])):
            out.setdefault(r["platform"], []).append(r["version"])
    return out


def credential_lookup(repo, log=print):
    """The shared credential lookup (lib/credentials) with the inventory's credentials: settings, or
    None when those settings are wrong (said once; the run goes on without the Cisco PSIRT key)."""
    import credentials
    inv = yaml.safe_load((Path(repo) / "inventory.yaml").read_text(encoding="utf-8")) or {}
    try:
        return credentials.Credentials(inv.get("credentials"))
    except credentials.CredentialError as e:
        log(f"inventory credentials settings: {e}")
        return None


def fetch(args, platforms):
    idx = refresh_advisories(args, platforms)
    # The key tips are left to the scan this refresh is for: its report ends with them, and its
    # summary shows each once (issue #64).
    print(json.dumps({"fetched": idx["fetched"], "kev_version": idx["kev_version"],
                      "platforms": {p: len(v) for p, v in idx["platform_cves"].items()}}, indent=1))


def free_name(folder, name):
    """name, or name_2, name_3 ... (sorted after name) when that one is taken: two scans can end in the same
    minute. The name is taken at once (an empty .json), so scans running side by side never share it."""
    for n in range(1, 1000):
        got = name if n == 1 else f"{name}_{n}"
        if any((folder / f"{got}.{kind}").exists() for kind in ("html", "xlsx", "csv")):
            continue
        try:
            (folder / f"{got}.json").open("x").close()
            return got
        except FileExistsError:
            continue
    raise RuntimeError(f"{folder}: no free report name for {name}")


def write_reports(rep, checks, out_dir, history=True):
    """The JSON and HTML reports and the Excel workbook (a CSV without openpyxl), all from rep.
    history=False (a run still waiting for the model's calls): the coverage-gap history is left
    as the last finished run wrote it. Returns (folder, stamp, workbook.write's answer)."""
    out = Path(out_dir).expanduser() / "reports"
    out.mkdir(parents=True, exist_ok=True)
    stamp = free_name(out, dt.datetime.now().strftime("%Y-%m-%d-%H%M"))
    data = json.dumps(report.ordered(rep), indent=1, default=str)    # keys in the report's section order
    (out / f"{stamp}.json").write_text(data, encoding="utf-8")
    (out / f"{stamp}.html").write_text(report.html_report(rep, checks), encoding="utf-8")
    (out / "last-report.json").write_text(data, encoding="utf-8")
    book = workbook.write(rep, out, stamp)
    if history and rep.get("coverage"):
        coverage.write_history(out_dir, rep["coverage"], rep["generated"], scope(rep["devices"], rep.get("fmc")))
    return out, stamp, book


def tag(args, ap):
    """Set a device's criticality and/or exposure tag in the inventory. Without --write it only
    prints the change; with --write (after the user approved it) it writes the inventory."""
    if not args.device:
        ap.error("tag needs --device NAME")
    values = {k: getattr(args, k) for k in tags.TAGS if getattr(args, k)}
    inv = Path(args.repo).expanduser() / "inventory.yaml"
    try:
        prereq.read_inventory("network-vuln-scan", inv)
        out = tags.apply(inv, args.device, values, args.write)
    except (tags.TagError, OSError, yaml.YAMLError) as e:
        ap.exit(2, f"vulnscan.py tag: {e}\n")
    print(json.dumps(out, indent=1))
    return 0


def profile(args, ap):
    """Add a show command to a network-snapshot profile (a coverage gap's proposal). Without
    --write it only prints the change; with --write (after the user approved it) it edits the profile."""
    if not args.platform or not args.add_command:
        ap.error('profile needs --platform NAME and --add-command "show ..."')
    try:
        out = coverage.add_command(args.platform, args.add_command, args.write)
    except (coverage.ProfileError, OSError, yaml.YAMLError) as e:
        ap.exit(2, f"vulnscan.py profile: {e}\n")
    print(json.dumps(out, indent=1))
    return 0


def finding(args, ap):
    """Print one finding from the last report (every section it sits in), narrowed to --device:
    what the model reads to answer a follow-up, instead of the whole report."""
    if not args.id:
        ap.error("finding needs --id CVE-ID")
    out = lookup.finding(Path(args.out).expanduser() / "reports" / "last-report.json", args.id, args.device)
    print(json.dumps(out, indent=1, default=str))
    return 1 if out.get("error") else 0


def main():
    ap = argparse.ArgumentParser(description="Read-only vulnerability scan from snapshot files.")
    ap.add_argument("action", choices=["fetch", "run", "tag", "profile", "finding"])
    ap.add_argument("--id", help="finding: the CVE (or event finding) ID to print from the last report")
    ap.add_argument("--repo", help="network-snapshot repo; default: the snapshot repo chosen on first use "
                                   "(lib/snapshotrepo, the same one network-snapshot uses)")
    ap.add_argument("--network", help="use this network's snapshot repo from the network-ops settings file")
    ap.add_argument("--out", help="the scan folder for this run only (advisory cache, saved calls, reports, "
                                  "history); default: the one chosen on the first run (scanfolder.py)")
    ap.add_argument("--scan-folder", help="run, fetch: the user's answer to the first-run question: keep this "
                                          "network's scan data in this folder from now on (saved in the inventory)")
    ap.add_argument("--site")
    ap.add_argument("--device")
    ap.add_argument("--events", nargs="*", help="exported IPS / threat event files")
    ap.add_argument("--bucket-minutes", type=int, default=60)
    ap.add_argument("--cves", nargs="*", help="fetch only these CVE IDs (testing)")
    ap.add_argument("--max-age-days", type=int, default=30, help="refetch cached CVE records older than this")
    ap.add_argument("--criticality", help="tag: asset criticality to set (essential, support, minimal)")
    ap.add_argument("--exposure", help="tag: internet exposure to set (public, internal)")
    ap.add_argument("--platform", help="profile: the network-snapshot profile (device_type) to add a command to")
    ap.add_argument("--add-command", help="profile: the show command to add")
    ap.add_argument("--write", action="store_true",
                    help="tag, profile: write the change (only after the user approved it)")
    snap = ap.add_mutually_exclusive_group()
    snap.add_argument("--refresh-snapshot", action="store_true",
                      help="run: the snapshot is too old and the user said yes: run network-snapshot first")
    snap.add_argument("--keep-snapshot", action="store_true",
                      help="run: the snapshot is too old and the user said no: scan the saved output as is")
    ap.add_argument("--unattended", action="store_true",
                    help="run: ask nothing, refresh a stale snapshot itself, lead with what changed since the last run")
    ap.add_argument("--offline", action="store_true", help="run: do not refresh the advisory data first")
    ap.add_argument("--judged", action="store_true",
                    help="run: second pass, after the model wrote its calls to the calls file: the snapshot "
                         "and the advisory data are not refreshed again")
    missing = ap.add_mutually_exclusive_group()
    missing.add_argument("--run-missing", action="store_true",
                         help="run: the user said yes to the missing-output question: network-snapshot runs the "
                              "read-only commands it listed, then the scan reads their output")
    missing.add_argument("--skip-missing", action="store_true",
                         help="run: the user said no to the missing-output question: those calls stay unconfirmed")
    args = ap.parse_args()
    args.no_cves = False
    if args.action != "profile" and not (args.action == "finding" and args.out):
        try:            # the snapshot repo network-snapshot uses (ADR 0003); the scan folder sits beside it
            loc = snapshotrepo.resolve(repo=args.repo, network=args.network)
        except snapshotrepo.RepoError as e:
            snapshotrepo.fail(e, "network-vuln-scan")
        snapshotrepo.announce(loc)
        args.repo = str(loc["path"])
    if args.scan_folder and (args.out or args.unattended or args.action not in ("fetch", "run")):
        ap.error("--scan-folder is the user's answer to the first-run question: only on an interactive run or "
                 "fetch, and never with --out")
    if (args.run_missing or args.skip_missing) and (args.unattended or args.action != "run"):
        ap.error("--run-missing and --skip-missing are the user's answer to the missing-output question: only on "
                 "an interactive run (a scheduled run never runs a command on a device)")
    if args.action in ("fetch", "run"):     # before any question: the answers can't help without it
        prereq.read_inventory("network-vuln-scan", Path(args.repo).expanduser() / "inventory.yaml")
    if args.action in ("fetch", "run", "finding"):     # finding reads the scan folder's last report: never asks
        try:
            ask = scanfolder.settle(args, args.action != "finding" and not (args.unattended or args.judged))
        except scanfolder.FolderError as e:
            ap.exit(2, f"vulnscan.py {args.action}: {e}\n")
        if ask:
            print(json.dumps(ask, indent=1))
            return 0
    if args.action == "fetch":
        return fetch(args, load_platforms())
    if args.action == "tag":
        return tag(args, ap)
    if args.action == "profile":
        return profile(args, ap)
    if args.action == "finding":
        return finding(args, ap)
    return scan(args)


def snapshot_step(args, repo, devices, inventory):
    """The snapshot's age against the network's limit. Returns (freshness record, question): a
    question when it is too old and nobody has answered yet (an interactive run with no answer flag).
    Otherwise the snapshot is kept, or on yes or in unattended mode network-snapshot runs first."""
    try:
        limit, src = freshness.max_age_hours(inventory)
    except ValueError as e:
        raise SystemExit(f"vulnscan.py run: {e}")
    fr = freshness.check(repo, devices, limit, coverage.load_snapshot_report(repo), limit_source=src)
    if not fr["is_stale"]:
        return {**fr, "decision": "fresh"}, None
    if args.keep_snapshot:
        return {**fr, "decision": "kept"}, None
    if not (args.refresh_snapshot or args.unattended):
        return fr, {"status": "question", "question": fr["question"], "answers": dict(freshness.ANSWERS),
                    "how": "ask the user this question word for word, then run the same command again with the "
                           "flag of their answer added",
                    "snapshot": {k: fr[k] for k in ("oldest", "age_hours", "max_age_hours", "stale", "unknown")}}
    ran = freshness.run_snapshot(SNAPSHOT_SCRIPT, repo, args.site, args.device)
    after = freshness.check(repo, devices, limit, coverage.load_snapshot_report(repo), limit_source=src)
    return {**after, "before": {k: fr[k] for k in ("oldest", "age_hours", "stale", "unknown")},
            "decision": "refreshed" if ran["ok"] else "refresh failed",
            "refresh": {**{k: ran[k] for k in ("ok", "command", "error")}, "stopped": ran.get("stopped")}}, None


def snapshot_as_saved(repo, devices, inventory, first=None):
    """The snapshot's freshness for the second pass (--judged): the first pass asked the question
    and did what the answer said, so its record stands; nothing is asked or refreshed again."""
    if isinstance(first, dict) and first.get("decision"):
        return first
    try:
        limit, src = freshness.max_age_hours(inventory)
    except ValueError as e:
        raise SystemExit(f"vulnscan.py run: {e}")
    fr = freshness.check(repo, devices, limit, coverage.load_snapshot_report(repo), limit_source=src)
    return {**fr, "decision": "kept" if fr["is_stale"] else "fresh"}


def advisory_step(args):
    """Refresh the advisory data (every run, unless --offline). Returns (refreshed, error)."""
    if args.offline:
        return False, None
    try:
        refresh_advisories(args, load_platforms())
    except Exception as e:  # noqa: BLE001  offline, a source down or malformed: the scan goes on with the cache
        return False, f"{type(e).__name__}: {e}"[:300]
    return True, None


def annotate(rep, fr, refreshed, err, offline):
    """Say in the report how old the snapshot and the advisory data are, and why."""
    cache = rep.get("advisory_cache")
    if cache is not None:
        cache.update(refreshed=refreshed, refresh_error=err, offline=offline)
    used = (f"used the cache fetched {cache['fetched'][:10]}, {cache['age_days']} day(s) old" if cache
            else "no advisory cache")
    if err:
        rep["notes"].append(f"advisory refresh failed ({err}): {used}")
    elif offline:
        rep["notes"].append(f"advisories not refreshed (--offline): {used}")
    rep["notes"] += api_age_notes(rep, fr.get("max_age_hours"), _now())
    for f in rep.get("fortigate_logs") or []:     # the last read network-snapshot made of each log
        if f.get("truncated"):
            rep["notes"].append(f"FortiGate {f['name']}: more IPS log rows than network-snapshot reads in one run "
                                "came in since its read before: only the newest were read, the older ones in that "
                                "window are not read again")
        if f.get("partial"):
            rep["notes"].append(f"FortiGate {f['name']}: the FortiGate had not finished searching its "
                                f"{f['source']} IPS log when network-snapshot read it: some entries may be missing; "
                                "its next snapshot reads the same window again")
    old = freshness.age_text(fr)
    limit = freshness.limit_text(fr["max_age_hours"])
    if fr["decision"] == "kept":
        # stale devices have an age; devices with no recorded time (never snapshotted) only have names
        parts = [f"the snapshot is older than this network's limit of {limit}: {old}"] if fr["stale"] else []
        if fr["unknown"]:
            who = fr["unknown"]
            who = ", ".join(who) if len(who) <= 3 else f"{', '.join(who[:2])} and {len(who) - 2} other devices"
            parts.append(f"no snapshot time is recorded for {who}")
        rep["notes"].append("; ".join(parts or ["the snapshot was kept"]) + "; scanned as saved (--keep-snapshot)")
    elif fr["decision"] == "refresh failed":
        rep["notes"].append(f"network-snapshot could not refresh the snapshot ({fr['refresh']['error']}): "
                            f"scanned the saved output, {old}")
    elif fr["decision"] == "refreshed" and fr["is_stale"]:
        rep["notes"].append(f"network-snapshot ran, but the saved output of {', '.join(fr['stale'] + fr['unknown'])} "
                            f"is still older than this network's limit of {limit} (see the coverage gaps): {old}")


def _now():
    return dt.datetime.now(dt.timezone.utc)


def api_age_notes(rep, limit_hours, now):
    """One note per FMC or FortiGate IPS log whose last good read by network-snapshot is older than
    this network's snapshot limit: the snapshot age check covers the SSH output only, and a snapshot
    run that targeted other devices does not read them."""
    out = []
    if not limit_hours:
        return out
    for what, rows in (("FMC {} (FTD versions)", rep.get("fmc")),
                       ("FortiGate {} IPS log", [f for f in rep.get("fortigate_logs") or [] if f.get("configured")])):
        for f in rows or []:
            try:
                at = dt.datetime.fromisoformat(str(f.get("read_at")))
            except ValueError:
                continue
            age = (now - (at if at.tzinfo else at.replace(tzinfo=dt.timezone.utc))).total_seconds() / 3600
            if age > limit_hours:
                out.append(f"{what.format(f['name'])}: last read by network-snapshot "
                           f"{str(f['read_at'])[:16].replace('T', ' ')}, older than this network's limit of "
                           f"{freshness.limit_text(limit_hours)}: run network-snapshot without --device to read it again")
    return out


def missing_section(rep, plan, asked, args, ask):
    """The report's missing_output (issue #66): the read-only commands that would settle the calls
    unconfirmed for want of saved output, per device, what was decided about them and, after a yes,
    what network-snapshot ran and saved, with each command offered as a profile addition and as an
    issue for the project. Its notes say the same in one line each."""
    n, cmds = missingoutput.count(plan), missingoutput.listing(plan) if plan["devices"] else ""
    if not (n or plan["refused"] or plan["not_runnable"] or asked):
        return
    decision = ("ran" if asked else "asked" if ask else "not run: unattended run" if args.unattended else
                "declined" if args.skip_missing else "not asked again" if n else "none")
    sec = {"decision": decision, "commands": plan["devices"], "refused": plan["refused"],
           "not_runnable": plan["not_runnable"]}
    notes = rep["notes"]
    if args.unattended and n:
        notes.append(f"{n} read-only command(s) would settle unconfirmed calls ({cmds}): a scheduled run never runs "
                     "them; run the scan interactively to be asked")
    elif decision == "declined" and n:
        notes.append(f"not run (the user said no): {cmds}; those calls stay unconfirmed")
    for r in plan["refused"]:
        notes.append(f"{r['device']}: the check command '{r['command']}' is not a plain read (show, get or display "
                     "with no pipe that writes): never run; check it by hand")
    if asked:
        sec["ran"] = {k: asked[k] for k in ("command", "error", "commit", "saved", "rejected", "refused",
                                            "command_errors", "failures")}
        sec["offers"] = missingoutput.offers(asked, args.out)
        if asked["error"]:
            notes.append(f"network-snapshot could not run the asked commands ({asked['error']}): those calls stay "
                         "unconfirmed")
        elif asked["saved_count"]:
            notes.append(f"network-snapshot ran {asked['saved_count']} read-only command(s) the scan asked for and "
                         f"saved the output with the snapshot (commit {asked['commit'] or 'none: not a git repo'}); "
                         "until a command is in the snapshot profile, a later snapshot does not refresh it "
                         "(missing_output.offers)")
        for d, cs in asked["rejected"].items():
            notes.append(f"{d} rejected {', '.join(repr(c) for c in cs)} (not supported, or not allowed for the "
                         "snapshot account): those calls stay unconfirmed")
        for f in asked["failures"]:
            notes.append(f"network-snapshot could not run the asked commands on {f['device']}: {f['error']}")
        for r in asked["refused"]:
            notes.append(f"{r['device']}: '{r['command']}' refused, not a read-only command: never run")
    elif args.run_missing:
        notes.append("--run-missing: no missing-output question was open, so nothing ran")
    rep["missing_output"] = sec


def scan(args):
    """The 'run' command: the snapshot's age (ask, keep or refresh), the advisory refresh, the scan
    and what changed since the last run. Unattended: never asks, refreshes a stale snapshot itself."""
    repo = Path(args.repo).expanduser()
    inventory = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8")) or {}
    devices = load_devices(repo, args.site, args.device)
    judged = getattr(args, "judged", False)
    first = modelcalls.load_run(args.out) if judged else {}      # what the first pass did, kept for this one
    if judged:
        fr, ask = snapshot_as_saved(repo, devices, inventory, first.get("snapshot_freshness")), None
    else:
        fr, ask = snapshot_step(args, repo, devices, inventory)
    if ask:
        print(json.dumps(ask, indent=1))
        return 0
    if not prereq.has_snapshot(repo):       # nothing to scan: say what kept it from being collected
        if fr.get("decision") == "kept":
            prereq.stop("network-vuln-scan", "no_snapshot", repo=str(repo))
        if (fr.get("refresh") or {}).get("stopped"):
            prereq.relay(fr["refresh"]["stopped"])
    if fr.get("refresh"):
        fr["refresh"].pop("stopped", None)      # the report says it in words (refresh.error)
    refreshed, err = (first.get("advisories") or [False, None])[:2] if judged else advisory_step(args)
    checks = load_checks()
    # the user said yes to the missing-output question: network-snapshot runs those commands first
    if args.skip_missing or not (judged or args.run_missing):
        missingoutput.close(args.out)       # a no, or a new run: a question it asks shows its commands again
    asked = missingoutput.run_yes(SNAPSHOT_SCRIPT, repo, args.out) if args.run_missing else None
    rep = build(args)
    rep["mode"] = "unattended" if args.unattended else "interactive"
    where = getattr(args, "scan_folder_info", None)
    if where:       # every run says where its data went
        rep["scan_folder"] = where
        rep["notes"] += where["notes"]
        print(f"Scan folder: {where['path']} ({where['chosen_by']})", file=sys.stderr)
    rep["snapshot_freshness"] = fr
    annotate(rep, fr, refreshed, err, args.offline)
    rep["changes"] = changes.compare(changes.load_previous(args.out), rep)
    mc = rep["model_calls"]
    # Matches wait for the model's call: this report is the first pass. The run history (what
    # changed, coverage gaps) moves on only with the pass that ends
    # the run: --judged, an unattended run, or a run with nothing to judge.
    # A --judged pass with rejected calls waits once more, for the model to correct them once.
    # New output from the missing-output commands: the waiting calls are judged as on a first pass.
    judged_now = judged and not (asked and asked["saved_count"])
    if asked is None and judged:
        asked = missingoutput.load_ran(args.out)     # this run's yes pass, while its output is judged
    attempt = int(first.get("judged_passes") or 0) + 1 if judged_now else 0
    # Fix options (issue #63) can first be asked for on a --judged pass (an upgrade target needs the
    # affected calls): that pass waits once more for them, like rejected calls.
    fix = bool(mc["trade_offs_to_write"] or mc["upgrade_paths_to_read"])
    waiting = bool(mc["to_judge"] or mc["end_of_support_to_read"] or fix) and not args.unattended and \
        (not judged_now or (bool(mc["rejected"] or fix) and attempt < 2))
    # Calls the snapshot lacks output for (#66): asked once, on the pass that would end the run.
    plan = missingoutput.plan(rep["unconfirmed"], load_devices(repo), coverage.load_snapshot_report(repo))
    answered = args.run_missing or args.skip_missing or asked is not None
    ask_missing = bool(missingoutput.count(plan)) and not (args.unattended or answered or waiting)
    missing_section(rep, plan, asked, args, ask_missing)
    if ask_missing:
        missingoutput.save_asked(args.out, plan)
    mc["pass"] = (changes.WAITING_PASS + ("the model's calls" if not judged_now else
                                          "the rejected calls, corrected once" if mc["rejected"] else
                                          "the fix options' trade-offs and upgrade paths")
                  if waiting else changes.WAITING_PASS + "the user's answer to the missing-output question"
                  if ask_missing else "final")
    pending = waiting or ask_missing
    out, stamp, book = write_reports(rep, checks, args.out, history=not pending)
    modelcalls.write(args.to_judge, args.out, {"snapshot_freshness": fr, "advisories": [refreshed, err],
                                               "judged_passes": attempt})
    if not pending:
        changes.save(args.out, rep)
    lead = {"changes": rep["changes"]} if args.unattended else {}
    if ask_missing:     # first, so the model asks it before anything else
        lead = missingoutput.question(plan)
    if waiting:     # first, so the model sees it before the summary
        lead = {"status": "judge", "model_calls": {**{k: mc[k] for k in ("to_judge", "to_judge_file", "calls_file",
                                                                         "end_of_support_to_read")},
                                                   **({"rejected_calls": mc["rejected_calls"],
                                                       "how": modelcalls.HOW_AGAIN} if judged_now and mc["rejected"] else
                                                      {} if judged_now or not mc["to_judge"] else
                                                      {"how": modelcalls.HOW}),
                                                   **({"end_of_support_how": support.HOW}
                                                      if mc["end_of_support_to_read"] else {}),
                                                   **({"trade_offs_to_write": mc["trade_offs_to_write"],
                                                       "trade_offs_how": fixoptions.TRADE_OFFS_HOW,
                                                       **({"trade_offs_rejected": mc["trade_offs_rejected"]}
                                                          if mc["trade_offs_rejected"] else {})}
                                                      if mc["trade_offs_to_write"] else {}),
                                                   **({"upgrade_paths_to_read": mc["upgrade_paths_to_read"],
                                                       "upgrade_paths_how": fixoptions.PATHS_HOW}
                                                      if mc["upgrade_paths_to_read"] else {})}, **lead}
    elif mc["to_judge"] or mc["accepted"] or mc["leads_only"] or mc["problems"]:
        lead = {**lead, "model_calls": {k: mc[k] for k in ("accepted", "waiting", "stale", "rejected", "unfetched",
                                                           "leads_only", "rejected_calls", "problems")}}
    # A tip reaches the chat once, at the end of the pass that ends an interactive run; the
    # report's closing section keeps listing it (issue #64).
    tips = coverage.tips_once(args.out, rep.get("setup_tips") or []) if not (waiting or args.unattended) else []
    print(json.dumps({**lead, "report_json": str(out / f"{stamp}.json"), "report_html": str(out / f"{stamp}.html"),
                      f"report_{book['kind']}": str(book["path"]), **({"workbook": book["how"]} if "how" in book else {}),
                      "mode": rep["mode"], "counts": rep["counts"], "counts_unique": rep["counts_unique"],
                      "findings": len(rep["findings"]), "unconfirmed": len(rep["unconfirmed"]),
                      "top_actions": [f"{a['priority']}: {a['action']}" for a in rep["summary"]["top_actions"]],
                      "top": [{k: f.get(k) for k in ("priority", "score", "type", "id", "device", "title")}
                              for f in rep["findings"][:10]],
                      "upgrade_to": {r["device"]: r["upgrade_to"] for r in rep["upgrade_plan"]},
                      "end_of_security_support": [f"{w['device']}: {report.support_level(w)}: {w['line']}"
                                                  for w in rep["end_of_security_support"]],
                      "accepted_risk": [f"{f['id']} on {f['device']} until {f['accepted']['expires']}"
                                        for f in rep["accepted_risk"]],
                      "untagged": [u["device"] for u in rep["untagged"]],
                      "coverage_gaps": rep["coverage"]["counts"],
                      **({"fmc": [{"name": f["name"], "last_read_ok": f["tried"] and not f["error"],
                                   "read_at": f["read_at"], "ftd_devices": f["devices"],
                                   "error": (f["error"] or {}).get("text")} for f in rep["fmc"]]}
                         if rep.get("fmc") else {}),
                      **({"fortigate_logs": [{k: f[k] for k in ("name", "source", "window_from", "window_to", "rows",
                                                                "matched", "evidence")}
                                             | {"last_read_ok": f["tried"] and not f["error"],
                                                "error": (f["error"] or {}).get("text")}
                                             for f in rep["fortigate_logs"] if f["configured"]]}
                         if any(f["configured"] for f in rep.get("fortigate_logs") or []) else {}),
                      "profile_proposals": [p["apply"] for p in rep["coverage"]["proposals"]],
                      **({"missing_output": rep["missing_output"]} if rep.get("missing_output") else {}),
                      "snapshot": {k: fr.get(k) for k in ("decision", "oldest", "age_hours", "max_age_hours")},
                      "advisories": rep["advisory_cache"],
                      **({"scan_folder": rep["scan_folder"]["path"]} if rep.get("scan_folder") else {}),
                      **({} if args.unattended else {"changes": rep["changes"]["lines"]}),
                      "notes": rep["notes"], **({"setup_tips": tips} if tips else {})}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
