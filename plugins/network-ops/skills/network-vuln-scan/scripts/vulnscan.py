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
#               python vulnscan.py tag   [--repo DIR] --device D [--criticality C] [--exposure E]
#                                        [--write]   (only after the user approved the tag)
#               python vulnscan.py profile --platform P --add-command "show ..."
#                                        [--write]   (only after the user approved the command)
# Dependencies: Python 3.9+, pyyaml. fetch needs HTTPS to the public sources above.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Never logs in to a network device and never changes config. The one exception is
#               the FTD versions: 'run' reads them from each FMC in the inventory's fmc: list over
#               FMC's REST API, GET only after the token request (fmc_api.py, issue #30), and saves
#               them to <out>/fmc/<name>.json; --offline uses the saved ones. Configuration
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
#               JSON report's keys follow the markdown and HTML section order (report.ordered).
#               Every call is the model's (ADR 0002; issue #57, every platform since #60, the only
#               path since #61: the skill ships no per-CVE data): 'run' gathers each match's
#               evidence (the advisory's check commands
#               run on the saved output), writes <out>/calls/to-judge.json and, when matches wait
#               for the model's call, says so; the model writes <out>/calls/calls.json and runs
#               the same command with --judged, which checks every quote (modelcalls.py).
#               A match with no accepted call is unconfirmed with one reason, what closes it and,
#               when the model said something, its lead (issue #58).
# ============================================================
import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import accepted_risk  # noqa: E402
import advisories  # noqa: E402
import changes  # noqa: E402
import coverage  # noqa: E402
import events as events_mod  # noqa: E402
import fgt_logs  # noqa: E402
import fixoptions  # noqa: E402  (fix options with the model's cited trade-offs, the upgrade-path note)
import fmc_api  # noqa: E402
import freshness  # noqa: E402
import modelcalls  # noqa: E402  (the run-time path: evidence, the model's calls and their check)
import pluginlib  # noqa: E402,F401  (puts the network-ops lib on the path)
import report  # noqa: E402
import rollup as fleet  # noqa: E402
import scoring  # noqa: E402
import support  # noqa: E402  (end of security support, looked up at run time)
import tags  # noqa: E402
import versions  # noqa: E402
import devicefacts  # noqa: E402  (after pluginlib, which puts it on the path)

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
    """The inventory's FMC entries (devicefacts.fmc.entries) in scope, and the problems with any
    entry left out. A --device that names an inventory device leaves every FMC out of scope; any
    other name may be an FTD, so the FMCs stay in."""
    entries, problems = devicefacts.fmc.entries(inventory)
    if device and any(isinstance(d, dict) and d.get("name") == device for d in inventory.get("devices") or []):
        return [], problems
    return [e for e in entries if not site or e.get("site") == site], problems


def ftd_facts(inventory, out_dir, platforms, site=None, device=None):
    """Device facts for the FTDs each FMC in scope manages, from the device records saved at the
    last FMC read (<out>/fmc/<name>.json), with their inventory tags (the fmc entry's ftd:)."""
    defaults, out = inventory.get("defaults") or {}, []
    for e in fmc_entries(inventory, site, device)[0]:
        for rec in devicefacts.fmc.read(e, fmc_api.load(out_dir, e["name"]), platforms, defaults):
            if device and rec["name"] != device:
                continue
            tags.read(devicefacts.fmc.ftd_entry(e, rec["name"], defaults), rec)
            rec.pop("_parsed", None)
            out.append(rec)
    return out


def fmc_state(inventory, out_dir, site=None, status=None, device=None):
    """One line per FMC in scope for the report and the coverage gaps: {name, host, site, port,
    username, account, verify_tls, tried, error, read_at, devices, server_version}. status: this
    run's reads ({name: {tried, error}}, fmc_step); None or missing: not read this run."""
    entries, problems = fmc_entries(inventory, site, device)
    out = []
    for e in entries:
        saved = fmc_api.load(out_dir, e["name"]) or {}
        st = (status or {}).get(e["name"]) or {"tried": False, "error": None}
        out.append({"name": e["name"], "host": e["host"], "site": e["site"], "port": e.get("port"),
                    "username": e["username"], "account": str(e.get("credential") or e["username"]),
                    "verify_tls": e.get("verify_tls") is not False, "tried": st["tried"], "error": st["error"],
                    "read_at": saved.get("collected"), "devices": len(saved.get("devices") or []) if saved else None,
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


# ---------- FortiGate IPS log over the REST API (issue #36) ----------
def fortigate_reads(args, devices, out_dir):
    """Per FortiGate in scope: its API entry (None: no api_credential), this run's read
    ({tried, error, read}, fgt_step) and what the last runs kept (<out>/history/fortigate-logs.json).
    Returns ([{name, host, entry, status, prev}], problems, state)."""
    entries, problems = fgt_logs.entries(devices)
    by = {e["name"]: e for e in entries}
    state = fgt_logs.load_state(out_dir)
    status = getattr(args, "fgt_status", None) or {}
    out = [{"name": d["name"], "host": d.get("host"), "entry": by.get(d["name"]),
            "status": status.get(d["name"]) or {"tried": False, "error": None, "read": None},
            "prev": state["devices"].get(d["name"]) or {}}
           for d in devices if d.get("device_type") == "fortinet"]
    return out, problems, state


def fortigate_entries(fgts):
    """Every log entry this run can use: this run's reads, then the evidence the last runs kept."""
    return [e for f in fgts for e in ((f["status"].get("read") or {}).get("entries") or [])
            + list(f["prev"].get("evidence") or [])]


def fortigate_evidence(fgts, state, affected, maps):
    """The log entries that name a CVE a device here is affected by (this run's matches merged with
    the evidence kept from earlier runs), as events; one report line per FortiGate; the state to
    save once the run is written. Entries that match nothing are dropped."""
    evs, rows = [], []
    new_state = {"version": 1, "devices": dict(state.get("devices") or {})}
    now_ms = fgt_logs.epoch_ms(dt.datetime.now(dt.timezone.utc))
    for f in fgts:
        st, prev, read = f["status"], f["prev"], f["status"].get("read")
        row = {"name": f["name"], "host": f["host"], "configured": f["entry"] is not None,
               "account": (f["entry"] or {}).get("credential"), "port": (f["entry"] or {}).get("port"),
               "tried": st["tried"], "error": st["error"], "read_at": prev.get("read_at"),
               "source": prev.get("source"), "window_from": None, "window_to": None,
               "rows": None, "matched": 0, "evidence": 0, "truncated": False, "partial": False}
        if f["entry"] is None:
            rows.append(row)
            continue
        kept = fgt_logs.match(read["entries"], *maps, affected) if read else []
        evidence = fgt_logs.merge(prev.get("evidence") or [], kept, read["now_ms"] if read else now_ms)
        if read:
            row.update(read_at=read["read_at"], source=read["source"], rows=read["rows"], matched=len(kept),
                       window_from=_ms_text(read["since_ms"]), window_to=_ms_text(read["now_ms"]),
                       truncated=read["truncated"], partial=read["partial"])
            # a read the FortiGate had not finished searching is read again from the same start next run
            # (merge drops the repeats); a truncated one moves on: the rows past the cap are not read
            through = read["since_ms"] if read["partial"] else read["now_ms"]
            new_state["devices"][f["name"]] = {"read_through_ms": through, "read_at": read["read_at"],
                                               "source": read["source"], "evidence": evidence}
        elif prev:
            new_state["devices"][f["name"]] = {**prev, "evidence": evidence}
        now_matching = [e for e in evidence if set(fgt_logs.cves_for(e, *maps)) & set(affected)]
        row["evidence"] = len(now_matching)
        evs += fgt_logs.as_events(now_matching)
        rows.append(row)
    return evs, rows, new_state


def _ms_text(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).isoformat(timespec="seconds") if ms else None


def fgt_step(args, devices, repo):
    """Read the IPS log of each FortiGate in scope that has an api_credential, for the window since
    the last good read (GET only, fgt_logs), unless --offline. A failed read keeps the evidence
    already stored; its error becomes a coverage gap. Returns {name: {tried, error, read}}."""
    entries = fgt_logs.entries(devices)[0]
    if args.offline or not entries:
        return {}
    creds = credential_lookup(repo, lambda m: print(m, file=sys.stderr))
    state = fgt_logs.load_state(args.out)
    out = {}
    for e in entries:
        since = (state["devices"].get(e["name"]) or {}).get("read_through_ms")
        try:
            out[e["name"]] = {"tried": True, "error": None, "read": fgt_logs.collect(e, creds, since)}
        except fgt_logs.FGTError as x:
            out[e["name"]] = {"tried": True, "error": {"kind": x.kind, "text": str(x)[:300]}, "read": None}
    return out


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
    0002): the model's call when it passes the quote check, else unconfirmed with its reason.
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
        fixed = fixed_releases(hits, d["version"], pcfg)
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


def fixed_releases(hits, version, pcfg):
    """{CVE: its first fixed release per train, newer than the running version} for one device's
    hits. The candidates are every release the hits' advisory data names as a fix (Cisco's Software
    Checker first fixed releases, the end of an affected range); each CVE keeps those its own data
    clears: Cisco's first fixed on the same train, else its record lists the release as not
    affected. [] when its data names none (the report then shows its workaround)."""
    def named(h):
        if h.get("first_fixed"):
            return h["first_fixed"]
        rec = h["record"]
        return versions.fix_points((rec.get("affected") or []) + (rec.get("cve_org_affected") or []),
                                   pcfg["cna_product"], rec.get("cpe"), pcfg.get("cpe", []))
    pool = list(dict.fromkeys(r for h in hits for r in named(h) if versions.cmp(r, version) > 0))
    out = {}
    for h in hits:
        if h.get("first_fixed"):
            own = versions.first_per_train(h["first_fixed"])
            ok = [r for r in pool if versions.clears(r, own)]
        else:
            ok = [r for r in pool if _release_state(r, h["record"], pcfg) == "unaffected"]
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


def upgrade_plan(findings, facts, platforms, ranking="priority", today=None, look=None, paths=None):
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
        rollup.append({"device": d["name"], "version": d["version"], "model": d.get("model"), "cves": len(mine),
                       "kev": sum(1 for f, _ in mine if f["kev"]), f"by_{field}": by, "worst": worst,
                       "feature_off": sum(1 for _, x in mine if x["feature_off"]),
                       "upgrade_to": t["target"],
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
    fmc, problems = fmc_state(inventory, out_dir, args.site, getattr(args, "fmc_status", None), args.device)
    notes += problems + [f"FMC {f['name']}: its certificate is not checked (verify_tls: false in the inventory)"
                         for f in fmc if not f["verify_tls"]]
    for r in ftd_facts(inventory, out_dir, platforms, args.site, args.device):     # FTDs, from FMC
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
    fgts, fgt_problems, fgt_state = fortigate_reads(args, devices, out_dir)     # IPS log over the API
    notes += fgt_problems + [f"FortiGate {f['name']}: the API certificate is not checked (verify_tls: false in the "
                             "inventory)" for f in fgts if f["entry"] and f["entry"].get("verify_tls") is False]
    attacked = set((ev_summary or {}).get("cve_events", {})) | \
        {c for e in fortigate_entries(fgts) for c in fgt_logs.cves_for(e, *maps)}
    by_version = []     # the not-affected appendix's version rule-outs, per device
    judge = modelcalls.Session(repo, out_dir)
    findings, _ = cve_findings(facts, platforms, cache, attacked, notes, ruled_out=by_version, judge=judge)
    notes += judge.problems
    args.to_judge = judge.document()    # scan() writes it once the report is written
    findings, unconfirmed, not_affected = split_calls(findings)
    # attempts count only against CVEs a device here is affected by
    affected = {f["id"]: f for f in findings if f["type"] == "cve"}
    api_evs, fgt_rows, args.fgt_new_state = fortigate_evidence(fgts, fgt_state, affected, maps)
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
    plan = upgrade_plan(findings, facts, platforms, today=today, look=look, paths=paths)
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
    fgt: the FortiGate log reads of this run (fortigate_evidence); a FortiGate whose API was not
    tried (--offline) keeps its API gaps open."""
    snap = coverage.load_snapshot_report(repo)
    gaps = coverage.gaps(facts, devices, unconfirmed, cache, platforms, snap,
                         repo, no_cves, fmc=fmc, fgt=fgt)
    gaps = coverage.with_support_gaps(gaps, no_support_date)     # no end-of-support date (support.py)
    snap_scope = None if snap is None else set(snap.get("devices_ok") or []) | \
        {f.get("device") for f in snap.get("failures") or []}
    untried = {f["name"] for f in fgt or [] if f["configured"] and not f["tried"]}
    cov = coverage.compare(gaps, coverage.load_history(out_dir), scope(facts, fmc), snap_scope, at, untried)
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
    ftd = ftd_facts(load_inventory(repo), args.out, platforms)       # FTDs, as last read from FMC
    types = {d.get("device_type") for d in devices} | {r["platform"] for r in ftd}
    used = sorted(p for p in types & set(platforms) if platforms[p].get("cve_matching") != "manual")
    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    support.fetch(platforms, used, Path(args.out).expanduser() / "advisories", log,   # keeps the last answer on error
                  today=_today())
    return advisories.fetch(platforms, used, Path(args.out).expanduser() / "advisories", args.cves,
                            args.max_age_days, log=log, versions_in_use=cisco_versions(devices, repo, platforms, ftd),
                            creds=credential_lookup(repo, log))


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


def fmc_step(args, repo, inventory):
    """Read each FMC in scope (fmc_api: a token, then GETs) and save its FTD device records to
    <out>/fmc/<name>.json, unless --offline. A failed read keeps the last saved records; its error
    becomes a coverage gap. Returns {fmc name: {tried, error: {kind, text} or None}}."""
    entries = fmc_entries(inventory, args.site, args.device)[0]
    if args.offline or not entries:
        return {}
    creds = credential_lookup(repo, lambda m: print(m, file=sys.stderr))
    out = {}
    for e in entries:
        try:
            fmc_api.save(fmc_api.collect(e, creds), args.out)
            out[e["name"]] = {"tried": True, "error": None}
        except fmc_api.FMCError as x:
            out[e["name"]] = {"tried": True, "error": {"kind": x.kind, "text": str(x)[:300]}}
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
    tips = coverage.psirt_tip(idx) if idx.get("cisco_psirt") else []     # Cisco gear in use
    print(json.dumps({**({"setup_tips": tips} if tips else {}), "fetched": idx["fetched"], "kev_version": idx["kev_version"],
                      "platforms": {p: len(v) for p, v in idx["platform_cves"].items()}}, indent=1))


def write_reports(rep, checks, out_dir, history=True):
    """The JSON, markdown and HTML reports. history=False (a run still waiting for the model's
    calls): the coverage-gap history is left as the last finished run wrote it."""
    out = Path(out_dir).expanduser() / "reports"
    out.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d-%H%M")
    data = json.dumps(report.ordered(rep), indent=1, default=str)    # keys in the report's section order
    (out / f"{stamp}.json").write_text(data, encoding="utf-8")
    (out / f"{stamp}.md").write_text(report.markdown(rep, checks), encoding="utf-8")
    (out / f"{stamp}.html").write_text(report.html_report(rep, checks), encoding="utf-8")
    (out / "last-report.json").write_text(data, encoding="utf-8")
    if history and rep.get("coverage"):
        coverage.write_history(out_dir, rep["coverage"], rep["generated"], scope(rep["devices"], rep.get("fmc")))
    return out, stamp


def tag(args, ap):
    """Set a device's criticality and/or exposure tag in the inventory. Without --write it only
    prints the change; with --write (after the user approved it) it writes the inventory."""
    if not args.device:
        ap.error("tag needs --device NAME")
    values = {k: getattr(args, k) for k in tags.TAGS if getattr(args, k)}
    try:
        out = tags.apply(Path(args.repo).expanduser() / "inventory.yaml", args.device, values, args.write)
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


def main():
    ap = argparse.ArgumentParser(description="Read-only vulnerability scan from snapshot files.")
    ap.add_argument("action", choices=["fetch", "run", "tag", "profile"])
    ap.add_argument("--repo", default="~/network-snapshots", help="network-snapshot repo")
    ap.add_argument("--out", default="~/network-security", help="advisory cache and reports")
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
    args = ap.parse_args()
    args.no_cves = False
    if args.action == "fetch":
        return fetch(args, load_platforms())
    if args.action == "tag":
        return tag(args, ap)
    if args.action == "profile":
        return profile(args, ap)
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
            "refresh": {k: ran[k] for k in ("ok", "command", "error")}}, None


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
    for f in rep.get("fmc") or []:
        if offline and f.get("read_at"):
            rep["notes"].append(f"FMC {f['name']} not read (--offline): FTD versions as read "
                                f"{str(f['read_at'])[:16].replace('T', ' ')}")
    for f in rep.get("fortigate_logs") or []:
        if offline and f["configured"]:
            rep["notes"].append(f"FortiGate {f['name']} IPS log not read (--offline): "
                                + (f"evidence as kept up to the read of {str(f['read_at'])[:16].replace('T', ' ')}"
                                   if f.get("read_at") else "it has never been read"))
        if f.get("truncated"):
            rep["notes"].append(f"FortiGate {f['name']}: more than {fgt_logs.PAGE * fgt_logs.MAX_PAGES} IPS log rows "
                                "since the last run: only the newest were read, the older ones in the window "
                                "are not read again")
        if f.get("partial"):
            rep["notes"].append(f"FortiGate {f['name']}: the FortiGate had not finished searching its "
                                f"{f['source']} IPS log when it answered: some entries may be missing; the next "
                                "run reads the same window again")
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
    args.fmc_status = fmc_step(args, repo, inventory)    # FTD versions, before the advisories ask about them
    args.fgt_status = fgt_step(args, devices, repo)      # FortiGate IPS log since the last run (GET only)
    refreshed, err = (first.get("advisories") or [False, None])[:2] if judged else advisory_step(args)
    checks = load_checks()
    rep = build(args)
    rep["mode"] = "unattended" if args.unattended else "interactive"
    rep["snapshot_freshness"] = fr
    annotate(rep, fr, refreshed, err, args.offline)
    rep["changes"] = changes.compare(changes.load_previous(args.out), rep)
    mc = rep["model_calls"]
    # Matches wait for the model's call: this report is the first pass. The run history (what
    # changed, coverage gaps, the FortiGate log position) moves on only with the pass that ends
    # the run: --judged, an unattended run, or a run with nothing to judge.
    # A --judged pass with rejected calls waits once more, for the model to correct them once.
    attempt = int(first.get("judged_passes") or 0) + 1 if judged else 0
    # Fix options (issue #63) can first be asked for on a --judged pass (an upgrade target needs the
    # affected calls): that pass waits once more for them, like rejected calls.
    fix = bool(mc["trade_offs_to_write"] or mc["upgrade_paths_to_read"])
    waiting = bool(mc["to_judge"] or mc["end_of_support_to_read"] or fix) and not args.unattended and \
        (not judged or (bool(mc["rejected"] or fix) and attempt < 2))
    mc["pass"] = (changes.WAITING_PASS + ("the model's calls" if not judged else
                                          "the rejected calls, corrected once" if mc["rejected"] else
                                          "the fix options' trade-offs and upgrade paths")
                  if waiting else "final")
    out, stamp = write_reports(rep, checks, args.out, history=not waiting)
    modelcalls.write(args.to_judge, args.out, {"snapshot_freshness": fr, "advisories": [refreshed, err],
                                               "judged_passes": attempt})
    if not waiting:
        changes.save(args.out, rep)
        fgt_logs.save_state(args.out, args.fgt_new_state)     # the next run reads the log from here on
    lead = {"changes": rep["changes"]} if args.unattended else {}
    if waiting:     # first, so the model sees it before the summary
        lead = {"status": "judge", "model_calls": {**{k: mc[k] for k in ("to_judge", "to_judge_file", "calls_file",
                                                                         "end_of_support_to_read")},
                                                   **({"rejected_calls": mc["rejected_calls"],
                                                       "how": modelcalls.HOW_AGAIN} if judged and mc["rejected"] else
                                                      {} if judged or not mc["to_judge"] else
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
    # setup tips first; unattended, after what changed (the order the report uses)
    tips = {"setup_tips": rep["setup_tips"]} if rep.get("setup_tips") else {}
    print(json.dumps({**lead, **tips, "report_json": str(out / f"{stamp}.json"), "report_md": str(out / f"{stamp}.md"),
                      "report_html": str(out / f"{stamp}.html"), "mode": rep["mode"],
                      "counts": rep["counts"], "counts_unique": rep["counts_unique"],
                      "findings": len(rep["findings"]),
                      "top_actions": [f"{a['priority']}: {a['action']}" for a in rep["summary"]["top_actions"]],
                      "top": [{k: f.get(k) for k in ("priority", "score", "type", "id", "device", "title")}
                              for f in rep["findings"][:10]],
                      "upgrade_to": {r["device"]: r["upgrade_to"] for r in rep["upgrade_plan"]},
                      "end_of_security_support": [f"{w['device']}: {w['line']}" for w in rep["end_of_security_support"]],
                      "accepted_risk": [f"{f['id']} on {f['device']} until {f['accepted']['expires']}"
                                        for f in rep["accepted_risk"]],
                      "untagged": [u["device"] for u in rep["untagged"]],
                      "coverage_gaps": rep["coverage"]["counts"],
                      **({"fmc": [{"name": f["name"], "read_now": f["tried"] and not f["error"],
                                   "read_at": f["read_at"], "ftd_devices": f["devices"],
                                   "error": (f["error"] or {}).get("text")} for f in rep["fmc"]]}
                         if rep.get("fmc") else {}),
                      **({"fortigate_logs": [{k: f[k] for k in ("name", "source", "window_from", "window_to", "rows",
                                                                "matched", "evidence")}
                                             | {"read_now": f["tried"] and not f["error"],
                                                "error": (f["error"] or {}).get("text")}
                                             for f in rep["fortigate_logs"] if f["configured"]]}
                         if any(f["configured"] for f in rep.get("fortigate_logs") or []) else {}),
                      "profile_proposals": [p["apply"] for p in rep["coverage"]["proposals"]],
                      "snapshot": {k: fr.get(k) for k in ("decision", "oldest", "age_hours", "max_age_hours")},
                      "advisories": rep["advisory_cache"],
                      **({} if args.unattended else {"changes": rep["changes"]["lines"]}),
                      "notes": rep["notes"]}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
