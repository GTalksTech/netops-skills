#!/usr/bin/env python3
# ============================================================
# Script:       vulnscan.py
# Purpose:      Read-only vulnerability scan for network devices. Works from files only: the
#               configs and show-command output that network-snapshot saved, a local cache of
#               public advisory data (CVE.org, NVD, CISA KEV, FIRST EPSS, Palo Alto JSON), and
#               optional firewall event exports. Finds the CVEs that affect the versions you run
#               and scores each one with CISA BOD 26-04 Table 1.
# Usage:        python vulnscan.py fetch [--repo DIR] [--out DIR]
#               python vulnscan.py run   [--repo DIR] [--out DIR] [--events FILE ...]
#                                        [--site S | --device D]
# Dependencies: Python 3.9+, pyyaml. fetch needs HTTPS to the public sources above.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Never connects to a network device and never changes config. Configuration
#               hardening, end-of-support and IPS-age checks are parked for network-hardening-audit
#               and network-lifecycle-check (ADR 0001, seccheck.py): this scan does not call the
#               check modules (ios_*.py, fgt_hardening.py, lifecycle.py) or score config
#               findings. The vendor parsers still evaluate the checks written inline with
#               device facts (vendor_ios and vendor_fortios a few; vendor_asa, vendor_panos and
#               vendor_junos all of theirs); the scan drops those results. The shared
#               device-facts library (issue #18) separates the two.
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
import advisories  # noqa: E402
import events as events_mod  # noqa: E402
import report  # noqa: E402
import rollup as fleet  # noqa: E402
import scoring  # noqa: E402
import vendor_asa  # noqa: E402
import vendor_fortios  # noqa: E402
import vendor_ios  # noqa: E402
import vendor_junos  # noqa: E402
import vendor_panos  # noqa: E402

SETTINGS = HERE.parent / "settings"
SWITCH_MODELS = r"(?i)^(C9[2-6]\d\d|WS-C|C[1-3]\d{3}|IE-|C1000|CBS)"
EVENT_CHECK = re.compile(r"^EV-")   # the only entries in settings/checks.yaml the scan uses
FEATURE_LABELS = {"http_server": "the web UI (ip http server)", "smart_install": "Smart Install",
                  "snmp": "SNMP", "webvpn": "AnyConnect / WebVPN", "mgmt_http": "ASDM (http server)",
                  "sslvpn": "SSL VPN", "admin_web": "the admin web interface",
                  "globalprotect": "GlobalProtect", "sdwan": "SD-WAN mode", "dhcp_snooping": "DHCP snooping", "iox": "IOx app hosting", "ike": "IKE / IPsec VPN", "fgfm": "FortiManager access (fgfm)", "mgmt_web": "the management web interface",
                  "jweb": "J-Web", "ssl_vpn": "Remote Access SSL VPN (crypto ssl policy)",
                  "webauth": "Web Authentication", "nbar_capwap": "NBAR CAPWAP classification",
                  "beep": "BEEP (netconf beep listener)", "xmcp": "XMCP (service-routing xmcp)",
                  "meraki": "Meraki dashboard management"}
PARSERS = {"ios": vendor_ios, "fortios": vendor_fortios, "panos": vendor_panos, "asa": vendor_asa,
           "junos_set": vendor_junos}


def load_platforms():
    return yaml.safe_load((SETTINGS / "platforms.yaml").read_text(encoding="utf-8"))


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


def read_device(dev, repo, platforms, config_checks=True):
    """Version, model, kind, exposure and feature facts for one device, from its snapshot. With
    config_checks (the parked seccheck.py), the vendor parser also runs the config checks and
    returns their results (findings, results). Without (the scan), the parser skips the parked
    check modules; the few check results it still makes from the same lines are dropped."""
    p = dev.get("device_type", "")
    out = {"name": dev["name"], "site": dev.get("site", "unassigned"), "platform": p,
           "version": None, "model": None, "findings": [], "results": [], "features": {}, "notes": [],
           "interface_ips": []}
    pcfg = platforms.get(p)
    # The folder comes from inventory text: never let a name or site walk out of the snapshot repo.
    bad = [v for v in (str(out["site"]), str(dev["name"])) if ".." in v or "/" in v or "\\" in v or not v.strip()]
    if bad:
        out["notes"].append(f"inventory site/name {bad[0]!r} contains '..', '/' or '\\': device skipped")
        return out
    folder = repo / out["site"] / dev["name"]
    if not pcfg:
        out["notes"].append(f"no security settings for device_type '{p}': not checked")
        return out
    out["vendor"] = pcfg["vendor"]
    out["kind"] = dev.get("kind", pcfg["kind"])
    if not folder.exists():
        out["notes"].append(f"no snapshot folder {folder}: run network-snapshot first")
        return out
    vf = folder / pcfg["version"]["file"]
    out["_version_file"] = vf
    if vf.exists():
        txt = vf.read_text(encoding="utf-8", errors="replace")
        m = re.search(pcfg["version"]["regex"], txt, re.M)
        if m:
            out["version"] = next(g for g in m.groups() if g)
        if pcfg["version"].get("model"):
            mf = folder / pcfg["version"].get("model_file", pcfg["version"]["file"])
            mtxt = mf.read_text(encoding="utf-8", errors="replace") if mf.exists() else ""
            mm = re.search(pcfg["version"]["model"], mtxt, re.M | re.I)
            out["model"] = mm.group(1).strip() if mm else None
    if not out["version"]:
        out["notes"].append(f"software version not found in {vf.name}: CVE matching skipped")

    cfg = folder / pcfg["config"]["file"]
    mod = PARSERS.get(pcfg["config"]["parser"])
    facts = None
    dev = {**dev, "_is_switch": bool(re.match(SWITCH_MODELS, out["model"] or "")), "_folder": folder,
           "_config_checks": config_checks}
    # What a missing or unreadable config costs: the scan loses feature conditions (CVE exposure
    # falls back to the device), the parked pipeline loses its config checks.
    lost = "config checks" if config_checks else "feature conditions"
    if mod and cfg.exists():
        try:
            facts, found = mod.analyze(cfg.read_text(encoding="utf-8", errors="replace"), dev)
        except Exception as e:  # one unreadable config never stops the run
            facts, found = None, []
            out["notes"].append(f"config parser failed on {cfg.name} ({type(e).__name__}: {e}): {lost} "
                                "skipped. Please report this with a sanitized copy of the config.")
    if facts is not None:
        out["findings"] = found
        out["results"] = facts.get("results") or found
        out["features"] = facts["features"] if facts["interfaces"] else {}
        out["notes"] += facts["notes"]
        out["interface_ips"] = [ip.split("/")[0] for i in facts["interfaces"] for ip in i.get("ips", [])]
        if not facts["interfaces"]:
            # Nothing the parser read can be trusted as a pass when it found no interfaces.
            out["results"] = [r if r["status"] == "fail" else
                              {**r, "status": "not-visible", "detail": "config parsed to no interfaces"}
                              for r in out["results"]]
            out["notes"].append(f"config in {cfg.name} parsed to no interfaces: the format may be one this "
                                "parser doesn't read (for PAN-OS, the default brace format is needed, not "
                                "'set cli config-output-format set/json/xml'). "
                                f"{lost.capitalize()} are unreliable for this device.")
    elif mod and not cfg.exists():
        out["notes"].append(f"config file {cfg.name} missing: {lost} skipped")
    elif not mod:
        out["notes"].append("no config checks for this platform yet (CVE matching only)" if config_checks else
                            "no config parser for this platform yet: CVEs matched by version only, exposure "
                            "from the inventory")

    override = dev.get("exposure")
    if override in ("public", "internal"):
        out["internet_facing"] = override == "public"
        out["exposure_reason"] = f"set in inventory (exposure: {override})"
    elif facts is not None:
        out["internet_facing"] = facts["internet_facing"]
        out["exposure_reason"] = facts["exposure_reason"]
        if not facts["internet_facing"] and out["kind"] == "firewall" and not facts["interfaces"]:
            out["internet_facing"], out["exposure_reason"] = True, "firewall with no interfaces parsed: assumed edge"
    else:
        edge = out["kind"] == "firewall"
        out["internet_facing"] = edge
        out["exposure_reason"] = ("firewall: assumed internet-facing" if edge else
                                  "assumed internal (no config parser): set exposure: public in the "
                                  "inventory if it faces the internet")
    return out


def device_facts(dev, repo, platforms):
    """What the scan keeps about one device: no config check results."""
    out = read_device(dev, repo, platforms, config_checks=False)
    out.pop("_version_file", None)
    out["findings"], out["results"] = [], []
    return out


def cve_inputs(hit, dev, pcfg, cache, attacked):
    """BOD 26-04 inputs for one CVE on one device, with the reason for each."""
    rec = hit["record"]
    cid = rec["id"]
    why = {}
    kev = cid in cache["kev"] or bool(rec.get("kev_adp"))
    if kev:
        why["known_exploited"] = "CISA KEV" + (" (ransomware use: Known)" if
                                              cache["kev"].get(cid, {}).get("knownRansomwareCampaignUse") == "Known" else "")
    elif rec.get("vendor_exploited"):
        kev, why["known_exploited"] = True, "vendor advisory reports exploitation"
    if cid in attacked:
        kev, why["known_exploited"] = True, why.get("known_exploited", "") + "; attack attempts seen in your IPS events"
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
    text = f"{rec.get('title', '')} {rec.get('description', '')} {rec.get('configurations', '')}"
    named = [f for f, rx in (pcfg.get("features") or {}).items() if re.search(rx, text, re.I)]
    feats = dev.get("features", {})
    known = [f for f in named if f in feats]
    feature_off = False
    if known:
        exposed = any(feats[f]["internet"] for f in known)
        on = [f for f in known if feats[f]["on"]]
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
    return exposed, kev, auto, total, why, feature_off, named


def cve_title(rec, cache):
    """KEV name, else the vendor's title, else the first sentence of the description."""
    kev = cache["kev"].get(rec["id"])
    if kev:
        return kev["vulnerabilityName"]
    title = rec.get("title") or ""
    if title and not title.startswith(rec.get("description", "")[:40]):
        return title
    return re.split(r"(?<=[a-z0-9)])\. ", rec.get("description", ""), maxsplit=1)[0][:160]


def read_events(args, out_dir, notes):
    """Event summary from the exported files, with signatures mapped to CVEs. None without events."""
    if not args.events:
        return None
    evs = []
    for f in args.events:
        evs += events_mod.read_events(f)
    sig_cves = {}
    for rec in (advisories.load(out_dir / "advisories") or {}).get("records", {}).values():
        for sid in rec.get("sig_ids", []):
            sig_cves.setdefault(sid, set()).add(rec["id"])
    for e in evs:
        e["cves"] = sorted(set(e["cves"]) | sig_cves.get(e["sig_id"], set()))
    if not evs:
        notes.append("event files given, but no IPS/threat events could be read from them")
    return events_mod.summarize(evs, args.bucket_minutes) if evs else None


def cve_findings(facts, platforms, cache, attacked, notes):
    """One finding per CVE, listing every device it affects. Returns (findings, groups by CVE)."""
    cve_groups, findings = {}, []
    if not cache:
        return findings, cve_groups
    try:
        fetched = dt.datetime.fromisoformat(cache.get("fetched", ""))
        fetched = fetched if fetched.tzinfo else fetched.replace(tzinfo=dt.timezone.utc)
        age = dt.datetime.now(dt.timezone.utc) - fetched
    except ValueError:
        age = dt.timedelta(days=999)
    if age.days > 7:
        notes.append(f"advisory cache is {age.days} days old: run fetch again for current KEV and EPSS")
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
        d["cve_stats"] = stats
        for h in hits:
            cid = h["cve"]
            exposed, kev, auto, total, why, off, named = cve_inputs(h, d, pcfg, cache, attacked)
            epss = cache["epss"].get(cid, {})
            s = scoring.score(exposed, kev, auto, total, epss.get("percentile", 0),
                              cap="upgrade" if off else None)
            g = cve_groups.setdefault(cid, {"type": "cve", "id": cid, "title": cve_title(h["record"], cache),
                                            "record": h["record"], "epss": epss,
                                            "kev": cache["kev"].get(cid), "devices": []})
            g["devices"].append({"device": d["name"], "version": d["version"], "model": d.get("model"),
                                 "matched_by": h["matched_by"], "feature_off": off,
                                 "features_named": named, "why": why, **s})
    for g in cve_groups.values():
        g["devices"].sort(key=lambda x: -x["score"])
        best = g["devices"][0]
        rec = g.pop("record")
        findings.append({**g, "score": best["score"], "deadline": best["deadline"], "action": best["action"],
                         "inputs": best["inputs"], "why": best["why"], "cvss": rec.get("cvss"),
                         "published": rec.get("published"), "refs": rec.get("refs"),
                         "vendor_exploited": rec.get("vendor_exploited"),
                         "conditions": rec.get("configurations") or None,
                         "attacks_seen": g["id"] in attacked})
    return findings, cve_groups


def upgrade_plan(findings, facts, platforms):
    """Per device: how many CVEs, how many in KEV, and the worst deadline among them."""
    rollup = []
    for d in facts:
        mine = [(f, x) for f in findings if f["type"] == "cve" for x in f["devices"] if x["device"] == d["name"]]
        if not mine:
            continue
        by = {b: sum(1 for _, x in mine if x["deadline"] == b) for b in scoring.ORDER}
        worst = next(b for b in scoring.ORDER if by[b])
        rollup.append({"device": d["name"], "version": d["version"], "model": d.get("model"), "cves": len(mine),
                       "kev": sum(1 for f, _ in mine if f["kev"]), "by_deadline": by, "worst": worst,
                       "feature_off": sum(1 for _, x in mine if x["feature_off"]),
                       "check_fixed_release": platforms[d["platform"]].get("psirt")})
    rollup.sort(key=lambda r: (scoring.ORDER.index(r["worst"]), -r["kev"], -r["cves"]))
    return rollup


def build(args):
    """The scan: device facts, then events, then CVEs. No config check is run or reported."""
    repo = Path(args.repo).expanduser()
    out_dir = Path(args.out).expanduser()
    platforms, checks = load_platforms(), load_checks()
    devices = load_devices(repo, args.site, args.device)
    facts = [device_facts(d, repo, platforms) for d in devices]
    by_name = {f["name"]: f for f in facts}
    notes = []
    ev_summary = read_events(args, out_dir, notes)   # attack attempts raise the CVE findings they hit
    attacked = set((ev_summary or {}).get("cve_events", {}))
    cache = None if args.no_cves else advisories.load(out_dir / "advisories")
    if not args.no_cves and cache is None:
        notes.append("no advisory cache: run 'vulnscan.py fetch' first. CVE matching skipped.")
    findings, cve_groups = cve_findings(facts, platforms, cache, attacked, notes)
    if ev_summary:
        findings += event_findings(ev_summary, checks, cve_groups, by_name, cache)
    findings.sort(key=lambda f: (-f["score"], f["id"]))
    findings, hygiene = fleet.split_tiers(findings, checks)
    unique = fleet.unique(findings)
    rep = {"kind": "vuln-scan", "generated": dt.datetime.now().isoformat(timespec="seconds"), "repo": str(repo),
           "snapshot": snapshot_info(repo),
           "advisory_cache": {"fetched": cache["fetched"], "kev_version": cache["kev_version"]} if cache else None,
           "devices": [{k: v for k, v in d.items() if k != "findings"} for d in facts],
           "counts": fleet.counts(findings), "counts_unique": fleet.counts(unique),
           "upgrade_plan": upgrade_plan(findings, facts, platforms),
           "findings": findings, "findings_unique": unique, "hygiene": hygiene, "accepted_risk": [],
           "events": _ev_light(ev_summary), "notes": notes}
    rep.update(report.analysis(rep, checks))
    return rep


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


def event_findings(summ, checks, cve_groups, by_name, cache):
    """One finding per attack campaign. A signature tied to a CVE you are vulnerable to becomes
    one EV-TARGETS-VULNERABLE finding that carries its spike and not-blocked counts; spikes
    and not-blocked findings are only kept for what is left."""
    out = []
    ip_owner = {ip: n for n, d in by_name.items() for ip in d.get("interface_ips", [])}
    kev = (cache or {}).get("kev", {})

    def add(check, detail, exposed, kev_, auto, total, tiebreak, cap=None, **extra):
        c = checks[check]
        s = scoring.score(exposed, kev_, auto, total, tiebreak, cap, cve=False)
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
            f"{e['count']} attempt(s) at {cid} ({e['signatures'][0]}); vulnerable: {', '.join(devs)}"
            + (f", aimed at {', '.join(hit_dev)} directly" if hit_dev else "")
            + (f"; {not_blocked} NOT blocked" if not_blocked else "; all blocked"),
            e["public_source"], True, top_in["automatable"], top_in["technical_impact"] == "total",
            1.0, cve=cid, targets=e["targets"],
            sources_seen=e["sources"], spike=spike)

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


def fetch(args, platforms):
    repo = Path(args.repo).expanduser()
    used = sorted(p for p in {d.get("device_type") for d in load_devices(repo)} & set(platforms)
                  if platforms[p].get("cve_matching") != "manual")
    idx = advisories.fetch(platforms, used, Path(args.out).expanduser() / "advisories", args.cves,
                           args.max_age_days, log=lambda m: print(m, file=sys.stderr))
    print(json.dumps({"fetched": idx["fetched"], "kev_version": idx["kev_version"],
                      "platforms": {p: len(v) for p, v in idx["platform_cves"].items()}}, indent=1))


def write_reports(rep, checks, out_dir):
    out = Path(out_dir).expanduser() / "reports"
    out.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d-%H%M")
    (out / f"{stamp}.json").write_text(json.dumps(rep, indent=1, default=str), encoding="utf-8")
    (out / f"{stamp}.md").write_text(report.markdown(rep, checks), encoding="utf-8")
    (out / f"{stamp}.html").write_text(report.html_report(rep, checks), encoding="utf-8")
    (out / "last-report.json").write_text(json.dumps(rep, indent=1, default=str), encoding="utf-8")
    return out, stamp


def main():
    ap = argparse.ArgumentParser(description="Read-only vulnerability scan from snapshot files.")
    ap.add_argument("action", choices=["fetch", "run"])
    ap.add_argument("--repo", default="~/network-snapshots", help="network-snapshot repo")
    ap.add_argument("--out", default="~/network-security", help="advisory cache and reports")
    ap.add_argument("--site")
    ap.add_argument("--device")
    ap.add_argument("--events", nargs="*", help="exported IPS / threat event files")
    ap.add_argument("--bucket-minutes", type=int, default=60)
    ap.add_argument("--cves", nargs="*", help="fetch only these CVE IDs (testing)")
    ap.add_argument("--max-age-days", type=int, default=30, help="refetch cached CVE records older than this")
    args = ap.parse_args()
    args.no_cves = False
    if args.action == "fetch":
        return fetch(args, load_platforms())
    checks = load_checks()
    rep = build(args)
    out, stamp = write_reports(rep, checks, args.out)
    print(json.dumps({"report_json": str(out / f"{stamp}.json"), "report_md": str(out / f"{stamp}.md"),
                      "report_html": str(out / f"{stamp}.html"),
                      "counts": rep["counts"], "counts_unique": rep["counts_unique"],
                      "findings": len(rep["findings"]),
                      "top_actions": [f"{a['deadline']}: {a['action']}" for a in rep["summary"]["top_actions"]],
                      "top": [{k: f.get(k) for k in ("score", "deadline", "type", "id", "device", "title")}
                              for f in rep["findings"][:10]],
                      "notes": rep["notes"]}, indent=1, default=str))


if __name__ == "__main__":
    sys.exit(main())
