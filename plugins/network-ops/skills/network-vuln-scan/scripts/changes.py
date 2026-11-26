# ============================================================
# Script:       changes.py
# Purpose:      What changed since the last run (issue #26): CVEs newly affecting a device, CVEs
#               no longer affecting one, priority moves, software version changes and coverage
#               gaps opened or closed. Unattended reports lead with it.
# Author:       G Talks Tech
# Notes:        The last run is the previous <out>/reports/last-report.json, read before this run
#               overwrites it; coverage gap changes come from the run history (coverage.py). Only
#               devices in both runs, with a software version read in both, are compared: a device
#               outside one run's scope, or one whose output could not be read, is listed apart and
#               none of its CVEs count as new or fixed.
# ============================================================
import json
from pathlib import Path

PRIORITIES = ("P1", "P2", "P3", "P4")


def load_previous(out_dir):
    """The last run's report, or None (first run, or a report this scan did not write)."""
    try:
        rep = json.loads((Path(out_dir).expanduser() / "reports" / "last-report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return rep if isinstance(rep, dict) and rep.get("kind") == "vuln-scan" else None


def _calls(rep, names):
    """{(cve, device): {status, priority, title}} for the devices in names."""
    out = {}
    for key, status in (("not_affected", "not affected"), ("unconfirmed", "unconfirmed"), ("findings", "affected")):
        for f in rep.get(key) or []:
            if f.get("type") != "cve":
                continue
            for x in f.get("devices") or []:
                if x.get("device") in names:
                    out[(f["id"], x["device"])] = {"status": x.get("status") or status, "priority": x.get("priority"),
                                                   "title": f.get("title") or ""}
    return out


def compare(prev, rep):
    """{previous_run, compared, not_compared, new, resolved, priority_changed, versions, devices_added,
    devices_not_in_this_run, coverage, lines}. lines: the summary in words, worst first."""
    if not prev:
        return {"previous_run": None, "lines": ["First run: nothing to compare with yet."]}
    was = {d["name"]: d for d in prev.get("devices") or [] if d.get("name")}
    now = {d["name"]: d for d in rep.get("devices") or [] if d.get("name")}
    both = [n for n in now if n in was]
    compared = [n for n in both if was[n].get("version") and now[n].get("version")]
    cves_compared = bool(prev.get("advisory_cache") and rep.get("advisory_cache"))
    a, b = (_calls(prev, set(compared)), _calls(rep, set(compared))) if cves_compared else ({}, {})
    new, resolved, moved = [], [], []
    for k, x in b.items():
        if x["status"] != "affected":
            continue
        old = a.get(k)
        if not old or old["status"] != "affected":
            new.append({"id": k[0], "device": k[1], "priority": x["priority"], "title": x["title"],
                        "was": old["status"] if old else "not matched"})
        elif old["priority"] != x["priority"]:
            moved.append({"id": k[0], "device": k[1], "from": old["priority"], "to": x["priority"],
                          "title": x["title"]})
    for k, x in a.items():
        if x["status"] == "affected" and (k not in b or b[k]["status"] != "affected"):
            resolved.append({"id": k[0], "device": k[1], "priority": x["priority"], "title": x["title"],
                             "now": b[k]["status"] if k in b else "not matched"})
    rank = lambda e, f="priority": (PRIORITIES.index(e[f]) if e.get(f) in PRIORITIES else 9, e["id"], e["device"])  # noqa: E731
    new.sort(key=rank)
    resolved.sort(key=rank)
    moved.sort(key=lambda e: rank(e, "to"))
    versions = [{"device": n, "from": was[n]["version"], "to": now[n]["version"]} for n in compared
                if was[n]["version"] != now[n]["version"]]
    cov = (rep.get("coverage") or {}).get("counts") or {}
    res = {"previous_run": prev.get("generated"), "compared": compared,
           "not_compared": [n for n in both if n not in compared],
           "devices_added": [n for n in now if n not in was],
           "devices_not_in_this_run": [n for n in was if n not in now],
           "cves_compared": cves_compared, "new": new, "resolved": resolved, "priority_changed": moved,
           "versions": versions, "coverage": {"new": cov.get("new", 0), "fixed": cov.get("fixed", 0)}}
    res["lines"] = _lines(res)
    return res


def _group(entries, field):
    """'CVE-X (P1) on a, b' per CVE, in the order given."""
    by = {}
    for e in entries:
        by.setdefault((e["id"], e.get(field)), []).append(e["device"])
    return [f"{cid}" + (f" ({p})" if p else "") + f" on {', '.join(devs)}" for (cid, p), devs in by.items()]


def _lines(c):
    when = str(c["previous_run"] or "")[:16].replace("T", " ")
    L = []
    if c["new"]:
        L.append(f"Newly affected ({len(c['new'])}): " + "; ".join(_group(c["new"], "priority")))
    if c["priority_changed"]:
        L.append(f"Priority changed ({len(c['priority_changed'])}): " + "; ".join(
            f"{e['id']} on {e['device']} {e['from']} to {e['to']}" for e in c["priority_changed"]))
    if c["resolved"]:
        L.append(f"No longer affected ({len(c['resolved'])}): " + "; ".join(_group(c["resolved"], "priority")))
    if c["versions"]:
        L.append("Software changed: " + "; ".join(f"{v['device']} {v['from']} to {v['to']}" for v in c["versions"]))
    if c["coverage"]["new"] or c["coverage"]["fixed"]:
        L.append(f"Coverage gaps: {c['coverage']['new']} new, {c['coverage']['fixed']} fixed")
    if c["devices_added"]:
        L.append(f"Not in the last run (nothing compared): {', '.join(c['devices_added'])}")
    if c["not_compared"]:
        L.append(f"No software version in one of the runs (CVEs not compared): {', '.join(c['not_compared'])}")
    if not c["cves_compared"]:
        L.append("CVEs not compared: one of the runs had no advisory data")
    if not L:
        return [f"Nothing changed since the run of {when}."]
    return [f"Compared with the run of {when}:"] + L
