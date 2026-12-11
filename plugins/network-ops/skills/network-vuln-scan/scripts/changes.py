# ============================================================
# Script:       changes.py
# Purpose:      What changed since the last run (issue #26): CVEs newly affecting a device, CVEs
#               no longer affecting one, new matches no model has judged yet (issue #65), priority
#               moves, software version changes and coverage gaps opened or closed. Unattended
#               reports lead with it.
# Author:       G Talks Tech
# Notes:        Each device is compared with the last run that scanned it, kept in
#               <out>/history/last-calls.json next to the coverage gap history (coverage.py), so a
#               --site or --device run does not hide the other devices from the next full run.
#               Before that file exists, the previous reports/last-report.json is the baseline.
#               Only devices with a software version read in both runs are compared: one outside
#               the last runs, or whose output could not be read, is listed apart and none of its
#               CVEs count as new or fixed.
# ============================================================
import json
import os
from pathlib import Path

PRIORITIES = ("P1", "P2", "P3", "P4")
BASELINE = Path("history") / "last-calls.json"
WAITING_PASS = "waiting for "     # how model_calls.pass starts in the report of a pass that does not end the run
NOT_JUDGED = "not judged"         # the reason code of a match no model has judged on this evidence (modelcalls)


def _calls(rep, name):
    """{cve: {status, priority, title, and reason (its code) when unconfirmed}} for one device in a
    report. An accepted risk is still an affected call: accepting it does not make it 'no longer
    affected'."""
    out = {}
    for key, status in (("not_affected", "not affected"), ("unconfirmed", "unconfirmed"), ("findings", "affected"),
                        ("accepted_risk", "affected")):
        for f in rep.get(key) or []:
            if f.get("type") != "cve":
                continue
            for x in f.get("devices") or []:
                if x.get("device") == name:
                    why = x.get("reason") if isinstance(x.get("reason"), dict) else {}
                    out[f["id"]] = {"status": x.get("status") or status, "priority": x.get("priority"),
                                    "title": f.get("title") or "",
                                    **({"reason": why["code"]} if why.get("code") else {})}
    return out


def _waiting(x):
    """Whether a call waits for the model: unconfirmed because no model judged it on this evidence."""
    return bool(x) and x.get("status") == "unconfirmed" and x.get("reason") == NOT_JUDGED


def record(rep):
    """Per device of this report: when it was scanned, its version and every CVE call on it."""
    cves = bool(rep.get("advisory_cache"))
    return {d["name"]: {"at": rep.get("generated"), "version": d.get("version"), "cves_compared": cves,
                        "calls": _calls(rep, d["name"])} for d in rep.get("devices") or [] if d.get("name")}


def load_previous(out_dir):
    """{device: its last record} from the history, else from the last report, else None."""
    out_dir = Path(out_dir).expanduser()
    try:
        h = json.loads((out_dir / BASELINE).read_text(encoding="utf-8"))
        if isinstance(h, dict) and isinstance(h.get("devices"), dict):
            return h["devices"]
    except (OSError, ValueError):
        pass
    try:
        rep = json.loads((out_dir / "reports" / "last-report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(rep, dict) or rep.get("kind") != "vuln-scan":
        return None
    # a first pass still waiting for the model's calls (vulnscan.scan) is not a finished run
    if str((rep.get("model_calls") or {}).get("pass") or "").startswith(WAITING_PASS):
        return None
    return record(rep)


def save(out_dir, rep):
    """Keep this run's records, over the devices' older ones (after the report is written)."""
    path = Path(out_dir).expanduser() / BASELINE
    devices = {**(load_previous(out_dir) or {}), **record(rep)}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".writing")
    tmp.write_text(json.dumps({"version": 1, "devices": devices}, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return path


def _rank(entry, field="priority"):
    p = entry.get(field)
    return PRIORITIES.index(p) if p in PRIORITIES else len(PRIORITIES), entry["id"], entry["device"]


def compare(prev, rep):
    """{previous_run, compared, not_compared, devices_added, cves_compared, new, resolved,
    priority_changed, versions, coverage, lines}. prev: load_previous(). lines: the summary in words."""
    now = record(rep)
    if not prev:
        first = sorted(_not_judged(now, list(now)), key=_rank)
        return {"previous_run": None, "not_judged": first,
                "lines": ["First run: nothing to compare with yet."] + _waiting_line(first)}
    both = [n for n in now if n in prev]
    compared = [n for n in both if prev[n].get("version") and now[n]["version"]]
    no_cves = [n for n in compared if not (prev[n].get("cves_compared") and now[n]["cves_compared"])]
    new, resolved, moved = [], [], []
    for n in compared:
        if n in no_cves:
            continue
        before, after = prev[n].get("calls") or {}, now[n]["calls"]
        for cid, x in after.items():
            old = before.get(cid)
            if x["status"] == "affected" and (not old or old.get("status") != "affected"):
                new.append({"id": cid, "device": n, "priority": x["priority"], "title": x["title"],
                            "was": old["status"] if old else "not matched"})
            elif x["status"] == "affected" and old.get("priority") != x["priority"]:
                moved.append({"id": cid, "device": n, "from": old.get("priority"), "to": x["priority"],
                              "title": x["title"]})
        for cid, old in before.items():
            if old.get("status") == "affected" and (after.get(cid) or {}).get("status") != "affected":
                resolved.append({"id": cid, "device": n, "priority": old.get("priority"),
                                 "title": old.get("title") or "",
                                 "now": after[cid]["status"] if cid in after else "not matched"})
    new.sort(key=_rank)
    added = [n for n in now if n not in prev]
    waiting = sorted(_not_judged(now, [n for n in compared if n not in no_cves] + added, prev), key=_rank)
    resolved.sort(key=_rank)
    moved.sort(key=lambda e: _rank(e, "to"))
    cov = (rep.get("coverage") or {}).get("counts") or {}
    res = {"previous_run": max((prev[n].get("at") or "" for n in both), default=None) or None,
           "compared": compared, "not_compared": [n for n in both if n not in compared],
           "devices_added": added, "cves_compared": not no_cves,
           "cves_not_compared": no_cves, "new": new, "not_judged": waiting, "resolved": resolved,
           "priority_changed": moved,
           "versions": [{"device": n, "from": prev[n]["version"], "to": now[n]["version"]} for n in compared
                        if prev[n]["version"] != now[n]["version"]],
           "coverage": {"new": cov.get("new", 0), "fixed": cov.get("fixed", 0)}}
    res["lines"] = _lines(res)
    return res


def _not_judged(now, names, prev=None):
    """The matches on these devices that wait for the model now and did not in their last run: new
    ones, or ones whose advisory or evidence changed. Each listed at its worst-case priority."""
    out = []
    for n in names:
        before = ((prev or {}).get(n) or {}).get("calls") or {}
        for cid, x in now[n]["calls"].items():
            old = before.get(cid)
            if _waiting(x) and not _waiting(old):
                out.append({"id": cid, "device": n, "priority": x["priority"], "title": x["title"],
                            "was": old["status"] if old else "not matched"})
    return out


def _waiting_line(entries):
    """The line for the matches not judged yet, or []."""
    if not entries:
        return []
    return [f"New matches not judged yet ({len(entries)}), unconfirmed at their worst-case priority until the "
            "skill runs in an AI harness: " + "; ".join(_group(entries))]


def _group(entries):
    """'CVE-X (P1) on a, b' per CVE, in the order given."""
    by = {}
    for e in entries:
        by.setdefault((e["id"], e.get("priority")), []).append(e["device"])
    return [cid + (f" ({p})" if p else "") + f" on {', '.join(devs)}" for (cid, p), devs in by.items()]


def _lines(c):
    when = str(c["previous_run"] or "")[:16].replace("T", " ")
    lines = []
    if c["new"]:
        lines.append(f"Newly affected ({len(c['new'])}): " + "; ".join(_group(c["new"])))
    lines += _waiting_line(c["not_judged"])
    if c["priority_changed"]:
        lines.append(f"Priority changed ({len(c['priority_changed'])}): " + "; ".join(
            f"{e['id']} on {e['device']} {e['from']} to {e['to']}" for e in c["priority_changed"]))
    if c["resolved"]:
        lines.append(f"No longer affected ({len(c['resolved'])}): " + "; ".join(_group(c["resolved"])))
    if c["versions"]:
        lines.append("Software changed: " + "; ".join(f"{v['device']} {v['from']} to {v['to']}" for v in c["versions"]))
    if c["coverage"]["new"] or c["coverage"]["fixed"]:
        lines.append(f"Coverage gaps: {c['coverage']['new']} new, {c['coverage']['fixed']} fixed")
    if c["devices_added"]:
        lines.append(f"Not scanned before (nothing compared): {', '.join(c['devices_added'])}")
    if c["not_compared"]:
        lines.append(f"No software version in one of the runs (CVEs not compared): {', '.join(c['not_compared'])}")
    if c["cves_not_compared"]:
        lines.append(f"CVEs not compared, no advisory data in one of the runs: {', '.join(c['cves_not_compared'])}")
    if not lines:
        return [f"Nothing changed since the last run ({when})."]
    return [f"Compared with each device's last run (latest {when}):"] + lines
