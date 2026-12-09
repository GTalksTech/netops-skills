# ============================================================
# Script:       fgt_logs.py
# Purpose:      Read the FortiGate IPS log network-snapshot saved from each FortiGate's REST API
#               (its fortigate_logs collector, issue #67) and keep the entries that name a CVE a
#               device here is affected by, so attacks on it are raised to P1 as targeted
#               without anyone exporting logs by hand (issue #36).
# Usage:        saved = fgt_logs.load(repo, device)       # the snapshot's log file, or None
#               found = fgt_logs.entries_of(saved)        # normalized, JSON-ready entries
#               kept = fgt_logs.match(found, sig_ids, sig_names, affected)
# Author:       G Talks Tech
# Notes:        Reads files only: the scan never calls the FortiGate. The saved file
#               (<repo>/.snapshot/api/<site>/<name>/fortigate-ips-log.json, lib/snapshotfiles)
#               holds the rows of the last KEEP_DAYS (network-snapshot keeps them), the read
#               cursor, when the log was read and the last read's error.
# ============================================================
import datetime as dt

import events as events_mod
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import snapshotfiles


def load(repo, device):
    """The IPS log network-snapshot saved for one inventory device, or None (never read)."""
    return snapshotfiles.read_json(snapshotfiles.api_state_path(repo, device.get("site"), device["name"],
                                                                snapshotfiles.FORTIGATE_IPS_LOG))


def entries_of(saved):
    """The saved log's rows as normalized entries (normalize), newest first."""
    saved = saved or {}
    return [e for e in (normalize(r, saved.get("device") or "?", saved.get("source") or "?")
                        for r in saved.get("rows") or [] if isinstance(r, dict)) if e]


def _ts_ms(row):
    """The entry's time in epoch ms: _metadata.timestamp, else eventtime (s, ms, us or ns)."""
    meta = row.get("_metadata") if isinstance(row.get("_metadata"), dict) else {}
    if isinstance(meta.get("timestamp"), int):
        return meta["timestamp"]
    try:
        t = int(row.get("eventtime"))
    except (TypeError, ValueError):
        return None
    while t > 10 ** 13:     # ns (8.0: 19 digits) or us down to ms
        t //= 1000
    return t * 1000 if t < 10 ** 11 else t


def normalize(row, device, source):
    """One IPS log row as an entry: {ts_ms, when, attack, attackid, src, dst, action, blocked,
    severity, cves, firewall, source}; None for a row with no attack name."""
    flat = {str(k).lower(): v for k, v in row.items() if not isinstance(v, (dict, list))}
    ev = events_mod.to_event(flat, f"{device} {source} IPS log (REST API)")
    if not ev:
        return None
    when = " ".join(str(row[k]) for k in ("date", "time", "tz") if row.get(k) not in (None, ""))
    return {"ts_ms": _ts_ms(row), "when": when, "attack": ev["signature"], "attackid": ev["sig_id"],
            "src": ev["src"], "dst": ev["dst"], "action": ev["action"], "blocked": ev["blocked"],
            "severity": ev["severity"], "cves": ev["cves"], "firewall": device, "source": source}


def cves_for(entry, sig_ids, sig_names):
    """The CVEs one log entry names: CVE IDs anywhere in it (a cve field where the FortiOS version
    logs one, the message), the advisory cache's signature IDs, and Fortinet's IPS signature names
    (advisories name the signature that covers a CVE, for example a FortiGuard virtual patch)."""
    out = set(entry.get("cves") or [])
    out |= sig_ids.get(str(entry.get("attackid") or ""), set())
    out |= sig_names.get(str(entry.get("attack") or "").strip().rstrip(".").lower(), set())
    return sorted(out)


def match(found, sig_ids, sig_names, affected):
    """The entries that name a CVE a device here is affected by, each with all the CVEs it names.
    Everything else is dropped: the result is evidence, not monitoring noise."""
    out = []
    for e in found:
        cves = cves_for(e, sig_ids, sig_names)
        if set(cves) & set(affected):
            out.append({**e, "cves": cves})
    return out


def as_events(evidence):
    """Matched entries in the shape events.summarize and events.by_cve read."""
    out = []
    for e in evidence:
        t = dt.datetime.fromtimestamp(e["ts_ms"] / 1000, dt.timezone.utc).replace(tzinfo=None) if e.get("ts_ms") else None
        out.append({"time": t, "signature": e["attack"], "sig_id": e.get("attackid") or "", "src": e.get("src") or "",
                    "dst": e.get("dst") or "", "severity": e.get("severity") or "", "action": e.get("action") or "",
                    "blocked": bool(e.get("blocked")), "cves": list(e.get("cves") or []), "count": 1,
                    "file": f"{e.get('firewall')} IPS log (REST API)", "evidence": evidence_line(e)})
    return out


def evidence_line(e):
    """'2026-11-27 14:02:11 -0500 fw-01: HTTP.Chunk.Length.Invalid (attack ID 51006) from 198.51.100.7
    to 203.0.113.10, action dropped'."""
    sid = f" (attack ID {e['attackid']})" if e.get("attackid") else ""
    return (f"{e.get('when') or e.get('ts_ms')} {e.get('firewall')}: {e.get('attack')}{sid} from {e.get('src') or '?'} "
            f"to {e.get('dst') or '?'}, action {e.get('action') or 'none'}")
