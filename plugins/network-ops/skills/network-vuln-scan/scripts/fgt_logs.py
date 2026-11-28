# ============================================================
# Script:       fgt_logs.py
# Purpose:      Read a FortiGate's IPS log from its REST API for the window since the last run,
#               so attacks on a vulnerability a device here is affected by are raised to P1 as
#               targeted without anyone exporting logs by hand (issue #36).
# Usage:        entries, problems = fgt_logs.entries(devices)      # inventory devices in scope
#               read = fgt_logs.collect(entry, creds, since_ms)    # GETs only
#               kept = fgt_logs.match(read["entries"], sig_ids, sig_names, affected)
#               fgt_logs.save_state(out_dir, state)                # <out>/history/fortigate-logs.json
# Author:       G Talks Tech
# Notes:        Read-only: every request is a GET to /api/v2/log/... or /api/v2/monitor/system/
#               status; Client._call refuses anything else, and redirects are never followed (they
#               would carry the key). The REST API key comes from the shared credential lookup
#               (lib/credentials) under the device's api_credential name and is sent only as
#               'Authorization: Bearer'; never printed, logged or saved. Errors name the API path
#               and HTTP status, never a header or a response body.
#               Log API (FortiOS 8.0.1, checked on the lab FortiGate 2026-11-28):
#               GET /api/v2/log/{disk|memory|fortianalyzer|forticloud}/ips?rows=N&start=M
#                   &filter=_metadata.timestamp>=<epoch ms>; results newest first, start is 0-based,
#               total_lines counts the filtered rows, 'now' is the FortiGate's clock (epoch ms),
#               ready: false when the source holds no logs (FortiAnalyzer not configured).
#               The window: from the 'now' of the last good read (the device's own clock), or
#               FIRST_DAYS back on the first read. Matched entries are kept KEEP_DAYS as evidence.
# ============================================================
import datetime as dt
import json
import os
import time
import urllib.parse
from pathlib import Path

import events as events_mod
import fmc_api      # the shared HTTPS transport: no redirects, TLS errors without secrets

STATUS_PATH = "/api/v2/monitor/system/status"
LOG_PATH = "/api/v2/log/{source}/ips"
SOURCES = ("disk", "memory", "fortianalyzer", "forticloud")
PAGE = 1000
MAX_PAGES = 50          # 50,000 rows a run; more is reported as truncated
NOT_DONE_RETRIES = 5    # a page FortiOS has not finished searching ('completed' < 100)
FIRST_DAYS = 7
KEEP_DAYS = 30
STATE = Path("history") / "fortigate-logs.json"
KEYS = ("api_credential", "api_host", "api_port", "ca_file", "verify_tls", "api_log_source", "api_vdom")

# Error kinds (coverage.fgt_gaps turns each into a gap with its fix); the transport's are shared
KEY, UNREACHABLE, TLS, AUTH, PERMISSION, SOURCE, API = "key", "unreachable", "tls", "auth", "permission", "source", "api"


class FGTError(Exception):
    """The FortiGate's log could not be read. kind: one of the kinds above. Never carries a secret."""

    def __init__(self, kind, text):
        super().__init__(text)
        self.kind = kind


def entries(devices):
    """The FortiGates whose log is read over the API: inventory devices with device_type fortinet
    and an api_credential. Returns ([entry], [problem]); entry: {name, host, port, credential,
    ca_file, verify_tls, log_source, vdom}. A device whose API settings are wrong is left out with
    a problem saying why (its log is then not read: a coverage gap)."""
    out, problems = [], []
    for d in devices:
        if d.get("device_type") != "fortinet" or not d.get("api_credential"):
            continue
        n = d["name"]
        src = d.get("api_log_source")
        port = d.get("api_port")
        bad = []
        if src is not None and src not in SOURCES:
            bad.append(f"api_log_source must be one of {', '.join(SOURCES)}")
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536):
            bad.append("api_port must be a port number")
        if d.get("verify_tls") is not None and not isinstance(d["verify_tls"], bool):
            bad.append("verify_tls must be true or false")
        if not (d.get("api_host") or d.get("host")):
            bad.append("no host or api_host")
        if bad:
            problems.append(f"FortiGate {n}: {'; '.join(bad)}: its IPS log is not read")
            continue
        out.append({"name": n, "host": d.get("api_host") or d["host"], "port": port,
                    "credential": str(d["api_credential"]), "ca_file": d.get("ca_file"),
                    "verify_tls": d.get("verify_tls"), "log_source": src, "vdom": d.get("api_vdom")})
    return out, problems


class Client:
    """One FortiGate for one run: GETs with the REST API key. transport(method, url, headers,
    context) -> (status, headers, body) is fmc_api.urllib_transport, or a recorded FortiGate in tests."""

    def __init__(self, entry, key, transport=None, sleep=time.sleep):
        self.entry, self._key = entry, key
        try:
            self.base, self.ctx = fmc_api.base_url(entry), fmc_api.tls_context(entry)
        except fmc_api.FMCError as e:
            raise FGTError(e.kind, str(e).replace("fmc ", "FortiGate ", 1)) from None
        self.transport, self.sleep, self.calls = transport or fmc_api.urllib_transport, sleep, []

    def __repr__(self):
        return f"<fgt_logs.Client {self.entry.get('name')}>"

    def _call(self, path):
        clean = path.split("?", 1)[0]
        if not (clean == STATUS_PATH or clean.startswith("/api/v2/log/")):
            raise FGTError(API, f"refused: GET {clean} (this collector only reads logs)")
        self.calls.append(("GET", clean))
        try:
            return self.transport("GET", self.base + path, {"Authorization": f"Bearer {self._key}",
                                                           "Accept": "application/json"}, self.ctx)
        except fmc_api.FMCError as e:
            raise FGTError(e.kind, str(e)) from None

    def get(self, path):
        """The JSON answer of one GET. FGTError on anything but 200."""
        status, _, body = self._call(path)
        clean = path.split("?", 1)[0]
        if status == 401:
            raise FGTError(AUTH, f"{clean}: HTTP 401 (the FortiGate refused the API key, or this machine is not "
                                 "a trusted host of the API user)")
        if status == 403:
            raise FGTError(PERMISSION, f"{clean}: HTTP 403 (the API user's admin profile may not read this)")
        if status == 404:
            raise FGTError(SOURCE, f"{clean}: HTTP 404 (no such log on this FortiGate)")
        if status != 200:
            raise FGTError(API, f"{clean}: HTTP {status}")
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise FGTError(API, f"{clean}: the answer is not JSON") from None
        if not isinstance(data, dict):
            raise FGTError(API, f"{clean}: unexpected answer")
        return data

    def log_source(self):
        """The inventory's api_log_source, else disk when the FortiGate says its log disk is
        available, else memory."""
        if self.entry.get("log_source"):
            return self.entry["log_source"]
        try:
            st = self.get(STATUS_PATH).get("results") or {}
        except FGTError as e:
            if e.kind in (UNREACHABLE, TLS, AUTH):
                raise
            return "disk"
        return "disk" if st.get("log_disk_status") == "available" else "memory"

    def ips(self, source, since_ms):
        """The IPS log rows since since_ms, newest first: (rows, device now, total, truncated, partial)."""
        rows, now, total, partial = [], None, None, False
        for page in range(MAX_PAGES):
            q = [("rows", PAGE), ("start", page * PAGE), ("filter", f"_metadata.timestamp>={int(since_ms)}")]
            if self.entry.get("vdom"):
                q.append(("vdom", self.entry["vdom"]))
            path = LOG_PATH.format(source=source) + "?" + urllib.parse.urlencode(q)
            for attempt in range(NOT_DONE_RETRIES + 1):
                data = self.get(path)
                got = [r for r in data.get("results") or [] if isinstance(r, dict)]
                if len(got) == PAGE or _done(data) or attempt == NOT_DONE_RETRIES:
                    break
                self.sleep(1)       # FortiOS is still searching: ask for the same page again
            if data.get("ready") is False:
                raise FGTError(SOURCE, f"{LOG_PATH.format(source=source)}: the {source} log is not ready "
                                       "(no logs are sent there, or it cannot be reached from the FortiGate)")
            if now is None:
                now = data.get("now") if isinstance(data.get("now"), int) else None
            total = data.get("total_lines") if isinstance(data.get("total_lines"), int) else total
            partial |= not _done(data) and len(got) < PAGE
            rows += got
            if len(got) < PAGE or (total is not None and len(rows) >= total):
                return rows, now, total, False, partial
        return rows, now, total, True, partial


def _done(data):
    c = data.get("completed", data.get("percent_logs_processed", 100))
    return not isinstance(c, (int, float)) or c >= 100


def api_key(entry, creds):
    """The REST API key through the shared lookup, by the device's api_credential name."""
    import credentials
    name = entry["credential"]
    if creds is None:
        raise FGTError(KEY, f"no credential lookup (the inventory's credentials: settings are wrong) for '{name}'")
    try:
        return creds.get(name)
    except credentials.CredentialError as e:
        raise FGTError(KEY, str(e)) from None


def epoch_ms(when):
    return int(when.timestamp() * 1000)


def collect(entry, creds, since_ms=None, transport=None, now=None, sleep=time.sleep):
    """One FortiGate's IPS log since since_ms (None: FIRST_DAYS back): {device, source, since_ms,
    now_ms, read_at, rows, total, truncated, partial, entries: [normalize()]}. Raises FGTError."""
    when = now or dt.datetime.now(dt.timezone.utc)
    since = since_ms if isinstance(since_ms, int) else epoch_ms(when - dt.timedelta(days=FIRST_DAYS))
    c = Client(entry, api_key(entry, creds), transport, sleep)
    source = c.log_source()
    rows, dev_now, total, truncated, partial = c.ips(source, since)
    norm = [e for e in (normalize(r, entry["name"], source) for r in rows) if e]
    newest = max([e["ts_ms"] for e in norm if e["ts_ms"]] or [since])
    return {"device": entry["name"], "source": source, "since_ms": since,
            "now_ms": dev_now if isinstance(dev_now, int) else max(newest, since),
            "read_at": when.isoformat(timespec="seconds"), "rows": len(rows), "total": total,
            "truncated": truncated, "partial": partial, "entries": norm}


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
    """One IPS log row as a stored, JSON-ready entry: {ts_ms, when, attack, attackid, src, dst,
    action, blocked, severity, cves, firewall, source}; None for a row with no attack name."""
    flat = {str(k).lower(): v for k, v in row.items() if not isinstance(v, (dict, list))}
    ev = events_mod.to_event(flat,f"{device} {source} IPS log (REST API)")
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


def dedupe_key(e):
    """What makes two stored entries the same attempt (a re-read window returns rows again)."""
    return (e.get("ts_ms"), e.get("attackid"), e.get("attack"), e.get("src"), e.get("dst"), e.get("action"))


def merge(old, new, now_ms, keep_days=KEEP_DAYS):
    """Stored evidence plus this run's, without duplicates, newer than keep_days, newest first."""
    floor = now_ms - keep_days * 86_400_000
    seen, out = set(), []
    for e in sorted(list(new) + list(old or []), key=lambda e: -(e.get("ts_ms") or 0)):
        if (e.get("ts_ms") or 0) < floor or dedupe_key(e) in seen:
            continue
        seen.add(dedupe_key(e))
        out.append(e)
    return out


def as_events(evidence):
    """Stored entries in the shape events.summarize and events.by_cve read."""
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


# ---------- the since-last-run state ----------
def state_path(out_dir):
    return Path(out_dir).expanduser() / STATE


def load_state(out_dir):
    try:
        data = json.loads(state_path(out_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "devices": {}}
    if not isinstance(data, dict) or not isinstance(data.get("devices"), dict):
        return {"version": 1, "devices": {}}
    return data


def save_state(out_dir, state):
    path = state_path(out_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".writing")
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return path
