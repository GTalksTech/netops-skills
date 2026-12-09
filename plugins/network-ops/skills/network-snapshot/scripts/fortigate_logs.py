# ============================================================
# Script:       fortigate_logs.py
# Purpose:      Read a FortiGate's IPS log from its REST API for the window since the last read,
#               so network-vuln-scan can raise attacks on a vulnerability a device here is
#               affected by to P1 as targeted without anyone exporting logs by hand (issue #36).
#               network-snapshot's collector (api_collectors.py) keeps what it reads for KEEP_DAYS.
# Usage:        read = fortigate_logs.collect(entry, creds, since_ms)    # GETs only
#               kept = fortigate_logs.merge(old_rows, read["rows"], read["now_ms"])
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
#               FIRST_DAYS back on the first read. Rows are kept as the FortiGate gave them (scalar
#               fields and the timestamp); reading them for CVEs is network-vuln-scan's job.
# ============================================================
import datetime as dt
import json
import time
import urllib.parse

import fmc_api      # the shared HTTPS transport: no redirects, TLS errors without secrets
import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
from devicefacts.fortigate_api import SOURCES, entries  # noqa: F401  (entries: the inventory's FortiGates)

STATUS_PATH = "/api/v2/monitor/system/status"
LOG_PATH = "/api/v2/log/{source}/ips"
PAGE = 1000
MAX_PAGES = 50          # 50,000 rows a run; more is reported as truncated
NOT_DONE_RETRIES = 5    # a page FortiOS has not finished searching ('completed' < 100)
FIRST_DAYS = 7
KEEP_DAYS = 30

# Error kinds (network-vuln-scan's coverage gaps turn each into its fix); the transport's are shared
KEY, UNREACHABLE, TLS, AUTH, PERMISSION, SOURCE, API = "key", "unreachable", "tls", "auth", "permission", "source", "api"


class FGTError(Exception):
    """The FortiGate's log could not be read. kind: one of the kinds above. Never carries a secret."""

    def __init__(self, kind, text):
        super().__init__(text)
        self.kind = kind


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
        return f"<fortigate_logs.Client {self.entry.get('name')}>"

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
    now_ms, read_at, rows (kept(): as the FortiGate gave them, newest first), count, total,
    truncated, partial}. Raises FGTError."""
    when = now or dt.datetime.now(dt.timezone.utc)
    since = since_ms if isinstance(since_ms, int) else epoch_ms(when - dt.timedelta(days=FIRST_DAYS))
    c = Client(entry, api_key(entry, creds), transport, sleep)
    source = c.log_source()
    raw, dev_now, total, truncated, partial = c.ips(source, since)
    rows = [kept(r) for r in raw]
    newest = max([ts_ms(r) or 0 for r in rows] or [since])
    return {"device": entry["name"], "source": source, "since_ms": since,
            "now_ms": dev_now if isinstance(dev_now, int) else max(newest, since),
            "read_at": when.isoformat(timespec="seconds"), "rows": rows, "count": len(rows), "total": total,
            "truncated": truncated, "partial": partial}


def kept(row):
    """What is kept of one log row: its scalar fields as the FortiGate gave them, and the
    timestamp the API adds (_metadata.timestamp). Nested blocks (_raw_values) are dropped."""
    out = {k: v for k, v in row.items() if not isinstance(v, (dict, list))}
    meta = row.get("_metadata") if isinstance(row.get("_metadata"), dict) else {}
    if isinstance(meta.get("timestamp"), int):
        out["_metadata"] = {"timestamp": meta["timestamp"]}
    return out


def ts_ms(row):
    """The row's time in epoch ms: _metadata.timestamp, else eventtime (s, ms, us or ns)."""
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


def dedupe_key(row):
    """What makes two rows the same log entry (a re-read window returns rows again)."""
    return (ts_ms(row), row.get("attackid"), row.get("attack"), row.get("srcip"), row.get("dstip"), row.get("action"),
            row.get("sessionid"))


def merge(old, new, now_ms, keep_days=KEEP_DAYS):
    """Kept rows plus this read's, without duplicates, newer than keep_days, newest first."""
    floor = now_ms - keep_days * 86_400_000
    seen, out = set(), []
    for r in sorted(list(new) + list(old or []), key=lambda r: -(ts_ms(r) or 0)):
        if (ts_ms(r) or 0) < floor or dedupe_key(r) in seen:
            continue
        seen.add(dedupe_key(r))
        out.append(r)
    return out
