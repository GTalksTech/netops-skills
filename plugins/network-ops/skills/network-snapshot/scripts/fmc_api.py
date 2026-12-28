# ============================================================
# Script:       fmc_api.py
# Purpose:      Read the FTD devices a Cisco Secure Firewall Management Center (FMC) manages,
#               with their software versions, from FMC's REST API, so managed FTD firewalls are
#               covered without logging in to each (issue #30). network-snapshot's FMC collector
#               (api_collectors.py) saves what it reads; network-vuln-scan reads the saved records.
# Usage:        saved = fmc_api.collect(entry, creds)    # entry: one inventory fmc: entry
# Author:       G Talks Tech
# Notes:        Read-only. The only POST is FMC's token request (/api/fmc_platform/v1/auth/
#               generatetoken, HTTP basic auth); everything else is a GET, and _call refuses any
#               other method or path. So a read-only FMC user is enough (references/coverage.md).
#               The password comes from the shared credential lookup (lib/credentials) and is
#               held for the token request only: never printed, logged or saved. The token is held
#               in memory for the run. Errors name the API path and HTTP status, never a header
#               or a response body. The saved records are read by lib/devicefacts/fmc.py.
#               urllib_transport (no redirects, TLS errors without secrets) is also the FortiGate
#               log reader's (fortigate_logs.py).
# ============================================================
import base64
import datetime as dt
import http.client
import ipaddress
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path, for credentials)
from devicelogin import tls

TOKEN_PATH = "/api/fmc_platform/v1/auth/generatetoken"
VERSION_PATH = "/api/fmc_platform/v1/info/serverversion"
RECORDS_PATH = "/api/fmc_config/v1/domain/{uuid}/devices/devicerecords"
PAGE = 100
MAX_PAGES = 200
TIMEOUT = 60
UA = "netops-skills network-snapshot"
DOMAIN_UUID = re.compile(r"^[0-9A-Fa-f-]{8,64}$")
KEEP = {"id": "id", "name": "name", "sw_version": "sw_version", "model": "model", "modelNumber": "model_number",
        "ftdMode": "ftd_mode"}

# Error kinds (coverage.py turns each into a gap with its fix)
KEY, UNREACHABLE, TLS, AUTH, PERMISSION, API = "key", "unreachable", "tls", "auth", "permission", "api"


class FMCError(Exception):
    """FMC could not be read. kind: one of the error kinds above. Never carries a secret."""

    def __init__(self, kind, text):
        super().__init__(text)
        self.kind = kind


def base_url(entry, what="fmc"):
    """https://host[:port] from the entry's host (a bare name, or an https:// URL) and port. what: the word an error starts with."""
    host = str(entry["host"]).strip().rstrip("/")
    bad = FMCError(API, f"{what} {entry.get('name')}: host must be a name or https://name and port a number, "
                        f"not {entry['host']!r} / {entry.get('port')!r}")
    try:
        host = f"[{ipaddress.IPv6Address(host)}]"           # a bare IPv6 address: its colons are not a port
    except ValueError:
        pass
    try:
        u = urllib.parse.urlsplit(host if "://" in host else f"https://{host}")
        port = int(entry.get("port") or u.port or 0)
    except (ValueError, TypeError):
        raise bad from None
    if u.scheme != "https" or not u.hostname or u.path or u.query or not 0 <= port < 65536:
        raise bad
    return "https://" + (f"[{u.hostname}]" if ":" in u.hostname else u.hostname) + (f":{port}" if port else "")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: it would carry the password or token to wherever it points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def tls_context(entry, what="fmc"):
    """Certificates are checked against the system's CAs, or ca_file. verify_tls: false (labs with
    a self-signed certificate) turns the check off; the report says so."""
    if entry.get("verify_tls") is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca = entry.get("ca_file")
    try:
        return tls.context(ca)
    except (OSError, ssl.SSLError) as e:
        raise FMCError(TLS, f"{what} {entry.get('name')}: ca_file {ca} could not be read ({type(e).__name__})") from None


def urllib_transport(method, url, headers, context, data=None):
    """(status, headers, body) for one HTTPS request; HTTP errors are returned, not raised. data: the body of a POST; only
    then an error keeps its answer's body, for the error code in it.
    Raises FMCError for a TLS failure or when the server cannot be reached."""
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, **headers},
                                 data=data if data is not None else b"" if method == "POST" else None)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, dict((e.headers or {}).items()), e.read(65536) if data is not None else b""
        except (OSError, http.client.HTTPException):        # the status is what counts
            return e.code, dict((e.headers or {}).items()), b""
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            raise FMCError(TLS, f"{urllib.parse.urlsplit(url).hostname}: TLS failed "
                                f"({getattr(e.reason, 'reason', None) or type(e.reason).__name__})") from None
        raise FMCError(UNREACHABLE, f"{urllib.parse.urlsplit(url).hostname}: {type(e.reason).__name__}: "
                                    f"{e.reason}"[:200]) from None
    except (OSError, ValueError, http.client.HTTPException) as e:      # timeout, reset, cut short, not HTTP
        raise FMCError(UNREACHABLE, f"{urllib.parse.urlsplit(url).hostname}: {type(e).__name__}"[:200]) from None


class Client:
    """One FMC for one run: a token, then GETs. transport(method, url, headers, context) ->
    (status, headers, body) is urllib_transport, or a recorded FMC in the tests."""

    def __init__(self, entry, password, transport=None, sleep=time.sleep):
        self.entry, self.base, self.ctx = entry, base_url(entry), tls_context(entry)
        self._user, self._password = str(entry["username"]), password
        self.transport, self.sleep = transport or urllib_transport, sleep
        self.token, self.domains, self.calls = None, [], []

    def __repr__(self):
        return f"<fmc_api.Client {self.entry.get('name')} token={'set' if self.token else 'none'}>"

    def _call(self, method, path, headers):
        """Every request goes through here: GET, or the one POST that asks for a token."""
        if not (method == "GET" or (method == "POST" and path == TOKEN_PATH)):
            raise FMCError(API, f"refused: {method} {path} (this collector only reads)")
        self.calls.append((method, path.split("?", 1)[0]))
        for attempt in range(4):
            status, hdrs, body = self.transport(method, self.base + path, headers, self.ctx)
            if status != 429:
                return status, {k.lower(): v for k, v in (hdrs or {}).items()}, body
            wait = (hdrs or {}).get("Retry-After") or (hdrs or {}).get("retry-after")
            self.sleep(min(float(wait), 30) if str(wait or "").isdigit() else 2 * (attempt + 1))
        raise FMCError(API, f"{path.split('?', 1)[0]}: HTTP 429 (rate limited) after retries")

    def login(self):
        """POST generatetoken with basic auth: the token and the domains this user may see come back
        in the response headers. The password is dropped once the token is in."""
        basic = base64.b64encode(f"{self._user}:{self._password}".encode("utf-8")).decode("ascii")
        status, hdrs, _ = self._call("POST", TOKEN_PATH, {"Authorization": f"Basic {basic}"})
        self._password = None
        if status == 401:
            raise FMCError(AUTH, f"{TOKEN_PATH}: HTTP 401 (FMC refused the user or password)")
        if status == 403:
            raise FMCError(PERMISSION, f"{TOKEN_PATH}: HTTP 403 (the user may not use the REST API)")
        if status not in (200, 204):
            raise FMCError(API, f"{TOKEN_PATH}: HTTP {status}")
        if not hdrs.get("x-auth-access-token"):
            raise FMCError(API, f"{TOKEN_PATH}: no access token in FMC's answer")
        self.token = hdrs["x-auth-access-token"]
        self.domains = _domains(hdrs)
        if not self.domains:
            raise FMCError(API, f"{TOKEN_PATH}: no domain in FMC's answer")

    def get(self, path):
        status, _, body = self._call("GET", path, {"X-auth-access-token": self.token, "Accept": "application/json"})
        clean = path.split("?", 1)[0]
        if status in (401, 403):
            raise FMCError(PERMISSION, f"{clean}: HTTP {status} (the user's role may not read this, or the "
                                       "token was refused: run again to tell which)")
        if status == 404:
            return None
        if status != 200:
            raise FMCError(API, f"{clean}: HTTP {status}")
        try:
            return json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, ValueError):
            raise FMCError(API, f"{clean}: the answer is not JSON") from None

    def server_version(self):
        """FMC's own version ('7.4.1 (build 172)'), or None when the user may not read it."""
        try:
            data = self.get(VERSION_PATH) or {}
        except FMCError:
            return None
        items = data.get("items") or []
        return (items[0].get("serverVersion") if items and isinstance(items[0], dict) else None) or None

    def devices(self, uuid):
        """Every device record of one domain, page by page (expanded: with sw_version and model)."""
        out, offset = [], 0
        for _ in range(MAX_PAGES):
            q = urllib.parse.urlencode({"expanded": "true", "limit": PAGE, "offset": offset})
            data = self.get(RECORDS_PATH.format(uuid=uuid) + "?" + q) or {}
            items = [i for i in data.get("items") or [] if isinstance(i, dict)]
            out += items
            paging = data.get("paging") or {}
            count = paging.get("count")
            offset += len(items)
            if not items or not isinstance(count, int) or offset >= count:
                return out
        raise FMCError(API, f"{RECORDS_PATH.format(uuid=uuid)}: more than {MAX_PAGES} pages")


def _domains(hdrs):
    """[(name, uuid)] from the token answer: DOMAINS (JSON list of {name, uuid}) when FMC sends it,
    else DOMAIN_UUID (the user's default domain). Only well-formed UUIDs are kept: they go in paths."""
    out = []
    try:
        for d in json.loads(hdrs.get("domains") or "[]"):
            if isinstance(d, dict) and DOMAIN_UUID.match(str(d.get("uuid") or "")):
                out.append((str(d.get("name") or d["uuid"]), d["uuid"]))
    except ValueError:
        pass
    if not out and DOMAIN_UUID.match(str(hdrs.get("domain_uuid") or "")):
        out.append(("default", hdrs["domain_uuid"]))
    return out


def password(entry, creds):
    """The FMC API user's password through the shared lookup: the entry's credential, else its
    username. FMCError(key) naming the methods tried when there is none."""
    import credentials
    name = str(entry.get("credential") or entry["username"])
    if creds is None:
        raise FMCError(KEY, f"no credential lookup (the inventory's credentials: settings are wrong) for '{name}'")
    try:
        return creds.get(name)
    except credentials.CredentialError as e:
        raise FMCError(KEY, str(e)) from None


def collect(entry, creds, transport=None, now=None, sleep=time.sleep):
    """The FTD devices one FMC manages: {fmc, collected, server_version, domains, tls,
    devices: [{id, name, domain, sw_version, model, model_number, ftd_mode}]}. A device seen in
    several domains (a parent domain lists its children's) is kept once. Raises FMCError."""
    c = Client(entry, password(entry, creds), transport, sleep)
    c.login()
    devices, seen = [], set()
    for dname, uuid in c.domains:
        for item in c.devices(uuid):
            if item.get("type") not in (None, "Device"):
                continue
            key = item.get("id") or item.get("name")
            if not key or key in seen:
                continue
            seen.add(key)
            own = ((item.get("metadata") or {}).get("domain") or {}).get("name")    # its own domain, if given
            devices.append({"domain": own or dname, **{new: item.get(old) for old, new in KEEP.items()}})
    when = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
    return {"fmc": entry["name"], "collected": when, "server_version": c.server_version(),
            "domains": [d for d, _ in c.domains],
            "tls": "not verified" if entry.get("verify_tls") is False else "ca_file" if entry.get("ca_file")
            else "verified", "devices": sorted(devices, key=lambda d: (str(d.get("name")), str(d.get("id"))))}
