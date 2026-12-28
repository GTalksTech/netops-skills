# Stand-ins for the REST APIs network-snapshot's collectors read, serving the answers in
# tests/fixtures (issue #67). network-vuln-scan's tests use them too, to build snapshot data the
# way network-snapshot does.
#   fixtures/fmc/: SYNTHETIC FMC answers, built from Cisco's published FMC REST API schema (no FMC
#     was available to record from).
#   fixtures/fortigate-api/recorded/: RECORDED from the lab FortiGate fw-01 (FortiOS 8.0.1,
#     2026-11-28; its IPS log was empty). .../built/: BUILT from Fortinet's log reference
#     (make_fortigate_logs.py says what is made up).
import datetime as dt
import json
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.append(str(SCRIPTS))       # appended: a skill's own scripts win on a name clash
import fmc_api  # noqa: E402
import fortigate_logs  # noqa: E402
import credentials  # noqa: E402  (on the path through the scripts' pluginlib)

FIX = HERE / "fixtures"
FMC_FIX = FIX / "fmc"
API = FIX / "fortigate-api"
GLOBAL, EAST = "e276abec-e0f2-11e3-8169-6d9ed49b625f", "5c1d4a0e-7d3b-4a43-9a64-0a1b2c3d4e5f"
FMC_SECRET = "s3cr3t-fmc-pass"
FGT_KEY = "test-fgt-api-key-0123456789abcdef"
TOKEN = "00000000-test-token-0000-000000000000"
# the built IPS log entries are from 2026-11-27: every read pins its clock to the day after
FGT_NOW = dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc)
FMC_ENTRY = {"name": "hq-fmc", "host": "fmc.example.net", "site": "hq", "username": "svc-vulnscan",
             "credential": "fmc-ro"}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def body(name):
    return (API / name).read_bytes()


class FakeFMC:
    """Serves the synthetic FMC answers by method and path; records every request."""

    def __init__(self, token_status=None, records_status=None):
        self.token_status, self.records_status, self.requests = token_status, records_status, []

    def __call__(self, method, url, headers, context):
        self.requests.append((method, url, dict(headers)))
        path = url.split("fmc.example.net", 1)[1]
        if method == "POST":
            assert path == fmc_api.TOKEN_PATH
            if self.token_status:
                return self.token_status, {}, b""
            t = load(FMC_FIX / "token.json")
            return t["status"], t["headers"], b""
        assert method == "GET" and headers["X-auth-access-token"] == TOKEN
        if path.startswith(fmc_api.VERSION_PATH):
            return 200, {}, (FMC_FIX / "serverversion.json").read_bytes()
        if self.records_status:
            return self.records_status, {}, b""
        if path.startswith(f"/api/fmc_config/v1/domain/{GLOBAL}/devices/devicerecords?"):
            assert "expanded=true" in path
            page = "2" if "offset=2" in path else "1"
            return 200, {}, (FMC_FIX / f"devicerecords-global-{page}.json").read_bytes()
        if path.startswith(f"/api/fmc_config/v1/domain/{EAST}/devices/devicerecords?"):
            return 200, {}, (FMC_FIX / "devicerecords-east.json").read_bytes()
        raise AssertionError(f"unexpected {method} {path}")


class FakeFGT:
    """A FortiGate serving recorded or built answers by path; records every request.
    ips: the IPS log answer (one file, paged by 'start'); status/ips_status: HTTP status overrides."""

    def __init__(self, ips="built/log-disk-ips-snapshots.json", status=None, ips_status=None,
                 system="recorded/system-status.json", key=FGT_KEY):
        self.ips, self.status, self.ips_status, self.system, self.key = ips, status, ips_status, system, key
        self.requests = []

    def __call__(self, method, url, headers, context):
        assert method == "GET", "the collector only reads"
        self.requests.append((method, url, dict(headers)))
        assert headers["Authorization"] == f"Bearer {self.key}"
        u = urllib.parse.urlsplit(url)
        if self.status:
            return self.status, {}, b""
        if u.path == fortigate_logs.STATUS_PATH:
            return 200, {}, body(self.system)
        if self.ips_status:
            return self.ips_status, {}, b""
        q = urllib.parse.parse_qs(u.query)
        data = json.loads(body(self.ips))
        start, rows = int(q["start"][0]), int(q["rows"][0])
        floor = int(q["filter"][0].split(">=")[1])
        kept = [r for r in data["results"] if r["_metadata"]["timestamp"] >= floor]
        page = kept[start:start + rows]
        return 200, {}, json.dumps({**data, "results": page, "total_lines": len(kept),
                                    "start": start + 1}).encode()


class Router:
    """One transport for a run with both collectors: FMC answers for fmc.example.net, the FortiGate's
    for any other host."""

    def __init__(self, fmc=None, fgt=None):
        self.fmc, self.fgt = fmc or FakeFMC(), fgt or FakeFGT()

    def __call__(self, method, url, headers, context):
        if urllib.parse.urlsplit(url).hostname == "fmc.example.net":
            return self.fmc(method, url, headers, context)
        return self.fgt(method, url, headers, context)


class Creds:
    """The shared credential lookup's interface, with the secrets given; records each name asked."""

    def __init__(self, secrets=None):
        self.secrets = {"fmc-ro": FMC_SECRET, "fortigate-api-fw-01": FGT_KEY} if secrets is None else secrets
        self.asked = []

    def get(self, name):
        self.asked.append(name)
        if name not in self.secrets:
            raise credentials.CredentialError(f"no password found for '{name}': tried environment variable "
                                              f"{credentials.env_name(name)} (not set)")
        return self.secrets[name]


# fixtures/checkpoint-api/recorded.json: RECORDED from the lab's Check Point R82.10, 2026-12-24 (the file says what was replaced)
CP_SECRET, CP_SID = "s3cr3t-cp-pass", "test-session-id"
CP_ENTRY = {"name": "cp-mgmt", "host": "cp-mgmt.example.net", "site": "hq", "username": "netops-api-ro", "credential": "cp-ro"}


def cp_objects():
    """The recorded objects, a fresh copy to change: {gateways, peers, meshed, star, remote access}."""
    saved = load(FIX / "checkpoint-api" / "recorded.json")
    return {**{k: saved[k] for k in ("gateways", "peers", "meshed")}, "star": [], "remote access": []}


class FakeCheckPoint:
    """A Check Point management server serving objects by command; records every request. fail: {command: (status, code)}.
    whole: what one gateway's own object says on top of the list."""
    LISTS = {"show-gateways-and-servers": "gateways", "show-interoperable-devices": "peers", "show-vpn-communities-meshed": "meshed",
             "show-vpn-communities-star": "star", "show-vpn-communities-remote-access": "remote access"}

    def __init__(self, objects=None, fail=None, short_lists=False, whole=None):
        self.objects, self.fail, self.short_lists, self.requests = objects or cp_objects(), fail or {}, short_lists, []
        self.whole = whole or {}

    def __call__(self, method, url, headers, context, data=None):
        assert method == "POST" and url.startswith("https://cp-mgmt.example.net/web_api/")
        command, ask = url.rsplit("/", 1)[1], json.loads(data)
        self.requests.append((command, ask, dict(headers)))
        if command in self.fail:
            status, code = self.fail[command]
            return status, {}, json.dumps({"code": code, "message": f"about {CP_SECRET}"}).encode()
        if command == "login":
            assert ask["password"] == CP_SECRET and "X-chkp-sid" not in headers
            return 200, {}, json.dumps({"sid": CP_SID, "read-only": ask["read-only"], "api-server-version": "2.0.1"}).encode()
        assert headers["X-chkp-sid"] == CP_SID
        if command == "logout":
            return 200, {}, b'{"message": "OK"}'
        if command in ("show-vpn-community-meshed", "show-vpn-community-star"):
            return 200, {}, json.dumps(next(c for k in ("meshed", "star") for c in self.objects[k] if c["uid"] == ask["uid"])).encode()
        if command in ("show-simple-gateway", "show-simple-cluster"):
            return 200, {}, json.dumps({**next(g for g in self.objects["gateways"] if g["uid"] == ask["uid"]), **self.whole}).encode()
        rows = self.objects[self.LISTS[command]]
        page = rows[ask["offset"]:ask["offset"] + ask["limit"]]
        if self.short_lists:
            page = [{k: r[k] for k in ("uid", "name", "type")} if "communities" in command else r for r in page]
        return 200, {}, json.dumps({"objects": page, "from": ask["offset"] + 1, "to": ask["offset"] + len(page),
                                    "total": len(rows)}).encode()
