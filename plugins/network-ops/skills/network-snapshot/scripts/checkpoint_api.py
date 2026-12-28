# ============================================================
# Script:       checkpoint_api.py
# Purpose:      Read the VPN settings of Check Point gateways from the management server that holds them,
#               over its web API. The gateway's own command line does not show them: a site-to-site VPN is a
#               "VPN community" on the management server, and the policy install sends it to the gateway.
# Usage:        saved = checkpoint_api.collect(entry, creds)      # entry: one inventory checkpoint_mgmt: entry
#               text = checkpoint_api.text(saved, "hq-fw")        # one gateway's VPN settings, one per line
# Author:       G Talks Tech
# Notes:        Read-only. This API takes every command as a POST, so _call refuses any command that is not
#               in COMMANDS: login, logout and show commands. The login itself asks for a read-only session
#               ("read-only": true), so a read-only administrator is enough and no change can be published.
#               The password comes from the shared lookup (lib/credentials) and is held for the login only:
#               never printed, logged or saved. Errors name the command, the HTTP status and Check Point's
#               error code, never its message or a request body. text() writes only the settings in SETTINGS
#               and PHASE, so a shared secret can't get into the snapshot even if a server returned one.
#               https://sc1.checkpoint.com/documents/latest/APIs/ (the pages need a browser). The answers it
#               reads were checked against the lab's R82.10 server.
# ============================================================
import datetime as dt
import json
import re
import time

import fmc_api
from fmc_api import API, AUTH, KEY, PERMISSION, UNREACHABLE, FMCError  # noqa: F401  (the error kinds)

PAGE, MAX_PAGES = 100, 100
GATEWAYS, PEERS = "show-gateways-and-servers", "show-interoperable-devices"
COMMUNITIES = {"meshed": "show-vpn-communities-meshed", "star": "show-vpn-communities-star",
               "remote access": "show-vpn-communities-remote-access"}
ONE = {"meshed": "show-vpn-community-meshed", "star": "show-vpn-community-star"}
# one gateway object on its own holds what the list of all gateways leaves out, such as HTTPS inspection
WHOLE = {"simple-gateway": "show-simple-gateway", "simple-cluster": "show-simple-cluster"}
INSPECTION = "enable-https-inspection"
COMMANDS = {"login", "logout", GATEWAYS, PEERS, *COMMUNITIES.values(), *ONE.values(), *WHOLE.values()}
# A server that lacks one of these answers "command not found": the list is then taken as empty
NOT_EVERY_VERSION = {PEERS, COMMUNITIES["remote access"]}
NO_COMMAND = "generic_err_command_not_found"

# The settings that are written down, in this order. Everything else in an answer stays out
SETTINGS = ("encrypted-traffic", "link-selection-mode", "routing-mode", "tunnel-granularity", "mesh-center-gateways",
            "use-shared-secret")
PROPOSAL = ("encryption-method", "encryption-suite")
PHASE = ("encryption-algorithm", "data-integrity", "diffie-hellman-group", "ike-p2-use-pfs", "ike-p2-pfs-dh-grp",
         "use-standard-proposal", "use-multiple-key-exchanges", "ike-p1-rekey-time", "ike-p2-rekey-time")
EXCHANGES = ("key-exchange-methods", *(f"additional-key-exchange-{n}-methods" for n in range(1, 8)))


class CheckPointError(Exception):
    """The management server could not be read. kind: one of fmc_api's error kinds. Never carries a secret."""

    def __init__(self, kind, text):
        super().__init__(text)
        self.kind = kind


def _code(body):
    """Check Point's own error code in an answer, such as err_login_failed, or ""."""
    try:
        code = json.loads(body.decode("utf-8")).get("code")
    except (UnicodeDecodeError, ValueError, AttributeError):
        return ""
    return code if isinstance(code, str) and re.fullmatch(r"\w{1,60}", code) else ""


class Client:
    """One management server for one run. transport(method, url, headers, context, data) -> (status, headers, body) is
    fmc_api.urllib_transport, or a recorded server in the tests."""

    def __init__(self, entry, password, transport=None, sleep=time.sleep):
        self.entry, self._password = entry, password
        try:
            self.base, self.ctx = fmc_api.base_url(entry, "checkpoint_mgmt"), fmc_api.tls_context(entry, "checkpoint_mgmt")
        except FMCError as e:
            raise CheckPointError(e.kind, str(e)) from None
        self.transport, self.sleep, self.sid, self.calls = transport or fmc_api.urllib_transport, sleep, None, []

    def __repr__(self):
        return f"<checkpoint_api.Client {self.entry.get('name')} session={'set' if self.sid else 'none'}>"

    def _call(self, command, payload):
        """Every request goes through here: login, logout or a show command."""
        if command not in COMMANDS:
            raise CheckPointError(API, f"refused: {command} (this collector only reads)")
        self.calls.append(command)
        headers = {"Content-Type": "application/json", **({"X-chkp-sid": self.sid} if self.sid else {})}
        for attempt in range(4):
            try:
                status, _, body = self.transport("POST", f"{self.base}/web_api/{command}", headers, self.ctx,
                                                 json.dumps(payload).encode("utf-8"))
            except FMCError as e:
                raise CheckPointError(e.kind, str(e)) from None
            if status != 429:
                break
            self.sleep(2 * (attempt + 1))
        code = _code(body) if status != 200 else ""
        if status == 200:
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except (UnicodeDecodeError, ValueError):
                data = None
            if not isinstance(data, dict):
                raise CheckPointError(API, f"{command}: the answer is not JSON")
            return data
        if code == NO_COMMAND and command in NOT_EVERY_VERSION:
            return {}
        said = f"{command}: HTTP {status}" + (f" ({code})" if code else "")
        if code == "err_login_failed" or status == 401:
            raise CheckPointError(AUTH, f"{said}: the server refused the user or password")
        if status == 403 or "permission" in code:
            raise CheckPointError(PERMISSION, f"{said}: the server does not take API calls from this computer, or the user's profile "
                                              "does not allow it")
        raise CheckPointError(API, said)

    def login(self):
        domain = {"domain": str(self.entry["domain"])} if self.entry.get("domain") else {}
        data = self._call("login", {"user": str(self.entry["username"]), "password": self._password, "read-only": True, **domain})
        self._password = None
        if not data.get("sid"):
            raise CheckPointError(API, "login: no session in the server's answer")
        self.sid = data["sid"]

    def logout(self):
        """Give the session back. A server that does not answer closes it by itself."""
        try:
            self._call("logout", {})
        except CheckPointError:
            pass
        self.sid = None

    def every(self, command):
        """Every object of one list, page by page, with all its details."""
        out = []
        for _ in range(MAX_PAGES):
            data = self._call(command, {"limit": PAGE, "offset": len(out), "details-level": "full"})
            got = [o for o in data.get("objects") or [] if isinstance(o, dict)]
            out += got
            if not got and isinstance(data.get("total"), int) and len(out) < data["total"]:
                raise CheckPointError(API, f"{command}: the server sent {len(out)} of {data['total']} objects")
            if not got or not isinstance(data.get("total"), int) or len(out) >= data["total"]:
                return out
        raise CheckPointError(API, f"{command}: more than {MAX_PAGES} pages")

    def community(self, kind, listed):
        """One VPN community with its encryption settings: a list may leave them out."""
        if kind not in ONE or "encryption-method" in listed or not listed.get("uid"):
            return listed
        return {**listed, **self._call(ONE[kind], {"uid": listed["uid"], "details-level": "full"})}


    def inspection(self, gateway):
        """The gateway object with whether it inspects HTTPS, where the server tells."""
        command = WHOLE.get({"cpmigatewaycluster": "simple-cluster"}.get(str(gateway.get("type")).lower(), str(gateway.get("type"))))
        if not command or INSPECTION in gateway or not gateway.get("uid"):
            return gateway
        try:
            got = self._call(command, {"uid": gateway["uid"], "details-level": "full"})
        except CheckPointError:
            return gateway                  # an older server, or an object it does not show: the setting stays unknown
        return {**gateway, **({INSPECTION: got[INSPECTION]} if isinstance(got.get(INSPECTION), bool) else {})}


def collect(entry, creds, transport=None, now=None, sleep=time.sleep, devices=()):
    """What one management server knows of its gateways' VPNs: {server, collected, gateways, peers, communities:
    [(kind, community)]}, as the API returned it. Held in memory: only text() writes any of it. devices: the inventory's
    gateways; each one's own object is read too. Raises CheckPointError."""
    try:
        c = Client(entry, fmc_api.password(entry, creds), transport, sleep)
    except FMCError as e:
        raise CheckPointError(e.kind, str(e)) from None
    c.login()
    try:
        gateways, peers = c.every(GATEWAYS), c.every(PEERS)
        communities = [(kind, c.community(kind, x)) for kind, command in COMMUNITIES.items() for x in c.every(command)]
        mine = {id(g) for g in match(entry, {"gateways": gateways}, devices)[0].values()}
        gateways = [c.inspection(g) if id(g) in mine else g for g in gateways]
    finally:
        c.logout()
    return {"server": entry["name"], "collected": (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds"),
            "gateways": gateways, "peers": peers, "communities": communities}


# ---------- which gateway is which inventory device ----------
def _interfaces(obj):
    nics = obj.get("interfaces")
    nics = nics.get("objects") if isinstance(nics, dict) else nics
    return [n for n in nics or [] if isinstance(n, dict)]


def _addresses(obj):
    """An object's own address and those of its interfaces."""
    return {a for x in [obj, *_interfaces(obj)] for a in [x.get("ipv4-address")] if a}


def _is_gateway(obj):
    return "gateway" in str(obj.get("type", "")).lower() or "cluster" in str(obj.get("type", "")).lower()


def match(entry, saved, devices):
    """({inventory device name: its gateway object}, [names of gateway objects that match no device]). devices: the inventory's
    Check Point gateways, all of them, or a gateway of another site is called one it doesn't have. The entry's gateways: comes first, then the same name, then the address the inventory logs in to. A
    cluster member stands for its cluster, because the cluster holds the VPN."""
    objects = [o for o in saved["gateways"] if _is_gateway(o) and o.get("name")]
    named = {str(k): str(v) for k, v in (entry.get("gateways") or {}).items()}
    out, used = {}, set()
    for d in devices:
        name, host = str(d["name"]), str(d.get("host") or "")
        for rule in (lambda o: named.get(o["name"]) == name, lambda o: o["name"].lower() == name.lower() and o["name"] not in named,
                     lambda o: host in _addresses(o) and o["name"] not in named):
            found = [o for o in objects if rule(o)]
            if found:
                break
        members = [o for o in found if "member" in str(o.get("type", "")).lower()]
        found = members or found                # a member and its cluster can share an address
        if len(found) == 1:
            used.add(found[0]["name"])
            own = next((o for o in objects if found[0]["name"] in (o.get("cluster-member-names") or [])), None)
            used |= {own["name"], *own["cluster-member-names"]} if own else set()
            out[name] = own or found[0]
    return out, sorted(o["name"] for o in objects if o["name"] not in used)


# ---------- the text that is saved ----------
def _word(value):
    """A setting's value on one line: a name with a space in quotes, true and false as Check Point writes them."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        value = value.get("name", value.get("enabled", ""))
        return _word(value) if isinstance(value, bool) else _word(str(value))
    if isinstance(value, list):
        return " ".join(_word(v) for v in value)
    clean = " ".join(str(value).replace('"', "'").split())
    return f'"{clean}"' if re.search(r"\s", clean) or not clean else clean


def _name(value):
    return '"' + " ".join(str(value).replace('"', "'").split()) + '"'


def _proposal(block, prefix=""):
    """The lines of the encryption settings of a community, or of one of its exceptions."""
    out = [f"{prefix}{k} {_word(block[k])}" for k in PROPOSAL if k in block]
    for phase in ("ike-phase-1", "ike-phase-2"):
        p = block.get(phase) if isinstance(block.get(phase), dict) else {}
        out += [f"{prefix}{phase} {k} {_word(p[k])}" for k in PHASE if k in p]
        more = p.get("multiple-key-exchanges")
        if isinstance(more, dict):
            out.append(f"{prefix}{phase} multiple-key-exchanges {_name(more.get('name', ''))}")
            out += [f"{prefix}{phase} {k} {_word(more[k])}" for k in EXCHANGES if more.get(k)]
        elif more:
            out.append(f"{prefix}{phase} multiple-key-exchanges {_name(more)}")
    return out


def _members(kind, community):
    """[(role, member)] of a community."""
    if kind == "star":
        return [("center", g) for g in community.get("center-gateways") or []] + \
               [("satellite", g) for g in community.get("satellite-gateways") or []]
    return [("member", g) for g in community.get("gateways") or []]


def _changed(block):
    """(posix time, the same in the server's own time zone) of the last change of this community, or of a key exchange
    object it or one of its exceptions uses, or None."""
    parts = [block, *(block.get(k) for k in ("ike-phase-1", "ike-phase-2")), *(block.get("granular-encryptions") or [])]
    times = []
    for p in [p for p in parts if isinstance(p, dict)]:
        phases = [p.get(k) for k in ("ike-phase-1", "ike-phase-2")]
        for holder in [p, p.get("multiple-key-exchanges"), *(x.get("multiple-key-exchanges") for x in phases if isinstance(x, dict))]:
            meta = holder.get("meta-info") if isinstance(holder, dict) else None
            at = meta.get("last-modify-time") if isinstance(meta, dict) else None
            if isinstance(at, dict) and _posix(at, "posix"):
                times.append((at["posix"], str(at.get("iso-8601") or "")))
    return max(times, default=None)


def _posix(holder, *path):
    for k in path:
        holder = holder.get(k) if isinstance(holder, dict) else None
    return holder if isinstance(holder, (int, float)) else None


def text(saved, gateway):
    """The VPN settings of one gateway object as text: one setting per line, the lines of a block indented below its first."""
    index = {}
    for o in saved["gateways"] + saved["peers"]:
        for k in ("uid", "name"):
            if o.get(k):
                index.setdefault(o[k], o)

    def known(ref):
        """The whole object a member stands for: the API gives its name and type, or only its uid."""
        ref = ref if isinstance(ref, dict) else {"uid": ref}
        return {**ref, **(index.get(ref.get("uid")) or index.get(ref.get("name")) or {})}
    policy = gateway.get("policy") if isinstance(gateway.get("policy"), dict) else {}
    blades = gateway.get("network-security-blades") if isinstance(gateway.get("network-security-blades"), dict) else {}
    own = {gateway["name"], *(gateway.get("cluster-member-names") or [])}
    out = [f"# VPN settings of this gateway on the Check Point management server {_name(saved['server'])}, read over its web API",
           f"gateway {_name(gateway['name'])}"]
    out += [f" {k} {_word(gateway[k])}" for k in ("type", "version", "ipv4-address") if gateway.get(k)]
    out += [f" site-to-site-vpn {_word(blades['site-to-site-vpn'])}"] if "site-to-site-vpn" in blades else []
    out += [f" https-inspection {_word(gateway[INSPECTION])}"] if INSPECTION in gateway else []
    out += [f" policy-installed {_word(policy['access-policy-installed'])}"] if "access-policy-installed" in policy else []
    for n in _interfaces(gateway):
        out.append(f" interface {_word(n.get('interface-name') or n.get('name') or 'unknown')}"
                   + (f" ipv4-address {_word(n['ipv4-address'])}" if n.get("ipv4-address") else "")
                   + (f" leads-to-internet {_word(n['topology']['leads-to-internet'])}"
                      if isinstance(n.get("topology"), dict) and "leads-to-internet" in n["topology"] else ""))
    installed = _posix(policy, "access-policy-installation-date", "posix")
    for kind, c in sorted(saved["communities"], key=lambda x: (x[0], str(x[1].get("name")))):
        members = [(role, known(m)) for role, m in _members(kind, c)]
        roles = {role for role, m in members if m.get("name") in own}
        if not roles:
            continue
        role = "center" if "center" in roles else min(roles)
        out.append(f"{'remote access ' if kind == 'remote access' else ''}vpn community {_name(c.get('name', ''))}")
        out.append(f" type {_word(kind)}" + (f" as {role}" if kind == "star" else ""))
        meshed = kind == "meshed" or role == "center" and c.get("mesh-center-gateways") is True
        for other, m in members:
            if m.get("name") in own or not (meshed or other != role):
                continue
            out.append(f" peer {_name(m.get('name') or m.get('uid', ''))} type {_word(m.get('type') or 'unknown')}"
                       + (f" ipv4-address {_word(m['ipv4-address'])}" if m.get("ipv4-address") else ""))
        out += [f" {k} {_word(c[k])}" for k in SETTINGS if k in c]
        out += _proposal(c, " ")
        changed = _changed(c)
        if installed and changed:
            out.append(f" changed-since-policy-install {_word(changed[0] > installed)}")
        if changed and re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d", changed[1]):
            out.append(f" last-changed {changed[1][:16]}")          # as the clock of the server, and so its log, says it
        for g in c.get("granular-encryptions") or []:
            ends = [str(o.get("name") or o.get("uid") or "any") for o in (known(g.get(k) or {}) for k in ("internal-gateway", "external-gateway"))]
            if ends[0] in own or ends[0].lower() == "any":
                out.append(f" exception for {_name(ends[1])}")
                out += _proposal(g, "  ")
    return "\n".join(out) + "\n"
