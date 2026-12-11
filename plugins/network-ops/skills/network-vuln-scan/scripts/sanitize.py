#!/usr/bin/env python3
# ============================================================
# Script:       sanitize.py
# Purpose:      Sanitize export (issue #38, spec #16 stories 49, 58-60). Turns a vuln-scan report
#               into something safe to share: a sanitized copy of the report (JSON, markdown, HTML)
#               and, for one call the user thinks is wrong, a GitHub issue body ready to paste
#               (the bug report form's fields: the call and its proof, the sanitized device
#               output, what the user expected, the AI model and harness they ran the skill with).
# Usage:        python sanitize.py [--report FILE] [--repo DIR] [--out DIR]
#                                  [--cve CVE-ID [--device NAME] [--expected TEXT]
#                                   [--model TEXT] [--harness TEXT]]
# Dependencies: Python 3.9+, pyyaml.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Reads the report JSON and the snapshot repo it came from; never a device, never the
#               network. The repo is read to learn what identifies the network (inventory names,
#               sites, hosts and usernames; hostnames, domains, serials, descriptions, locations and
#               secrets from the saved output), then every string is rewritten: names to device-N
#               and site-N, addresses to <public-ipv4-N> / <private-ipv4-N> (IPv6 alike, prefix
#               lengths and netmasks kept), MACs, serials, other hostnames and FQDNs, usernames,
#               emails and free text to numbered placeholders, secrets to <hidden> (devicefacts
#               mask plus the secret values learned from the configs). The same value always gets
#               the same placeholder inside one export. Versions, models, CVE IDs and the public
#               advisory links stay. Before anything is written, every output is checked again for
#               each learned value and address: if one survives, nothing is written (exit 2).
#               The placeholder map is never written or printed.
# ============================================================
import argparse
import copy
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from devicefacts.mask import mask

SKILL = Path(__file__).resolve().parent.parent
PLUGIN_JSON = SKILL.parents[1] / ".claude-plugin" / "plugin.json"
DEFAULT_REPORT = "~/network-security/reports/last-report.json"

# Public reference domains: advisory links, vendor sites. A host under one of these is never a
# customer name. The report's own advisory links add to it at run time.
PUBLIC_DOMAINS = {"cisco.com", "cve.org", "mitre.org", "nist.gov", "cisa.gov", "first.org", "github.com",
                  "githubusercontent.com", "paloaltonetworks.com", "fortinet.com", "fortiguard.com",
                  "juniper.net", "hpe.com", "arubanetworks.com", "sonicwall.com", "arista.com", "dell.com",
                  "extremenetworks.com", "huawei.com", "nokia.com", "checkpoint.com", "ietf.org",
                  "rfc-editor.org", "gtalkstech.com", "anthropic.com", "claude.com", "claude.ai"}
# File names look like FQDNs (show-version.txt): these endings are files, not domains.
FILE_EXT = {"txt", "json", "yaml", "yml", "md", "html", "htm", "py", "sh", "ps1", "bin", "pkg", "spa", "img",
            "iol", "tgz", "gz", "zip", "cfg", "conf", "log", "csv", "xml", "exe", "iso", "js", "css", "pem",
            "crt", "key", "out", "tar", "rpm", "deb", "swi", "bat", "ini", "pdf", "lic"}
# Generic account and default host names identify no one; leaving them keeps prose readable.
GENERIC = {"admin", "root", "administrator", "cisco", "enable_15", "router", "switch", "firewall", "localhost",
           "ciscoasa", "fortigate", "default", "none", "unknown", "<removed>", "<hidden>"}

# An underscore may sit right before or after an address in an object name (h_10.1.2.3).
IPV4 = re.compile(r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?![A-Za-z0-9]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\.\d{1,3}){0,3})(/\d{1,3})?(?![\w:])")
MAC = re.compile(r"(?<![\w:.-])(?:(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?![\w:.-])", re.I)
# A MAC written as 12 bare hex digits, only where the line says it is one (Base ethernet MAC Address: ...).
MAC_BARE = re.compile(r"(\bmac\b[\w -]{0,24}?[:=]?\s*)([0-9a-f]{12})\b", re.I)
EMAIL = re.compile(r"[\w.+-]+@((?:[\w-]+\.)+[a-z]{2,})", re.I)
URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
FQDN = re.compile(r"(?<![\w.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![\w-]|\.[a-z0-9])", re.I)
# Hashes and key blobs: crypt strings, long hex, and long base64 with a digit and an upper-case
# letter (case-sensitive, so a long lower-case word is never taken for a key).
HASH = re.compile(r"\$\d+\$[^\s\"']+|\$9\$[^\s\"']+|(?<![\w-])[0-9a-fA-F]{32,}(?![\w-])"
                  r"|(?<![\w/+-])(?=[A-Za-z0-9+/]*\d)(?=[A-Za-z0-9+/]*[A-Z])[A-Za-z0-9+/]{40,}={0,2}")
# AOS-CX and others: 'password ciphertext VALUE', which mask() does not reach.
CIPHER = re.compile(r"\b((?:ciphertext|plaintext|encrypted-key|sha256-password)\s+)(\S+)", re.I)
HOME_PATH = re.compile(r"([A-Za-z]:[\\/]+Users[\\/]+|/home/|/Users/)([^\\/\s\"']+)")

# Values learned from the saved output, by kind.
HOST_LINES = [r"^\s*hostname\s+\"?([^\s\"]+)", r"^\s*set hostname\s+\"?([^\s\"]+)", r"^\s*hostname:\s*(\S+)",
              r"^\s*SysName:\s*(\S+)", r"^\s*System Name\s*:\s*(\S+)", r"\bhost-name\s+(\S+)",
              r"<hostname>([^<\s]+)</hostname>", r"^\s*Device ID:\s*(\S+)", r"^\s*ip host\s+(\S+)",
              r"^\s*Device name:\s*(\S+)", r"^\s*System Name:\s*(\S+)", r"^\s*sysname\s+(\S+)"]
DOMAIN_LINES = [r"\bip domain[- ]name\s+(?:vrf\s+\S+\s+)?(\S+)", r"\bdomain-name\s+\"?([\w.-]+)",
                r"^\s*set domain\s+\"?([\w.-]+)", r"<domain>([^<\s]+)</domain>", r"\bdns domain\s+(\S+)"]
SERIAL_LINES = [r"Processor board ID\s+(\S+)", r"Serial[- _]?(?:Number|No\.?|Num)\s*[:=]?\s*(\S+)",
                r"^\s*serial:\s*(\S+)", r"\bSN:\s*([\w-]+)", r"<serial>([^<\s]+)</serial>",
                r"\b\d{6}-\d{2}-\d{2}\s+([\w-]+)",          # Extreme: part number, then serial
                r"Service Tag\s*:?\s*(\S+)", r"\bESN(?: of \w+)?\s*:\s*(\S+)",
                r"^\s*Chassis\s+(?:\S+\s+)?([A-Z0-9]{8,})\s+\S+"]   # Dell, Huawei, Junos chassis
USER_LINES = [r"^\s*username\s+\"?([^\s\"]+)", r"\blogin user\s+(\S+)",
              r"^\s*user\s+\"?([^\s\"]+)\"?\s+(?:group\s+\S+\s+)?password"]
# Free text a person wrote (descriptions, locations, contacts, comments, aliases): the keyword at the
# start of a config line, after at most four words (snmp-server location, neighbor X description,
# set interfaces ge-0/0/0 description) and an optional "name: " prefix the scan adds to quoted lines.
TEXT_LINES = (r"^((?:[\w./-]+:\s+)?\s*(?:[\w./:-]+\s+){0,4}?(?:description|location|contact|contact-info|"
              r"comments?|chassis-id|alias))\s*:?\s+(?!<)(.+?)\s*$")
# A prose field that is really a config line (a note quoting one): mask() reads it as config. Config
# keywords are lower case and sentences start upper case, so the match is case-sensitive.
LOOKS_CONFIG = re.compile(r"^(?:[\w./-]+:\s+)?\s*(?:snmp-server|username|enable|set|tacacs-server|radius-server|"
                          r"crypto|ntp|neighbor|user|aaa|line|ip|ipv6|interface|router|config|edit)\s")
# Strings under these keys are config or show-command lines; everything else is prose.
CONFIG_KEYS = {"lines", "evidence", "line", "where", "version_evidence", "model_evidence", "os_evidence"}


def _is_mask(a):
    """A netmask (255.255.255.0, first octet 128 or more) or a wildcard mask (0.0.0.255, first
    octet 0): never an address anyone owns."""
    try:
        n = int(ipaddress.IPv4Address(a))
    except ValueError:
        return False
    inv = n ^ 0xFFFFFFFF
    return (((inv + 1) & inv) == 0 and n >> 24 >= 128) or (((n + 1) & n) == 0 and n >> 24 == 0)


def _domain_public(host, extra=()):
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in (*PUBLIC_DOMAINS, *extra))


class Sanitizer:
    """One export's placeholders: learned from a snapshot repo, applied to any text."""

    def __init__(self, keep=(), repo=None, public=()):
        self.keep = {k for k in keep if k}          # tokens never replaced (versions)
        self.public = set(public)                   # more public domains (the report's links)
        self.maps = {}                              # kind -> {value lower: placeholder}
        self.literals = {}                          # value lower -> kind, learned from the repo
        self.paths = []                             # (path text, replacement)
        if repo:
            r = str(Path(repo).expanduser())
            self.paths += [(r, "<snapshot repo>"), (str(Path.home()), "~")]
        self._rx = None

    # ---------- placeholders ----------
    def ph(self, kind, value):
        m = self.maps.setdefault(kind, {})
        key = value.lower()
        if key not in m:
            n = len(m) + 1
            m[key] = f"{kind}-{n}" if kind in ("device", "site") else (
                "<hidden>" if kind == "secret" else f"<{kind}-{n}>")
        return m[key]

    def _learn(self, kind, value, min_len=3):
        v = str(value or "").strip().strip("\"'").rstrip(";,")
        if not v or v.lower() in GENERIC or len(v) < min_len or v.lower() in self.literals:
            return
        if v.lower() in self.keep or IPV4.fullmatch(v) or v.startswith("<"):
            return
        self.literals[v.lower()] = kind
        if kind in ("device", "site"):
            self.ph(kind, v)
        self._rx = None

    def learn_inventory(self, devices):
        for d in devices:
            self._learn("device", d.get("name"), 1)
        for d in devices:
            self._learn("site", d.get("site"), 1)
        for d in devices:
            host = str(d.get("host") or "")
            if host and not IPV4.fullmatch(host) and ":" not in host:
                self._learn("host", host)
            self._learn("user", d.get("username"))

    def learn_text(self, text):
        block = None
        for line in text.splitlines():
            if re.match(r"^\s*config ", line):
                block = line.strip().lower()
            elif block == "config system admin" and (m := re.match(r'^\s*edit\s+"?([^"\s]+)', line)):
                self._learn("user", m.group(1))
            for m in MAC.finditer(line):
                self._learn("mac", m.group(0))
            for m in MAC_BARE.finditer(line):
                self._learn("mac", m.group(2))
            for m in CIPHER.finditer(line):
                self._learn("secret", m.group(2))
            for pats, kind in ((HOST_LINES, "host"), (DOMAIN_LINES, "host"), (SERIAL_LINES, "serial"),
                               (USER_LINES, "user")):
                for p in pats:
                    for m in re.finditer(p, line, re.I):
                        self._learn(kind, m.group(1))
            m = re.search(TEXT_LINES, line, re.I)
            # A description of one plain word ("uplink") stays a word in prose; a location or contact
            # names a place or a person whatever its shape.
            if m and len(m.group(2)) >= 4 and (re.search(r"[\s\d]", m.group(2)) or
                                               re.search(r"location|contact", m.group(1), re.I)):
                self._learn("text", m.group(2).strip("\"'"))
            # Secret values: the words devicefacts mask() hides on this line.
            parts, hidden = re.split(r"(\s+)", line), re.split(r"(\s+)", mask(line))
            if len(parts) == len(hidden):
                for a, b in zip(parts, hidden):
                    a = a.strip("\"'")
                    if b == "<hidden>" and a and a != "<hidden>" and (
                            len(a) >= 12 or (len(a) >= 6 and not re.fullmatch(r"[a-z]+", a))):
                        self._learn("secret", a)

    def learn_repo(self, repo, devices):
        self.learn_inventory(devices)
        for d in devices:
            folder = Path(repo) / str(d.get("site", "unassigned")) / str(d.get("name"))
            if folder.is_dir():
                for f in sorted(folder.rglob("*")):
                    if f.is_file():
                        self.learn_text(f.read_text(encoding="utf-8", errors="replace"))

    # ---------- rewriting ----------
    def _literal_rx(self):
        if self._rx is None:
            vals = sorted(self.literals, key=len, reverse=True)
            self._rx = re.compile("(?<![\\w-])(" + "|".join(re.escape(v) for v in vals) + ")(?![\\w-])", re.I) \
                if vals else re.compile(r"(?!x)x")
        return self._rx

    def _addr(self, ip, prefix):
        if ip.is_unspecified or ip.is_loopback:
            return None
        from devicefacts.net import is_public
        kind = ("public-" if is_public(str(ip)) else "private-") + f"ipv{ip.version}"
        return self.ph(kind, str(ip)) + (prefix or "")

    def text(self, s, config=False):
        """One string with every identifier replaced. config=True for a config or show line."""
        s = str(s)
        saved = []

        def protect(t):
            saved.append(t)
            return f"\x00{len(saved) - 1}\x00"
        for p, rep in self.paths:
            for form in {p, p.replace("\\", "/"), p.replace("/", "\\")}:
                s = re.sub(re.escape(form), lambda m, r=rep: r, s, flags=re.I)
        s = HOME_PATH.sub(lambda m: m.group(1) + "<user>", s)
        s = mask(s, prose=not (config or LOOKS_CONFIG.match(s)))
        s = CIPHER.sub(lambda m: m.group(1) + "<hidden>", s)
        s = URL.sub(lambda m: protect(m.group(0)) if _domain_public(urlsplit(m.group(0)).hostname or "", self.public)
                    else m.group(0), s)
        s = EMAIL.sub(lambda m: protect(m.group(0)) if _domain_public(m.group(1), self.public)
                      else self.ph("email", m.group(0)), s)
        if config or LOOKS_CONFIG.match(s):
            s = re.sub(TEXT_LINES, lambda m: f"{m.group(1)} " + self.ph("text", m.group(2).strip("\"'")), s,
                       flags=re.I)
        s = self._literal_rx().sub(lambda m: self.ph(self.literals[m.group(1).lower()], m.group(1)), s)
        s = MAC.sub(lambda m: self.ph("mac", m.group(0)), s)
        s = MAC_BARE.sub(lambda m: m.group(1) + self.ph("mac", m.group(2)), s)

        def v6(m):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                return m.group(0)
            return self._addr(ip, m.group(2)) or m.group(0)
        s = IPV6.sub(v6, s)

        def v4(m):
            a = m.group(1)
            if a in self.keep or _is_mask(a):
                return m.group(0)
            try:
                ip = ipaddress.IPv4Address(a)
            except ValueError:
                return m.group(0)
            return self._addr(ip, m.group(2)) or m.group(0)
        s = IPV4.sub(v4, s)

        def fqdn(m):
            host, tld = m.group(1), m.group(2).lower()
            if tld in FILE_EXT or _domain_public(host, self.public):
                return m.group(0)
            return self.ph("host", host)
        s = FQDN.sub(fqdn, s)
        s = HASH.sub("<hidden>", s)
        return re.sub("\x00(\\d+)\x00", lambda m: saved[int(m.group(1))], s)

    def walk(self, obj, config=False):
        if isinstance(obj, dict):
            return {self.text(k) if isinstance(k, str) else k: self.walk(v, config or k in CONFIG_KEYS)
                    for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.walk(x, config) for x in obj]
        if isinstance(obj, str):
            return self.text(obj, config)
        return obj

    # ---------- the last check ----------
    def leaks(self, text):
        """The kinds of identifier still in text, with counts. Independent of text(): it looks for
        every learned value and every address or MAC that is not a kept token."""
        found = {}
        for m in self._literal_rx().finditer(text):
            k = self.literals[m.group(1).lower()]
            found[k] = found.get(k, 0) + 1
        for m in IPV4.finditer(text):
            a = m.group(1)
            if a not in self.keep and not _is_mask(a):
                try:
                    ip = ipaddress.IPv4Address(a)
                except ValueError:
                    continue
                if not (ip.is_unspecified or ip.is_loopback):
                    found["address"] = found.get("address", 0) + 1
        for m in IPV6.finditer(text):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if not (ip.is_unspecified or ip.is_loopback):
                found["address"] = found.get("address", 0) + 1
        n = len(MAC.findall(text)) + len(MAC_BARE.findall(text))
        if n:
            found["mac"] = n
        return found



# ---------- the report ----------

def report_keep(rep):
    """Tokens to keep as they are: every software version the report names."""
    keep = set()

    def walk(o, key=None):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("version", "upgrade_to", "upgrade_options", "fixed_releases", "fixed_per_cve") \
                        or k.endswith("_version"):
                    for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else [v]):
                        for y in (x if isinstance(x, list) else [x]):
                            if isinstance(y, str) and re.fullmatch(r"[\w.()-]+", y):
                                keep.add(y)
                walk(v, k)
        elif isinstance(o, list):
            for x in o:
                walk(x, key)
    walk(rep)
    return keep


def report_domains(rep):
    """Hosts of the report's advisory links (public sources)."""
    hosts = set()
    for sec in ("findings", "unconfirmed", "not_affected", "accepted_risk", "findings_unique"):
        for f in rep.get(sec) or []:
            urls = list((f.get("links") or {}).values()) + list(f.get("refs") or [])
            for u in urls:
                if isinstance(u, str) and u.startswith("http"):
                    h = urlsplit(u).hostname
                    if h and not IPV4.fullmatch(h):
                        hosts.add(h.lower())
    return hosts


def load_inventory(repo):
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8")) or {}
    defaults = inv.get("defaults") or {}
    return [defaults] + [{**defaults, **d} for d in inv.get("devices") or []]


def render(rep):
    """The sanitized report as JSON, markdown and HTML (the scan's own renderers)."""
    import report as reportlib
    import vulnscan
    checks = vulnscan.load_checks()
    return (json.dumps(reportlib.ordered(copy.deepcopy(rep)), indent=1, default=str),
            reportlib.markdown(copy.deepcopy(rep), checks), reportlib.html_report(copy.deepcopy(rep), checks))


# ---------- the issue body ----------

CALL_SECTIONS = ("findings", "accepted_risk", "unconfirmed", "not_affected")


def find_calls(rep, cve, device=None):
    out = []
    for sec in CALL_SECTIONS:
        for f in rep.get(sec) or []:
            if str(f.get("id", "")).upper() != cve.upper():
                continue
            for x in f.get("devices") or []:
                if device is None or x.get("device") == device:
                    out.append((sec, f, x))
    return out


def plugin_version():
    try:
        return json.loads(PLUGIN_JSON.read_text(encoding="utf-8")).get("version") or "unknown"
    except (OSError, ValueError):
        return "unknown"


def device_output(repo, dev, proof, san, limit=80):
    """The show output the call's version proof quotes, sanitized, at most limit lines."""
    fname = str((proof or {}).get("version") or "").split(":", 1)[0].strip()
    if not fname or "/" in fname or "\\" in fname or ".." in fname:
        return None, None
    path = Path(repo) / str(dev.get("site", "unassigned")) / str(dev.get("name")) / fname
    if not path.is_file():
        return fname, None
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    body = "\n".join(san.text(x, config=True) for x in lines[:limit])
    if len(lines) > limit:
        body += f"\n... ({len(lines) - limit} more lines)"
    return fname, body.replace("```", "'''")


def md(text):
    """Prose for a GitHub issue: a <placeholder> outside code would be read as an HTML tag and vanish,
    so each one goes in backticks."""
    return re.sub(r"(?<!`)(<[a-z0-9-]+>)(?!`)", lambda m: f"`{m.group(1)}`", text)


def issue(srep, san, call, inv_dev, repo, expected, model, harness):
    """(title, body) for one call, every part sanitized."""
    sec, f, x = call
    sx = san.walk(x)
    sdev = next((d for d in srep.get("devices") or [] if d.get("name") == san.text(x.get("device", ""))), {})
    status = x.get("status") or {"findings": "affected", "not_affected": "not affected"}.get(sec, sec)
    os_name = sdev.get("os") or sdev.get("vendor") or sdev.get("platform") or ""
    version = sdev.get("version") or x.get("version") or "unknown version"
    platform = f"{os_name} {version} ({sdev.get('platform', '')})".replace(" ()", "").strip()
    if sdev.get("model"):
        platform += f" on {sdev['model']}"
    title = f"[network-vuln-scan] {f['id']} called {status} on {os_name} {version}".replace("  ", " ")
    prio = ""
    if sx.get("priority"):
        prio = f" ({sx['priority']}, score {sx.get('score')}: {sx.get('rule', '')})".replace(": )", ")")
    what = [md(f"The scan called **{status}** for **{f['id']}** on {sx.get('device')}{prio}.")]
    if sec == "accepted_risk":
        what.append("It is listed under accepted risk (vuln-exceptions.yaml).")
    what.append("")
    what.append("Expected: " + (md(san.text(expected)) if expected else "(not given)"))

    p = sx.get("proof") or {}
    call_lines = [f"{f['id']}: {san.text(f.get('title') or '')}", f"call: {status} (report section: {sec})"]
    for label, val in (("priority", sx.get("priority") and f"{sx['priority']}, score {sx.get('score')}"),
                       ("rule", sx.get("rule")), ("matched by", sx.get("matched_by")),
                       ("version", p.get("version")), ("version match", p.get("version_match")),
                       ("condition", p.get("condition")), ("basis", p.get("basis")), ("lead", sx.get("lead"))):
        if val:
            call_lines.append(f"{label}: {val}")
    if p.get("lines"):
        call_lines += ["proof lines:"] + [f"  {ln}" for ln in p["lines"]]
    for label, key in (("unknown", "unknown"), ("check commands", "check_commands"),
                       ("fixed releases", "fixed_releases")):
        if sx.get(key):
            call_lines += [f"{label}:"] + [f"  {v}" for v in sx[key]]
    if sx.get("why"):
        call_lines += ["why:"] + [f"  {k}: {v}" for k, v in sx["why"].items()]
    for k, u in san.walk(f.get("links") or {}).items():
        call_lines.append(f"{k}: {u}")
    feats = {n: (sdev.get("features") or {}).get(n) for n in sx.get("features_named") or []}
    feats = {k: v for k, v in feats.items() if v}

    fname, out = device_output(repo, inv_dev, x.get("proof"), san)
    evidence = ["```text", *call_lines, "```"]
    if feats:
        evidence += ["", "Device facts the call used:", "", "```json", json.dumps(feats, indent=1), "```"]
    if out:
        evidence += ["", f"Device output, `{fname}` (sanitized):", "", "```text", out, "```"]
    cache = srep.get("advisory_cache") or {}
    adv = (f"Advisory cache fetched {cache.get('fetched', 'unknown')}, KEV {cache.get('kev_version', 'unknown')}"
           f"{' (offline run)' if cache.get('offline') else ''}; report generated {srep.get('generated', 'unknown')}.")
    body = "\n".join([
        "### Skill", "", "network-vuln-scan", "",
        "### Platform and OS version", "", md(platform), "",
        "### What happened, and what did you expect?", "", *what, "",
        "### Output or error", "", *evidence, "",
        "### network-ops version", "", plugin_version(), "",
        "### Model and harness", "",
        f"Model: {md(san.text(model)) if model else 'not given'}  ",
        f"Harness: {md(san.text(harness)) if harness else 'not given'}", "",
        "### Advisory data", "", adv, "",
        "_Sanitized by network-vuln-scan's export: device and site names, addresses, MACs, serials, other "
        "hostnames, usernames, descriptions and secrets are replaced with placeholders (device-1, "
        "`<private-ipv4-1>`, `<serial-1>`, `<hidden>`); the same value has the same placeholder throughout._", ""])
    return san.text(title), body


# ---------- CLI ----------

def fail(msg, **extra):
    print(json.dumps({"status": "error", "error": msg, **extra}, indent=1))
    return 2


def main():
    ap = argparse.ArgumentParser(description="Sanitize a vuln-scan report for sharing; optionally write a "
                                             "GitHub issue body for one call.")
    ap.add_argument("--report", default=DEFAULT_REPORT, help="the report JSON (default: last-report.json)")
    ap.add_argument("--repo", help="the snapshot repo (default: the one the report names)")
    ap.add_argument("--out", help="output folder (default: <report folder>/export)")
    ap.add_argument("--cve", help="the CVE whose call looks wrong: also write the issue body")
    ap.add_argument("--device", help="the device the call is on (needed when the CVE is on several)")
    ap.add_argument("--expected", help="what the user expected the call to be, and why")
    ap.add_argument("--model", help="the AI model the skill ran with (as the user names it)")
    ap.add_argument("--harness", help="the agent harness the skill ran in (as the user names it)")
    a = ap.parse_args()

    rpath = Path(a.report).expanduser()
    try:
        rep = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return fail(f"cannot read the report {rpath.name}: {type(e).__name__}")
    repo = Path(a.repo or rep.get("repo") or "~/network-snapshots").expanduser()
    if not (repo / "inventory.yaml").is_file():
        return fail("no inventory.yaml in the snapshot repo: pass --repo")
    inv = load_inventory(repo)

    call = None
    if a.cve:
        calls = find_calls(rep, a.cve, a.device)
        if not calls:
            return fail(f"no call for {a.cve}" + (" on that device" if a.device else "") + " in the report")
        if len({c[2].get('device') for c in calls}) > 1:
            return fail(f"{a.cve} has calls on several devices: pass --device")
        call = calls[0]

    san = Sanitizer(keep=report_keep(rep), repo=repo, public=report_domains(rep))
    san.learn_repo(repo, inv[1:])
    srep = san.walk(rep)
    srep["repo"] = "<snapshot repo>"
    try:
        files = dict(zip(("json", "md", "html"), render(srep)))
    except Exception as e:      # a renderer that cannot read a sanitized field: still share the JSON
        files = {"json": json.dumps(srep, indent=1, default=str)}
        print(f"markdown/HTML not rendered ({type(e).__name__})", file=sys.stderr)
    title = None
    if call:
        inv_dev = next((d for d in inv[1:] if d.get("name") == call[2].get("device")), {})
        title, files["issue"] = issue(srep, san, call, inv_dev, repo, a.expected, a.model, a.harness)

    found = {}
    for t in list(files.values()) + ([title] if title else []):
        for k, n in san.leaks(t).items():
            found[k] = found.get(k, 0) + n
    if found:
        return fail("an identifier survived sanitizing: nothing was written. Please report this as a bug "
                    "(without the report).", leaks=found)

    out = Path(a.out).expanduser() if a.out else rpath.parent / "export"
    out.mkdir(parents=True, exist_ok=True)
    stem = rpath.stem
    names = {"json": f"{stem}-sanitized.json", "md": f"{stem}-sanitized.md", "html": f"{stem}-sanitized.html"}
    if call:
        names["issue"] = f"{stem}-issue-{call[1]['id']}.md"
    printed = {"status": "ok"}
    for k, text in files.items():
        (out / names[k]).write_text(text, encoding="utf-8")
        printed[{"json": "report_json", "md": "report_md", "html": "report_html", "issue": "issue_body"}[k]] = \
            str(out / names[k])
    if title:
        printed["issue_title"] = title
    printed["replaced"] = {k: len(v) for k, v in san.maps.items()}
    printed["note"] = ("Read the files before you share them: the export replaces what it can recognize, "
                       "and free text it cannot recognize (a banner, a comment) may still name you.")
    print(json.dumps(printed, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
