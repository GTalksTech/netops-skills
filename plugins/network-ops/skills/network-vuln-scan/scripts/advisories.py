# ============================================================
# Script:       advisories.py
# Purpose:      Build and read the local advisory cache: which CVEs exist for each network
#               OS in use, which versions they affect, whether they are exploited (CISA KEV),
#               how likely exploitation is (FIRST EPSS), and CISA's SSVC answers.
#               fetch() needs the internet; match() works offline from the cache.
# Sources:      CVE.org records (vendor affected versions, CISA Vulnrichment), NVD API 2.0
#               (finding CVE IDs per product), CISA KEV, FIRST EPSS. Vendor sources first where a
#               platform names one (advisory_source in settings/platforms.yaml): Palo Alto's
#               advisory JSON, Fortinet PSIRT CSAF (with the FortiGuard advisory page for the
#               condition and workaround text), HPE Aruba Networking CSAF, SonicWall's
#               PSIRT JSON and Cisco CSAF. For Cisco with the user's free PSIRT key, Cisco's
#               openVuln API comes first (issue #23). CVE.org is the fallback for all of them.
#               settings/sources.yaml lists every source, its URL and what it provides, in the
#               order read; the script takes its URLs from there (issue #60).
# Author:       G Talks Tech
# Notes:        Public data only. Queries name a product (e.g. "FortiOS") or a CVE or advisory ID,
#               never a device or address. One exception, only with the user's Cisco PSIRT key:
#               openVuln is asked which advisories affect each Cisco OS type and software version
#               in use (the version string alone, the question Cisco's Software Checker answers).
#               The key is read through the shared credential lookup (lib/credentials) and never
#               printed, logged or stored.
# ============================================================
import datetime as dt
import html as _html
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from functools import cmp_to_key
from html.parser import HTMLParser
from pathlib import Path

import yaml

import versions

UA = "Mozilla/5.0 (compatible; netops-skills network-vuln-scan)"
SETTINGS = Path(__file__).resolve().parent.parent / "settings"
CVE_ORG = "CVE.org"
# The vendor sources whose reader learned to take the fixed releases from the advisory, and the number
# written on each record it makes. A cached record without it was made by the older reader.
FIXES_READER = 2
FIXES_SOURCES = ("fortinet_csaf", "hpe_aruba_csaf", "sonicwall_psirt")
FALLBACK = "cve_org"    # the sources.yaml entry of a platform with no vendor source


def load_sources():
    """settings/sources.yaml: {advisory_source: {vendor, sources: [{id, name, kind, url, provides}]}},
    each vendor's sources in the order the scan reads them."""
    return yaml.safe_load((SETTINGS / "sources.yaml").read_text(encoding="utf-8")) or {}


SOURCES = load_sources()


def source(entry, sid):
    """One source (settings/sources.yaml) of one entry (an advisory_source name, cve_org or
    common) by its id. A missing one is a broken settings file, said plainly."""
    got = next((s for s in (SOURCES.get(entry) or {}).get("sources") or [] if s.get("id") == sid), None)
    if got is None:
        raise ValueError(f"settings/sources.yaml has no source '{sid}' under '{entry}'")
    return got


def condition_from_cve_org(advisory_sources):
    """Whether the vendor's own CVE record at CVE.org stands in for its condition text when the
    vendor's source gave none: so for every vendor whose sources.yaml fallback lists condition.
    Cisco's and Fortinet's do not (their CVE records carry no condition): the advisory is then
    handed to the model's web fetch. vendor_sources: the advisory_source names asked for a CVE,
    [] for a platform with no vendor source."""
    return all("condition" in source(s, FALLBACK)["provides"] for s in advisory_sources or [FALLBACK])


KEV_URL = source("common", "kev")["url"]
EPSS_URL = source("common", "epss")["url"]
NVD_URL = source("common", "nvd")["url"]
CVE_URL = source("common", "cve_org")["url"]
CVE_RECORD = source("common", "cve_org")["record_url"]
PAN_URL = source("paloalto_json", "json")["url"]
PAN_ADVISORY = source("paloalto_json", "json")["advisory_url"]
PAN_NAME = source("paloalto_json", "json")["name"]
FORTINET_RSS = source("fortinet_csaf", "rss")["url"]
FORTINET_ADVISORY = source("fortinet_csaf", "page")["url"]
# CSAF files are only ever fetched from Fortinet's file store, whatever a page or feed links to.
FORTINET_CSAF = re.compile(re.escape(source("fortinet_csaf", "csaf")["url"]) + r"csaf_[\w.-]+\.json")
FG_IR = re.compile(r"FG-IR-\d{2}-\d{2,}", re.I)
ARUBA_CSAF = source("hpe_aruba_csaf", "csaf")["url"]     # index.txt and YYYY/*.json; no provider-metadata
ARUBA_NAME = source("hpe_aruba_csaf", "csaf")["name"]
ARUBA_INDEX = source("hpe_aruba_csaf", "index")["url"]
SNWL_LIST = source("sonicwall_psirt", "list")["url"]
SNWL_API = source("sonicwall_psirt", "detail")["api_url"]
SNWL_DETAIL = source("sonicwall_psirt", "detail")["url"]
SNWL_ADVISORY = source("sonicwall_psirt", "detail")["advisory_url"]
SNWL_NAME = source("sonicwall_psirt", "detail")["name"]
CP_INDEX = source("checkpoint_advisories", "index")["url"]
CP_ADVISORY = source("checkpoint_advisories", "index")["advisory_url"]
CP_NAME = source("checkpoint_advisories", "index")["name"]
EXPLOITED = re.compile(r"aware of (?:[\w-]+ ){0,8}exploit|actively exploited|exploited in the wild|"
                       r"confirmed that (?:this|these) vulnerabilit(?:y|ies) (?:has|have) been exploited|"
                       r"(?:limited|malicious|active) exploitation|attempts? to exploit .* in the wild", re.I)
NOT_EXPLOITED = re.compile(r"\bnot (?:aware|seen|observed)\b|\bno (?:known|evidence|reports?)\b|\bunaware\b", re.I)


def http_get(url, headers=None, tries=4):
    """The response body, or None for a 404. Retries resets, timeouts and server errors."""
    for n in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if n == tries - 1:
                raise
        except OSError as e:  # resets, timeouts, TLS errors
            if n == tries - 1:
                raise RuntimeError(f"{url.split('?')[0]}: {type(e).__name__}: {e} (after {tries} tries)") from e
        time.sleep(2 ** (n + 1))


def http_json(url, headers=None, tries=4):
    body = http_get(url, headers, tries)
    if body is None:
        return None
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError as e:     # truncated or not JSON
        raise RuntimeError(f"{url.split('?')[0]}: not JSON: {e}") from e


def _nvd_ids(params, key):
    """All CVE IDs (with lastModified and NVD cpeMatch) for one NVD query, paged."""
    out, start = {}, 0
    hdr = {"apiKey": key} if key else {}
    while True:
        q = urllib.parse.urlencode({**params, "resultsPerPage": 2000, "startIndex": start})
        data = http_json(f"{NVD_URL}?{q}", hdr) or {}
        for v in data.get("vulnerabilities", []):
            c = v["cve"]
            matches = [m for cfg in c.get("configurations", []) for n in cfg.get("nodes", [])
                       for m in n.get("cpeMatch", []) if m.get("vulnerable")]
            out[c["id"]] = {"lastModified": c.get("lastModified"), "cpe": matches}
        start += data.get("resultsPerPage", 0)
        time.sleep(0.7 if key else 6.5)  # NVD: 50 or 5 requests per 30 s
        if not data or start >= data.get("totalResults", 0):
            return out


def _cvss(containers):
    for c in containers:
        for m in c.get("metrics", []):
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if k in m:
                    x = m[k]
                    return {"version": x.get("version"), "score": x.get("baseScore"),
                            "vector": x.get("vectorString"), "severity": x.get("baseSeverity")}
    return None


def _squash(text, limit=400):
    return " ".join(str(text).split())[:limit]


def exploited_text(*texts):
    """The vendor's words saying the CVE is exploited, from the start of that sentence, or None.
    A sentence that denies it ("is not aware of any malicious exploitation") does not count."""
    for t in texts:
        for m in EXPLOITED.finditer(t or ""):
            dot = t.rfind(". ", 0, m.start())
            start = max(dot + 2 if dot >= 0 else 0, t.rfind("\n", 0, m.start()) + 1)
            end = min([i for i in (t.find(". ", m.end()), t.find("\n", m.end())) if i >= 0] or [len(t)])
            if not NOT_EXPLOITED.search(t[start:end]):
                return _squash(t[start:], 300)
    return None


def _sig_ids(text):
    """Palo Alto names the IPS threat IDs that cover a CVE in its workarounds text. Kept so
    threat-log events can be tied to the CVE."""
    return sorted({i for m in re.finditer(r"Threat IDs? ((?:\d{4,6}(?:,? (?:and )?)?)+)", text)
                   for i in re.findall(r"\d{4,6}", m.group(1))})


FORTI_SIG = re.compile(r"(?:IPS signature|virtual patch)[^\"\n]{0,80}?\"([A-Za-z][\w-]*(?:\.[\w-]+)+?)\.?\"", re.I)


def sig_names(text):
    """Fortinet names the FortiGuard IPS signature (often a virtual patch) that covers a CVE in its
    workaround or mitigation text: 'Virtual Patch named "HTTP.Chunk.Length.Invalid." is available'.
    The IPS log's attack field carries the same name, so log entries can be tied to the CVE.
    Lower case, without the sentence's trailing dot."""
    return sorted({m.group(1).rstrip(".").lower() for m in FORTI_SIG.finditer(text or "")})


# ---------- vendor sources ----------
# Each returns the vendor's view of one CVE, or None when the vendor has nothing usable for it:
# {source, affected (CVE 5 "affected" blocks), and when the vendor gives them: cvss, severity,
# configurations, workarounds, exploited, title, refs, sig_ids}. trim() lays it over CVE.org's.

def from_paloalto_json(pan):
    """Palo Alto's advisory JSON (a CVE 5 record of its own, security.paloaltonetworks.com/json).
    CVE.org's copy flags fixed hotfixes as affected, and Palo Alto's x_affectedList alone misses
    some releases. Keep Palo Alto's ranges (read per release) plus its list; a version is affected
    if either says so."""
    cna = (pan or {}).get("containers", {}).get("cna", {})
    if not cna.get("affected"):
        return None
    listed = [re.sub(r"^PAN-OS\s+", "", s) for s in cna.get("x_affectedList", []) if s.startswith("PAN-OS")]
    affected = [{"product": b["product"], "versions": b.get("versions", []), "x_per_release": True,
                 "x_affectedList": listed if b.get("product") == "PAN-OS" else []} for b in cna["affected"]]
    sev = None
    for m in cna.get("metrics", []):
        x = m.get("cvssV4_0") or m.get("cvssV3_1") or m.get("cvssV3_0")
        if x and x.get("baseSeverity"):
            sev = {"rating": x["baseSeverity"].capitalize()}
            if x.get("providerUrgency"):
                sev["urgency"] = x["providerUrgency"].capitalize()
            sev["source"] = "Palo Alto Networks"
            break
    work = " ".join(w.get("value", "") for w in cna.get("workarounds", []))
    texts = [d.get("value", "") for d in cna.get("descriptions", [])] + [e.get("value", "") for e in cna.get("exploits", [])]
    return {"source": PAN_NAME, "affected": affected, "cvss": _cvss([cna]), "severity": sev,
            "configurations": " ".join(c.get("value", "") for c in cna.get("configurations", [])),
            "workarounds": work, "sig_ids": _sig_ids(work), "title": cna.get("title"),
            "exploited": exploited_text(*texts),
            "refs": [r["url"] for r in cna.get("references", []) if "url" in r], "record": pan,
            "advisory": paloalto_advisory(pan)}


PAN_EXPOSURE = "Required Configuration for Exposure"     # how Palo Alto's page heads its configurations


def _values(cna, key):
    """The text of one CVE 5 field (descriptions, configurations, workarounds), every entry kept,
    each with its hard-wrapped lines joined (_reflow)."""
    return "\n\n".join(t for x in cna.get(key) or [] for t in [_reflow(x.get("value"))] if t)


def paloalto_advisory(pan):
    """What the run-time path (ADR 0004) reads from Palo Alto's advisory JSON, each field with
    where it came from: the condition (the description and the "Required Configuration for
    Exposure" text, whole), the workaround (whole) and any show command the text gives. None when
    the record has neither description nor configuration."""
    cid = ((pan or {}).get("cveMetadata") or {}).get("cveId")
    return cve5_advisory(pan, f"{PAN_NAME} {cid}", PAN_ADVISORY + str(cid), PAN_EXPOSURE)


def advisory_fields(aid, url, revision, updated, cond, workaround):
    """The advisory record of the run-time path (ADR 0004), the one shape every vendor's adapter
    gives: its condition and workaround ({text, source, url}, or None) and the show commands they
    name. url: the vendor advisory, None when the text is the CVE record's."""
    return {"id": aid, "url": url, "revision": revision or None, "updated": updated or None,
            "condition": cond, "workaround": workaround, "check_commands": text_commands(cond, workaround)}


def text_field(text, source_name, url):
    """One field of the vendor's text, whole, with where it came from; None when empty."""
    return {"text": _advisory_text(text), "source": source_name, "url": url} if text else None


def cve5_advisory(record, src, url, heading, field_url=None):
    """The advisory of a CVE 5 record (Palo Alto's JSON, a CVE.org record): the description, then
    the configurations under heading (the condition), the workarounds, each field whole with the
    fields it came from. None when the record has neither description nor configuration."""
    cna = ((record or {}).get("containers") or {}).get("cna") or {}
    meta = (record or {}).get("cveMetadata") or {}
    desc, conf, work = (_values(cna, k) for k in ("descriptions", "configurations", "workarounds"))
    if not meta.get("cveId") or not (desc or conf):
        return None
    names = [k for k, t in (("descriptions", desc), ("configurations", conf)) if t]
    at = field_url or url
    cond = text_field("\n\n".join(t for t in (desc, f"{heading}\n{conf}" if conf else "") if t),
                      f"{src}, field{'s' if len(names) > 1 else ''} {', '.join(names)}", at)
    updated = str(meta.get("dateUpdated") or "")
    return advisory_fields(meta["cveId"], url, updated, updated[:10],
                           cond, text_field(work, f"{src}, field workarounds", at))


def fortinet_versions(expr):
    """One Fortinet CSAF version expression as a CVE 5 versions[] entry, or None when it cannot
    be read exactly. Fortinet writes '>=7.4.0|<=7.4.2', '7.2.0', '6.4 all versions' (with or
    without a leading space)."""
    e = expr.strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)*)\s+all versions", e, re.I)
    if m:
        return {"version": f"{m.group(1)}.x", "status": "affected"}
    if re.fullmatch(r"\d+(?:\.\d+)+", e):
        return {"version": e, "status": "affected"}
    out = {"version": "0"}
    for part in e.split("|"):
        m = re.fullmatch(r"(>=|<=|<)\s*(\d+(?:\.\d+)+)", part.strip())
        if not m:
            return None
        key = {">=": "version", "<=": "lessThanOrEqual", "<": "lessThan"}[m.group(1)]
        out[key] = m.group(2)
    if len(out) < 2:
        return None
    return {**out, "status": "affected"}


FORTINET_FIX = re.compile(r"(?:^|:\s*)Upgrade to\s+(?:version\s+)?(\d+(?:\.\d+)+)\b", re.I)
FORTINET_UNRELEASED = re.compile(r"\b(?:upcoming|not released)\b", re.I)


def fortinet_fixes(details, product=None):
    """Fixed releases from a Fortinet CSAF vendor_fix remediation's details text: [(train, version)].
    Fortinet writes one line per train: 'FortiOS 7.4: Upgrade to 7.4.3 or above'; 'Migrate to a
    fixed release', 'Not Applicable' and 'Upgrade to upcoming 7.2.14 or above' name no released
    fix. train is the line's release train (or () when none is written)."""
    out, seen = [], set()
    for line in str(details or "").splitlines():
        if FORTINET_UNRELEASED.search(line):
            continue
        head, sep, _ = line.partition(":")
        head = head.strip() if sep else ""
        if product and head and re.match(r"[A-Za-z]", head) \
                and not re.match(rf"{re.escape(product)}(?:\s+v?\d|\s*$)", head, re.I):
            continue
        m = FORTINET_FIX.search(line)
        if not m:
            continue
        ver = m.group(1)
        tail = re.sub(rf"^{re.escape(product)}\s*", "", head, flags=re.I) if product else head
        lt = versions.train(tail) if tail else ()
        if (lt, ver) not in seen:
            seen.add((lt, ver))
            out.append((lt, ver))
    return out


def _fortinet_attach_fixes(entries, fixes):
    """Attach vendor_fix releases as CVE 5 changes[{at, status: unaffected}] on the matching
    affected entry so versions.fix_points() reads them without altering affected bounds."""
    def upper(e):
        return e.get("lessThanOrEqual") or e.get("lessThan") or e["version"]

    for line_train, fix in fixes:
        ft = versions.train(fix)
        cands = [e for e in entries if _entry_train(e) == ft
                 and not str(e.get("version", "")).lower().endswith(".x")
                 and versions.cmp(fix, upper(e)) > 0]
        if not cands and line_train and line_train != ft:
            cands = [e for e in entries if _entry_train(e) == line_train and versions.cmp(fix, upper(e)) > 0]
        if not cands:
            continue
        target = cands[0]
        for c in cands[1:]:
            if versions.cmp(upper(c), upper(target)) > 0:
                target = c
        if target.get("lessThan") and versions.same(target["lessThan"], fix):
            continue
        changes = target.setdefault("changes", [])
        if not any(versions.same(c["at"], fix) for c in changes):
            changes.append({"at": fix, "status": "unaffected"})


def _csaf_products(tree):
    """product_id -> (product name, version expression) from a CSAF product tree."""
    out = {}

    def walk(branches, product=None):
        for b in branches or []:
            if b.get("category") == "product_name" or (b.get("category") == "product" and "branches" in b):
                walk(b.get("branches"), b.get("name"))
            elif b.get("category") in ("product_version_range", "product_version") and "product" in b:
                name = b.get("name", "")
                prod, _, expr = name.partition("/")
                out[b["product"]["product_id"]] = (product or prod, expr if _ else name)
            else:
                walk(b.get("branches"), product)
    walk(tree.get("branches"))
    return out


def from_fortinet_csaf(csaf, cid, product_rx, page=None):
    """Fortinet PSIRT CSAF 2.0 for one advisory (one vulnerability entry per CVE and product).
    Only known_affected product IDs count: Fortinet also lists whole trains ('7.2 all versions')
    under known_not_affected. Released fixes from vendor_fix remediations are attached as CVE 5
    changes on the matching affected entry so versions.fix_points() reads them. Any expression
    that cannot be read exactly means None, so the CVE falls back to CVE.org rather than matching
    on a guess. page: the advisory page's HTML, where Fortinet's condition and workaround text is
    read for the run-time path ("advisory", fortinet_advisory); the CSAF carries the versions only."""
    vulns = [v for v in csaf.get("vulnerabilities", []) if v.get("cve") == cid]
    rx = re.compile(product_rx, re.I)
    prods = _csaf_products(csaf.get("product_tree", {}))
    blocks = {}
    for v in vulns:
        v_blocks = {}
        for pid in (v.get("product_status") or {}).get("known_affected", []):
            if pid not in prods:
                return None
            name, expr = prods[pid]
            entry = fortinet_versions(expr)
            if entry is None:
                return None
            v_blocks.setdefault(name, []).append(entry)
        for r in v.get("remediations") or []:
            if r.get("category") != "vendor_fix":
                continue
            targets = {(prods[p][0] if p in prods else p).lower() for p in r.get("product_ids") or []}
            for name, entries in v_blocks.items():
                if not targets or name.lower() in targets:
                    _fortinet_attach_fixes(entries, fortinet_fixes(r.get("details"), name))
        for name, entries in v_blocks.items():
            blocks.setdefault(name, []).extend(entries)
    if not any(rx.search(p) for p in blocks):
        return None
    aid = (csaf.get("document", {}).get("tracking", {}).get("id") or "").upper()
    mine = next((v for v in vulns if rx.search(v.get("title", "").split(" - ")[0])), vulns[0])
    parts = [p.strip() for p in mine.get("title", "").split(" - ")]
    score = next((s["cvss_v3"] for s in mine.get("scores", []) if "cvss_v3" in s), None)
    rating = parts[1] if len(parts) == 3 else (score or {}).get("baseSeverity")
    texts = [r.get("summary", "") for r in mine.get("references", [])] + \
            [n.get("text", "") for n in mine.get("notes", []) if n.get("category") == "general"]
    work = []
    for t in texts:
        m = re.search(r"workaround", t, re.I)
        if m:   # the workaround paragraph(s), up to a note or heading that follows
            work.append(re.split(r"\n\s*(?:Note:|##)", t[m.start():])[0])
    work += [r.get("details", "") for r in mine.get("remediations", []) if r.get("category") in ("workaround", "mitigation")]
    refs = [r["url"] for r in mine.get("references", []) if FG_IR.search(r.get("url", ""))]
    return {"source": f"Fortinet PSIRT CSAF {aid}",
            "affected": [{"product": p, "versions": vs, "defaultStatus": "unaffected"} for p, vs in blocks.items()],
            "cvss": {"version": score.get("version"), "score": score.get("baseScore"),
                     "vector": score.get("vectorString"), "severity": score.get("baseSeverity")} if score else None,
            "severity": {"rating": rating.capitalize(), "source": f"Fortinet PSIRT {aid}"} if rating else None,
            "workarounds": " ".join(work), "title": csaf.get("document", {}).get("title"),
            "exploited": exploited_text(*texts),
            "advisory": fortinet_advisory(page, aid, csaf) if page else None,
            "refs": refs or [FORTINET_ADVISORY + aid]}


def fortinet_csaf_links(rss_text):
    """FG-IR ID -> CSAF URL from the FortiGuard PSIRT RSS feed (recent advisories only)."""
    out = {}
    for item in ET.fromstring(rss_text).iter("item"):
        link = item.findtext("{https://fortiguard.fortinet.com/rss/ns/csaf}link") or ""
        aid = FG_IR.search(item.findtext("link") or item.findtext("guid") or "")
        if aid and FORTINET_CSAF.fullmatch(link.strip()):
            out[aid.group(0).upper()] = link.strip()
    return out


def fortinet_csaf_url_from_page(html):
    """The CSAF download link on a FortiGuard advisory page (older advisories are not in the RSS)."""
    m = FORTINET_CSAF.search(html)
    return m.group(0) if m else None


# ---------- the FortiGuard advisory page: Fortinet's condition and workaround text (ADR 0004) ----------
# Fortinet's CSAF carries the versions; what the advisory says in words (the summary, which names
# the daemon or feature the flaw is in, and the workaround) is read from the advisory page, whose
# main column (class detail-main) is a row of detail-item blocks: Summary, the version table,
# notes, Acknowledgement, Timeline.
FORTINET_LEFT_OUT = re.compile(r"acknowledge?ments?|timeline|virtual patch", re.I)
FORTINET_WORKAROUND = re.compile(r"[\s*#]*(?:workarounds?|mitigations?)\b", re.I)
FORTINET_MAX_COMMANDS = 8
FGT_CONFIG = re.compile(r"\s*config\s+([a-z][\w-]*(?:\s+[a-z0-9][\w-]*){0,4})\s*$")
FGT_SET = re.compile(r"\s*(?:un)?set\s+([a-z][\w-]*)\b")
FGT_IN_BLOCK = re.compile(r"\s*(?:config|edit|set|unset|append|unselect|select|delete|next|end)\b")
# a command Fortinet gives as such: at a prompt ("# show system admin"), or alone on its line
# when it opens with a FortiOS config tree ("get system status"; "get in touch" is prose)
FGT_COMMAND = re.compile(r"\s*([\w.()-]*\s*[#$]\s+)?((?:show|get)(?:\s+[\w.|\"'^$*\[\]()-]+){1,9})\s*$")
FGT_TREES = {"system", "router", "vpn", "firewall", "user", "log", "hardware", "full-configuration", "webfilter",
             "ips", "antivirus", "application", "switch-controller", "wireless-controller", "web-proxy",
             "certificate", "authentication", "endpoint-control", "dlp", "report", "waf", "voip", "ztna"}
FGT_WRAPPERS = ("vdom", "global")       # 'config vdom / edit root' around an example is not its section


class _FortiPage(HTMLParser):
    """The text of a FortiGuard advisory page's main column, in page order: ("block",) where a
    detail-item block starts, ("heading", text) and ("line", text). A <br> ends a line; a <pre>
    keeps its lines as written (config examples); tables and small print are left out."""
    BREAK = {"p", "pre", "li", "ul", "ol", "div", "blockquote", "section", "h1", "h2", "h3", "h4", "h5", "h6"}
    LEFT_OUT = {"table", "small", "script", "style"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items, self.depth, self.left_out, self.pre, self.kind, self.buf = [], 0, 0, 0, "line", []

    def _flush(self):
        text, self.buf = "".join(self.buf), []
        if self.pre:
            lines = [ln.rstrip() for ln in text.replace("\0", "\n").split("\n")]
        else:
            lines = [" ".join(part.split()) for part in text.split("\0")]
        self.items += [(self.kind, ln) for ln in lines if ln.strip()]

    def handle_starttag(self, tag, attrs):
        classes = (dict(attrs).get("class") or "").split()
        if not self.depth:
            self.depth = int(tag == "div" and "detail-main" in classes)
            return
        if tag in self.LEFT_OUT:
            self.left_out += 1
        if self.left_out:
            return
        if tag == "br":
            self.buf.append("\0")
        elif tag in self.BREAK:
            self._flush()
            self.depth += tag == "div"
            self.pre += tag == "pre"
            self.kind = "heading" if tag[0] == "h" else "line"
            if "detail-item" in classes:
                self.items.append(("block",))

    def handle_endtag(self, tag):
        if not self.depth:
            return
        if tag in self.LEFT_OUT:
            self.left_out = max(0, self.left_out - 1)
        elif tag in self.BREAK and not self.left_out:
            self._flush()
            self.depth -= tag == "div"
            self.pre = max(0, self.pre - (tag == "pre"))
            self.kind = "line"

    def handle_data(self, data):
        if self.depth and not self.left_out:
            self.buf.append(data)


def fortinet_page_sections(page):
    """A FortiGuard advisory page's text as [(title or None, lines, is the workaround)]. A section
    starts at each block and each heading; the workaround starts at a heading or a paragraph that
    opens with the word (Fortinet writes "Workaround : disable SSL VPN" inside the summary too)
    and runs to the end of its block, so a note under it stays with it."""
    parser = _FortiPage()
    parser.feed(page or "")
    parser.close()
    out = []
    for item in parser.items:
        kind, text = item[0], item[-1]
        in_workaround = bool(out) and out[-1][2]
        if kind == "block":
            out.append([None, [], False])
        elif FORTINET_WORKAROUND.match(text) and not in_workaround:
            out.append([text if kind == "heading" else None, [] if kind == "heading" else [text], True])
        elif kind == "heading" and not in_workaround:
            out.append([text, [], False])
        else:
            if not out:
                out.append([None, [], False])
            out[-1][1].append(text)
    return [(title, lines, work) for title, lines, work in out if lines]


def fortinet_check_commands(text):
    """The FortiOS commands that check a device for what a FortiGuard advisory's text names, in
    its order, each once: [(command, the config block it was built from or None)]. Fortinet
    rarely gives a check command (those it gives, at a prompt or alone on a line, are kept as
    written). It gives the config that turns the feature off, so each top-level 'config <path>'
    block in the text becomes 'show <path> | grep -f <setting>' for every setting the block sets,
    or 'show <path>' when it sets none: the device's own lines for what the advisory changes."""
    out, block, depth = [], None, 0

    def close():
        nonlocal block, depth
        if block:
            path, settings = block
            out.extend((f"show {path} | grep -f {s}", f"config {path}") for s in settings)
            if not settings:
                out.append((f"show {path}", f"config {path}"))
        block, depth = None, 0

    for line in str(text or "").split("\n"):
        line = line.replace("*", "")        # Fortinet marks the changed word in bold: **fgfm**
        config = FGT_CONFIG.match(line)
        if depth and not FGT_IN_BLOCK.match(line):
            close()
        if config and not depth and config.group(1) in FGT_WRAPPERS:
            continue
        if config:
            if not depth:
                close()
                block = (" ".join(config.group(1).split()), [])
            depth += 1
        elif depth and line.split() == ["end"]:
            depth -= 1
            if not depth:
                close()
        elif depth == 1 and FGT_SET.match(line):
            setting = FGT_SET.match(line).group(1)
            if setting not in block[1]:
                block[1].append(setting)
        elif not depth and FGT_COMMAND.match(line) and line.rstrip()[-1:] not in ".,:;":
            prompt, command = FGT_COMMAND.match(line).groups()
            if prompt or command.split()[1] in FGT_TREES:
                out.append((" ".join(command.split()), None))
    close()
    return list(dict.fromkeys(out))[:FORTINET_MAX_COMMANDS]


def fortinet_advisory(page, aid, csaf=None):
    """What the run-time path (ADR 0004) reads from one FortiGuard advisory page, each field with
    the place it came from: the condition (the summary and every note Fortinet adds, whole), the
    workaround (whole) and the check commands (fortinet_check_commands). None when the page is
    not this advisory's or has no summary, so a block page or an error page is never read as one."""
    url = FORTINET_ADVISORY + aid
    sections = fortinet_page_sections(page) if aid.upper() in str(page or "").upper() else []
    if not any((title or "").strip().lower() == "summary" for title, _, _ in sections):
        return None
    cond, work, names = [], [], []
    for title, lines, is_workaround in sections:
        name = (title or "").strip(" :")
        if FORTINET_LEFT_OUT.fullmatch(name):
            continue
        if is_workaround:
            work += lines
            continue
        cond += ([title] if name.lower() not in ("", "summary") else []) + lines
        names.append(name or "notes")
    names = list(dict.fromkeys(names))
    source = f"FortiGuard advisory page {aid}"
    fields = {"condition": {"text": _advisory_text("\n".join(cond)), "url": url,
                            "source": f"{source}, section{'s' if len(names) > 1 else ''} {', '.join(names)}"},
              "workaround": {"text": _advisory_text("\n".join(work)), "source": f"{source}, workaround",
                             "url": url} if work else None}
    commands = []
    for key in ("condition", "workaround"):
        for command, built_from in fortinet_check_commands((fields[key] or {}).get("text")):
            if command not in [c["command"] for c in commands]:
                where = fields[key]["source"]
                commands.append({"command": command, "url": url, "built": bool(built_from),
                                 "source": f"{where}: built by the script from its '{built_from}' example"
                                 if built_from else where})
    track = ((csaf or {}).get("document") or {}).get("tracking") or {}
    updated = str(track.get("current_release_date") or "")[:10]
    # Fortinet's CSAF version is always 0: the date of the last change is the revision
    return {"id": aid, "url": url, "revision": updated or None, "updated": updated or None, **fields,
            "check_commands": commands[:FORTINET_MAX_COMMANDS]}


def _ref_id(record, rx):
    """The first advisory ID (rx) among a CVE.org record's references, upper-cased, or None."""
    for r in ((record or {}).get("containers", {}).get("cna", {}).get("references") or []):
        m = rx.search(r.get("url", ""))
        if m:
            return m.group(0).upper()
    return None


def fortinet_advisory_id(record):
    """The FG-IR advisory a CVE.org record points to."""
    return _ref_id(record, FG_IR)


class _Once:
    """fn(key) run once per key for a fetch run, even when several CVE threads ask for the same
    advisory at once. A call that raises is not kept: the next asker tries again."""

    def __init__(self):
        self.lock, self.locks, self.done = threading.Lock(), {}, {}

    def get(self, key, fn):
        with self.lock:
            klock = self.locks.setdefault(key, threading.Lock())
        with klock:
            if key not in self.done:
                self.done[key] = fn(key)
            return self.done[key]


class _Gate:
    """One request at a time to a host that turns away a client asking too fast, with a pause between
    requests. After GIVE_UP failures in a row the host is not asked again this run: more requests only
    keep the refusal going, and the next run asks for what is missing."""
    GIVE_UP = 3

    def __init__(self, name, pause, log):
        self.name, self.pause, self.log = name, pause, log
        self.lock, self.last, self.failures, self.closed = threading.Lock(), None, 0, None

    def ask(self, fn):
        with self.lock:
            if self.closed:
                raise RuntimeError(self.closed)
            if self.last is not None:
                time.sleep(max(0.0, self.last + self.pause - time.monotonic()))
            try:
                got = fn()
                self.failures = 0
                return got
            except (OSError, RuntimeError) as e:
                self.failures += 1
                if self.failures >= self.GIVE_UP:
                    self.closed = f"{self.name} refused {self.failures} requests in a row, not asked again this run"
                    self.log(f"{self.closed} (last: {e}). The next run asks for the rest.")
                raise
            finally:
                self.last = time.monotonic()


class _Fortinet:
    """Finds and caches one CSAF per advisory for a fetch run: RSS first, else the advisory page.
    The advisory page itself (Fortinet's condition and workaround text) is read once per advisory;
    page_errors keeps why a page could not be. FortiGuard started refusing connections about 20
    seconds into a first scan that asked six at a time (2026-12-29), hence the gates."""
    PAUSE = 1.0     # seconds between two FortiGuard requests

    def __init__(self, log=print):
        self.once, self.log, self.page_errors, self.down = _Once(), log, {}, set()
        self.site = _Gate("FortiGuard (fortiguard.fortinet.com)", self.PAUSE, log)
        self.files = _Gate("Fortinet's file store (filestore.fortinet.com)", 0, log)

    def _page(self, aid):
        try:
            body = self.site.ask(lambda: http_get(FORTINET_ADVISORY + aid, tries=2))
        except (OSError, RuntimeError) as e:
            self.page_errors[aid] = str(e)
            self.down.add(aid)      # the advisories whose page could not be reached (a 404 is not one)
            return None
        if body is None:
            self.page_errors[aid] = f"{FORTINET_ADVISORY}{aid}: not found (404)"
        return body.decode("utf-8", "replace") if body else None

    def page(self, aid):
        """The advisory page's HTML, or None (page_errors[aid] says why)."""
        return self.once.get("page " + aid, lambda _: self._page(aid))

    def _links(self, _):
        try:
            body = self.site.ask(lambda: http_get(FORTINET_RSS, tries=2))
            return fortinet_csaf_links(body.decode("utf-8")) if body else {}
        except (OSError, RuntimeError, ET.ParseError) as e:
            self.log(f"Fortinet PSIRT RSS unreadable ({e}); using the advisory pages")
            return {}   # the advisory pages still give each CSAF link

    def _csaf(self, aid):
        url = self.once.get("rss", self._links).get(aid)
        if not url:
            page = self.page(aid)
            if aid in self.down:
                raise RuntimeError(self.page_errors[aid])
            url = fortinet_csaf_url_from_page(page) if page else None
        return self.files.ask(lambda: http_json(url, tries=2)) if url else None

    def csaf(self, aid):
        return self.once.get(aid, self._csaf)


# ---------- HPE Aruba Networking CSAF (AOS-CX, ArubaOS-Switch, ArubaOS 8 and 10) ----------

def aruba_versions(expr):
    """One HPE Aruba CSAF product ID or range as a CVE 5 versions[] entry, or None when it cannot
    be read exactly. HPE writes 'vers:semver/>=10.17.0000|<=10.17.1021', '16.11.0032', and for
    ArubaOS-Switch keeps the hardware trains in the version: '>=KB/WC/YA/YB/YC.16.11.0000|<=
    KB/WC/YA/YB/YC.16.11.0012'. The trains are split off (x_trains, the union of both bounds,
    since HPE's bounds sometimes list different trains); 'A.15.16' names no train, so it is
    every 15.16 train."""
    e = re.sub(r"^vers:semver/", "", str(expr).strip(), flags=re.I)
    out, trains = {}, set()
    for part in e.split("|"):
        m = re.fullmatch(r"(>=|<=|<)?\s*((?:[A-Za-z]{1,3}/)*[A-Za-z]{1,3}\.)?(\d+(?:\.\d+)+)", part.strip())
        if not m:
            return None
        trains |= set(versions.train_prefixes(m.group(2) + "0")) if m.group(2) else set()
        key = {">=": "version", "<=": "lessThanOrEqual", "<": "lessThan", None: "version"}[m.group(1)]
        if key in out:
            return None
        out[key] = m.group(3)
    if "version" not in out:
        out["version"] = "0"
    trains.discard("A")
    if trains:
        out["x_trains"] = sorted(trains)
    return {**out, "status": "affected"}


def _entry_train(entry):
    """The train a versions[] entry is on (its upper bound's, else its start's)."""
    return versions.train(entry.get("lessThanOrEqual") or entry.get("lessThan") or entry["version"])


# "versions that have reached End of Maintenance (EoM) are presumed to be affected" (HPESBNW05134),
# "versions that are End of Maintenance (EoM) are affected by these vulnerabilities" (HPESBNW04987)
HPE_EOM = re.compile(r"End of Maintenance.{0,40}?\bare (?:presumed to be )?affected", re.I | re.S)


def _hpe_note(doc, title):
    return next((n.get("text", "") for n in doc.get("notes", []) if (n.get("title") or "").lower() == title), "")


# HPE Aruba fixed release names: optional product prefix ("AOS-CX 10.10.1170", "AOS-S 16.11.0032",
# "AOS-10.8.0.1"), optional ArubaOS-Switch hardware trains ("KB/WC/YA/YB/YC.16.11.0013",
# "WB.16.10.0024"), then a dotted numeric release (at least major.minor.patch). Rejects ranges,
# wildcards ("AOS-8.13.x"), compound builds ("6.4.4.8-4.2.4.21"), FIPS ("AOS-8.13.3.2-FIPS") and
# restricted-model suffixes ("10.4.0.2_restricted_models").
ARUBA_FIX = re.compile(r"^(?:(?:AOS-CX|AOS-S|AOS)[-\s]+)?"
                       r"((?:[A-Za-z]{1,3}/)*[A-Za-z]{1,3}\.)?(\d+(?:\.\d+){2,})$", re.I)


def _aruba_fixed_products(tree):
    """product_id -> (product name, branch name) for HPE Aruba CSAF fixed-release lookups.
    Unlike _csaf_products, keeps the full branch name (ArubaOS-Switch hardware trains contain
    '/', as in 'KB/WC/YA/YB/YC.16.11.0013') and accepts leaf nodes whose category HPE left as
    'product_name' (HPESBNW04722)."""
    out, seen = {}, set()
    root_branches = (tree or {}).get("branches")
    stack = [(b, None) for b in reversed(root_branches)] if isinstance(root_branches, list) else []
    while stack:
        b, product = stack.pop()
        if not isinstance(b, dict) or id(b) in seen:
            continue
        seen.add(id(b))
        cat, subs = b.get("category"), b.get("branches")
        if "product" in b and not subs:
            if cat in ("product_version", "product_version_range", "product_name"):
                p = b["product"]
                if isinstance(p, dict) and p.get("product_id"):
                    out[p["product_id"]] = (product or p.get("name", ""), b.get("name", ""))
        elif isinstance(subs, list) and subs:
            next_prod = b.get("name") if cat in ("product_name", "product") else product
            stack.extend((sub, next_prod) for sub in reversed(subs))
    return out


def _aruba_fix_release(branch_name, product_id):
    """Parse one HPE Aruba fixed release into (at, version, trains), or None when unreadable or
    unsafe (compound builds, FIPS, restricted models). Falls back to product_id only when the
    branch name is generic ('AOS-8.13.x', 'AOS-10 GW') and carries no concrete release."""
    bn = str(branch_name or "").strip()
    candidates = [bn] if re.search(r"\d+(?:\.\d+){2,}", bn) else [bn, str(product_id or "").strip()]
    for s in candidates:
        m = ARUBA_FIX.fullmatch(s)
        if not m:
            continue
        trains = sorted(set(versions.train_prefixes(m.group(1) + "0")) - {"A"}) if m.group(1) else []
        ver = m.group(2)
        at = f"{'/'.join(trains)}.{ver}" if trains else ver
        return at, ver, trains
    return None


def _aruba_entry_upper(entry):
    return entry.get("lessThanOrEqual") or entry.get("lessThan") or entry["version"]


def _aruba_trains_overlap(fix_trains, entry):
    et = entry.get("x_trains") or []
    return not fix_trains or not et or bool(set(fix_trains) & set(et))


def _aruba_match_entry(entries, ver, trains):
    """The affected entry that fixed release ver (with hardware trains) closes, or None. Matches
    same-train upper bounds first, else a newer train of the same major version."""
    ft = versions.train(ver)
    if len(ft) < 2:
        return None
    cands = [e for e in entries if _aruba_trains_overlap(trains, e)
             and versions.train(_aruba_entry_upper(e)) == ft
             and versions.cmp(ver, _aruba_entry_upper(e)) > 0]
    if not cands:
        same_major = [e for e in entries if versions.train(_aruba_entry_upper(e))[:1] == ft[:1]]
        if same_major and ft > max(versions.train(_aruba_entry_upper(e)) for e in same_major):
            cands = [e for e in same_major if _aruba_trains_overlap(trains, e)
                     and versions.cmp(ver, _aruba_entry_upper(e)) > 0]
    if not cands:
        return None
    target = cands[0]
    for c in cands[1:]:
        if versions.cmp(_aruba_entry_upper(c), _aruba_entry_upper(target)) > 0:
            target = c
    return target


def _aruba_attach_fixes(block, fixes):
    """Attach HPE Aruba product_status.fixed releases as CVE 5 changes[{at, status: 'unaffected'}]
    on the matching affected entry so versions.fix_points() reads them without altering affected
    bounds. Skips any release still affected by block, mismatches in hardware train or major
    version, and entries that already name the same fix."""
    entries = block["versions"]
    for at, ver, trains in fixes:
        if any(versions.status_in_entry(at, e) == "affected" for e in entries) \
                or versions.eom_presumed(at, block):
            continue
        target = _aruba_match_entry(entries, ver, trains)
        if target is None or (target.get("lessThan") and versions.same(target["lessThan"], ver)):
            continue
        changes = target.setdefault("changes", [])
        if not any(c["at"] == at or (versions.same(c["at"], at)
                   and versions.train_prefixes(c["at"]) == versions.train_prefixes(at)) for c in changes):
            changes.append({"at": at, "status": "unaffected"})


def from_aruba_csaf(csaf, cid, product_rx):
    """HPE Aruba Networking CSAF 2.0 for one advisory. Only known_affected product IDs count for
    affected bounds (HPE copies every range of the advisory into each CVE's scores, so those are
    not used). Each CVE's own product_status.fixed releases are attached as CVE 5 changes on the
    matching affected entry so versions.fix_points() reads them. Any affected range that cannot be
    read exactly means None, so the CVE falls back to CVE.org; unreadable optional fixed entries
    are ignored. Where the advisory says End of Maintenance software is presumed affected, an
    unlisted older train is presumed affected too (versions.eom_presumed)."""
    vulns = [v for v in csaf.get("vulnerabilities", []) if v.get("cve") == cid]
    rx = re.compile(product_rx, re.I)
    tree = csaf.get("product_tree") or {}
    prods = _csaf_products(tree)
    fixed_prods = _aruba_fixed_products(tree)
    blocks, fixed_by_prod = {}, {}
    for v in vulns:
        ps = v.get("product_status") or {}
        for pid in ps.get("known_affected") or []:
            if pid not in prods:
                return None
            name, expr = prods[pid]
            entry = aruba_versions(expr)
            if entry is None:
                return None
            blocks.setdefault(name, []).append(entry)
        for pid in ps.get("fixed") or []:
            if pid not in fixed_prods:
                continue
            pname, bname = fixed_prods[pid]
            parsed = _aruba_fix_release(bname, pid)
            if parsed:
                fixed_by_prod.setdefault(pname, []).append(parsed)
    if not any(rx.search(p) for p in blocks):
        return None
    doc = csaf.get("document", {})
    # the advisory ID: tracking.id, which some files leave as "1", else the original advisory link
    aid = next((m.group(0).upper() for t in [doc.get("tracking", {}).get("id") or ""] +
                [r.get("url", "") for r in doc.get("references", [])] for m in [ARUBA_ID.search(t)] if m), "")
    texts = [n.get("text", "") for n in doc.get("notes", [])] + \
            [r.get("details", "") for v in vulns for r in v.get("remediations", [])]
    eom = any(HPE_EOM.search(t) for t in texts)
    affected = []
    for name, vs in blocks.items():
        b = {"product": name, "versions": vs, "defaultStatus": "unaffected"}
        if eom:
            newest = max(_entry_train(x) for x in vs)
            # the trains HPE still maintains for this product: every train the advisory lists for
            # it under any CVE, affected or fixed
            maintained = sorted({_entry_train(e) for v in csaf.get("vulnerabilities", [])
                                 for k in ("known_affected", "fixed") for pid in (v.get("product_status") or {}).get(k, [])
                                 if prods.get(pid, ("",))[0] == name
                                 for e in [aruba_versions(prods[pid][1])] if e and _entry_train(e)})
            b.update({"x_eom_presumed": True, "x_maintained": [list(t) for t in maintained],
                      "x_newest_train": list(newest)})
        _aruba_attach_fixes(b, fixed_by_prod.get(name, []))
        affected.append(b)
    mine = vulns[0]
    score = next((s["cvss_v3"] for s in mine.get("scores", []) if "cvss_v3" in s), None)
    rating = (score or {}).get("baseSeverity") or (doc.get("aggregate_severity") or {}).get("text")
    details = " ".join(n.get("text", "") for n in mine.get("notes", []) if n.get("category") == "description"
                       or (n.get("title") or "").lower() == "details")
    work = [r.get("details", "") for r in mine.get("remediations", []) if r.get("category") in ("workaround", "mitigation")]
    refs = [r["url"] for r in doc.get("references", []) if re.search(aid, r.get("url", ""), re.I)] if aid else []
    return {"source": f"{ARUBA_NAME} {aid}", "affected": affected,
            "advisory": aruba_advisory(csaf, cid, aid, refs[0] if refs else None),
            "cvss": {"version": score.get("version"), "score": score.get("baseScore"),
                     "vector": score.get("vectorString"), "severity": score.get("baseSeverity")} if score else None,
            "severity": {"rating": rating.strip().capitalize(), "source": f"HPE Aruba Networking {aid}"}
            if rating and rating.strip().upper() != "N/A" else None,
            # which devices and releases the advisory covers: the vendor's own condition text
            "configurations": _squash(_hpe_note(doc, "affected products"), 400),
            "workarounds": " ".join(work), "title": mine.get("title", "").strip() or doc.get("title"),
            "exploited": exploited_text(details, _hpe_note(doc, "exploitation and public discussion")),
            "refs": refs}


ARUBA_ID = re.compile(r"ARUBA-PSA-\d{4}-\d{3,4}|HPESB[A-Z]{2}\d{5}", re.I)
ARUBA_CONDITION = ("affected products", "unaffected products")     # the advisory's notes read with the details


def aruba_advisory(csaf, cid, aid, url):
    """What the run-time path (ADR 0004) reads from one HPE Aruba Networking CSAF for one CVE, each
    field with where it came from: the condition (the CVE's Details, then the advisory's Affected
    and Unaffected Products notes, whole), the workaround (the CVE's workaround and mitigation
    remediations, whole) and any show command the text gives. HPE hard-wraps its text: a line
    break inside a sentence is joined (_reflow). None when the CSAF has no text for the CVE."""
    doc = csaf.get("document") or {}
    vulns = [v for v in csaf.get("vulnerabilities") or [] if v.get("cve") == cid]
    details = [_reflow(n.get("text")) for v in vulns for n in v.get("notes") or []
               if n.get("category") == "description" or (n.get("title") or "").lower() == "details"]
    parts, names = [], []
    if any(details):
        parts.append("\n".join(dict.fromkeys(d for d in details if d)))
        names.append(f"{cid} Details")
    for title in ARUBA_CONDITION:
        note = next((n for n in doc.get("notes") or [] if (n.get("title") or "").lower() == title), None)
        text = _reflow((note or {}).get("text"))
        if text:
            parts.append(f"{note['title']}\n{text}")
            names.append(note["title"])
    if not parts:
        return None
    src = f"{ARUBA_NAME} {aid or cid}"
    work = list(dict.fromkeys(t for v in vulns for r in v.get("remediations") or []
                              if r.get("category") in ("workaround", "mitigation")
                              for t in [_reflow(r.get("details"))] if t))
    track = doc.get("tracking") or {}
    updated = str(track.get("current_release_date") or "")[:10]
    return advisory_fields(aid or cid, url, f"{track.get('version') or ''} {updated}".strip(), updated,
                           text_field("\n\n".join(parts), f"{src}, {', '.join(names)}", url),
                           text_field("\n\n".join(work), f"{src}, {cid} workaround", url))


def aruba_advisory_id(record):
    """The HPE Aruba advisory (ARUBA-PSA-2023-013, HPESBNW05134) a CVE.org record points to."""
    return _ref_id(record, ARUBA_ID)


def aruba_csaf_path(index_text, aid):
    """The CSAF file for an advisory, from HPE's index.txt: ARUBA-PSA-2023-013 is
    2023/hpe_aruba_networking_-_2023-013.json, HPESBNW05134 is 2026/hpe_networking_-_hpesbnw05134.json.
    Only plain YYYY/name.json paths are taken."""
    aid = aid.lower()
    m = re.fullmatch(r"aruba-psa-(\d{4})-0*(\d{3})", aid)
    want = f"_-_{m.group(1)}-{m.group(2)}.json" if m else f"_-_{aid}.json"
    for line in index_text.splitlines():
        p = line.strip()
        if re.fullmatch(r"\d{4}/[\w.-]+\.json", p) and p.lower().endswith(want):
            return p
    return None


class _Aruba:
    """Finds and caches one CSAF per advisory for a fetch run, through HPE's index.txt."""

    def __init__(self, log=print):
        self.once, self.log = _Once(), log

    def _index(self, _):
        try:
            body = http_get(ARUBA_INDEX)
            return body.decode("utf-8", "replace") if body else ""
        except (OSError, RuntimeError) as e:
            self.log(f"HPE Aruba CSAF index.txt unreadable ({e}); HPE CVEs use CVE.org this run")
            return e    # kept, so the index is tried once a run, and every HPE CVE is retried next fetch

    def _csaf(self, aid):
        index = self.once.get("index.txt", self._index)
        if isinstance(index, Exception):
            raise RuntimeError(f"HPE Aruba CSAF index.txt: {index}")
        path = aruba_csaf_path(index, aid)
        return http_json(ARUBA_CSAF + path) if path else None

    def csaf(self, aid):
        return self.once.get(aid, self._csaf)


# ---------- SonicWall PSIRT (SonicOS) ----------

SNWL_ID = re.compile(r"SNWLID-\d{4}-\d{4}", re.I)
SNWL_VER = r"\d+(?:\.\d+){2,3}-\d+[a-z]?"
SNWL_FIX_VER = re.compile(
    r"\b(?:\d+(?:\.\d+){2,3}-\s*\d+[a-z]?(?:-\d+-\d+)?|\d+(?:\.\d+){3}\.\d+[a-z]"
    r"|\d+\.\d+\.\d+\.v[-_]\d+[a-z]?[-_]RC\d+)\b",
    re.I,
)
SNWL_OTHER_PRODUCT = re.compile(
    r"\b(?:sma\s*1000?|sra|switch|sws\d|sonicwave|capture|email\s+security|"
    r"netextender|connect\s+tunnel|mobile\s+connect|global\s+vpn|nsm|gms|analytics)\b",
    re.I,
)
SNWL_SONICOS_PLATFORM = re.compile(r"\b(?:sonicos|gen\s*[5678]|firewall|tz\s*(?:\d|series)|ns[avsp]\b|soho)\b", re.I)
SNWL_BEFORE_NONFIX = re.compile(r"\b(?:higher|greater|newer|older|earlier)\s+than(?:\s+\w+){0,4}\s*$", re.I)
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _text(html_text):
    t = re.sub(r"<br\s*/?>|</p>|</li>|</td>|</th>", " \n", html_text or "", flags=re.I)
    return re.sub(r"[ \t\r\f\v]+", " ", _html.unescape(re.sub(r"<[^>]+>", " ", t))).strip()


def sonicwall_versions(cell):
    """Version entries from one cell of a SonicWall 'affected products' table, or None when the
    cell names a version the scan cannot read. SonicWall writes '7.0.1-5035 and older versions',
    '7.1.x (7.1.1-7058 and older versions of 7.1.x only)', 'TZ80 Version 8.0.0-8035', and
    '7.3.0-7012 and older versions (7.0.1 branch is not affected)'. 'X and older' runs from the
    start of X's major version (Gen7 is 7.x), or from the train the cell names ('7.1.x ... only')."""
    out = []
    for m in re.finditer(rf"({SNWL_VER})(\s+and\s+(?:older|earlier|below|lower|prior))?", cell, re.I):
        v = m.group(1)
        if not m.group(2):
            out.append({"version": v, "status": "affected"})
            continue
        only = re.search(r"(\d+\.\d+)\.x\b[^.]*\bonly\b", cell[m.start():m.start() + 80] + cell[max(0, m.start() - 40):m.start()])
        start = only.group(1) if only and versions.train(only.group(1) + ".0") == versions.train(v) else \
            str(versions.tokens(v)[0])
        entry = {"version": start, "lessThanOrEqual": v, "status": "affected"}
        skip = re.findall(r"(\d+\.\d+\.\d+) branch(?:es)? (?:is|are) not affected", cell, re.I)
        if skip:
            entry["changes"] = [c for b in skip for c in (
                {"at": b, "status": "unaffected"},
                {"at": ".".join(map(str, versions.tokens(b)[:2] + (versions.tokens(b)[2] + 1,))), "status": "affected"})]
        out.append(entry)
    if not out and re.search(r"\d+\.\d+\.\d+", cell):
        return None     # a version the scan cannot read
    return out


def _sonicwall_rows(html_text):
    rows = []
    for r in re.findall(r"<tr\b.*?</tr>", html_text or "", re.S | re.I):
        rows.append([_text(c) for c in re.findall(r"<t[dh]\b.*?</t[dh]>", r, re.S | re.I)])
    return rows


def _sonicwall_fixed_releases(fixed_html, cid):
    """Candidate (release, model_specific) pairs from a SonicWall advisory's fixed_software field."""
    if not isinstance(fixed_html, str) or not fixed_html.strip():
        return []
    rows, cells_list = _sonicwall_rows(fixed_html), []
    if rows:
        section, scope = "", None
        for cells in rows:
            if not cells:
                continue
            named = CVE_ID.findall(cells[0])
            if named:
                scope, cells = {c.upper() for c in named}, cells[1:]
            if not cells or not re.search(r"\d+\.\d+\.\d+", cells[-1]):
                if len(cells) >= 2 and re.search(r"\bfixed\b|\bversion", cells[-1], re.I):
                    section = "" if re.search(r"\b(?:platform|product)s?\b", cells[0], re.I) else cells[0]
                continue
            if scope is not None and cid.upper() not in scope:
                continue
            cells_list.append((f"{section} " + " ".join(cells[:-1]), cells[-1]))
    else:
        cells_list.append(("", _text(fixed_html)))
    out = []
    for plat, cell in cells_list:
        if (SNWL_OTHER_PRODUCT.search(plat) and not SNWL_SONICOS_PLATFORM.search(plat)) \
                or re.search(r"\bnot reproducible\b", cell, re.I):
            continue
        ms = list(SNWL_FIX_VER.finditer(cell))
        for i, m in enumerate(ms):
            if SNWL_BEFORE_NONFIX.search(cell[:m.start()]):
                continue
            ver = re.sub(r"-\s+", "-", m.group(0))
            tail = cell[m.end() : ms[i + 1].start() if i + 1 < len(ms) else len(cell)]
            out.append((ver, bool(re.search(r"\(\s*for\b", tail, re.I))))
    return out


def _entry_bound(entry):
    return entry.get("lessThanOrEqual") or entry.get("lessThan") or entry.get("version", "")


def _covers_train(entry, target_train):
    et = versions.train(_entry_bound(entry))
    if len(et) != 2:
        return False
    if entry.get("lessThanOrEqual") or entry.get("lessThan"):
        st = versions.train(entry.get("version", ""))
        start_t = (st[0], 0) if len(st) == 1 else st
        return len(start_t) == 2 and start_t[0] == et[0] == target_train[0] and start_t <= target_train <= et
    return et == target_train


def _attach_sonicwall_fixes(entries, fixed_html, cid):
    """Attach SonicWall fixed_software releases as CVE 5 changes[{at, status: 'unaffected'}] on
    matching affected entries without altering any affected bound."""
    cands = _sonicwall_fixed_releases(fixed_html, cid)
    if not cands:
        return entries
    out = [{**e, **({"changes": list(e["changes"])} if "changes" in e else {})} for e in entries]
    by_ver = {}
    for v, ms in cands:
        by_ver[v] = by_ver.get(v, True) and ms
    per_train = {}
    for v, ms in by_ver.items():
        t = versions.train(v)
        if len(t) == 2 and not any(versions.status_in_entry(v, e) == "affected" for e in out):
            per_train.setdefault(t, []).append((v, ms))
    by_train = {}
    for idx, e in enumerate(out):
        et = versions.train(_entry_bound(e))
        if len(et) == 2 and (et not in by_train or versions.cmp(_entry_bound(e), _entry_bound(out[by_train[et]])) > 0):
            by_train[et] = idx
    cmp_key = cmp_to_key(versions.cmp)
    for t, items in per_train.items():
        if len(items) > 1:
            newest = max((v for v, _ in items), key=cmp_key)
            items = [(v, ms) for v, ms in items if not (ms and versions.cmp(v, newest) < 0)]
        target_idx = by_train.get(t)
        if target_idx is None and not any(_covers_train(e, t) for e in out):
            below = [tr for tr in by_train if tr[0] == t[0] and tr < t]
            if below:
                target_idx = by_train[max(below)]
        if target_idx is None:
            continue
        target = out[target_idx]
        bound = _entry_bound(target)
        for v, _ in items:
            if versions.cmp(v, bound) > 0:
                changes = target.setdefault("changes", [])
                if not any(c.get("at") == v and c.get("status") == "unaffected" for c in changes):
                    changes.append({"at": v, "status": "unaffected"})
    return out


def _sonicwall_cve_section(summary, cid):
    """The part of a multi-CVE advisory summary about one CVE ('2) CVE-2024-53704 - ...')."""
    parts = re.split(r"(?:^|\s)\d+\)\s+(?=CVE-)", summary)
    return next((p for p in parts if p.upper().startswith(cid.upper())), None)


def _cvss_rating(score):
    """The CVSS v3 qualitative rating of a base score."""
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else \
        "LOW" if score > 0 else "NONE"


def from_sonicwall(detail, cid):
    """SonicWall PSIRT advisory detail (psirtapi.global.sonicwall.com vulndetail) for one CVE.
    The affected-products table gives the versions; where it has a vulnerability column, a row
    counts only for the CVEs it names (the CVE cell spans the rows below it). Any version the scan
    cannot read means None, so the CVE falls back to CVE.org."""
    if not detail or cid.upper() not in {c.upper() for c in CVE_ID.findall(detail.get("cve") or "")}:
        return None
    entries, scope = [], None
    for cells in _sonicwall_rows(detail.get("affected_products")):
        if not cells or not re.search(r"\d+\.\d+\.\d+", " ".join(cells)):
            continue        # the header row
        named = CVE_ID.findall(cells[0])
        if named:
            scope, cells = {c.upper() for c in named}, cells[1:]
        if scope is not None and cid.upper() not in scope:
            continue
        for cell in cells:
            got = sonicwall_versions(cell)
            if got is None:
                return None
            entries += got
    entries = [e for i, e in enumerate(entries) if e not in entries[:i]]    # Gen7 hardware and NSv rows repeat
    if not entries:
        return None
    entries = _attach_sonicwall_fixes(entries, detail.get("fixed_software"), cid)
    aid = (detail.get("advisory_id") or "").upper()
    summary = _text(detail.get("summary"))
    mine = _sonicwall_cve_section(summary, cid) if len(CVE_ID.findall(detail.get("cve") or "")) > 1 else summary
    score = re.search(r"CVSS Score:\s*(\d+(?:\.\d+)?)", mine or "")
    vector = re.search(r"CVSS Vector:\s*(CVSS:[\w.:/]+)", mine or "")
    if score:
        cvss = {"score": float(score.group(1)), "vector": vector.group(1) if vector else None}
    elif detail.get("cvss"):
        cvss = {"score": float(detail["cvss"]), "vector": detail.get("cvss_vector")}
    else:
        cvss = None
    if cvss:
        m = re.match(r"CVSS:(\d\.\d)", cvss["vector"] or "")
        cvss["version"] = m.group(1) if m else None
        cvss["severity"] = _cvss_rating(cvss["score"])
    # SonicWall's own impact word is per advisory; a multi-CVE advisory scores each CVE in its
    # summary, so that CVE's rating is read off SonicWall's own score (CVSS qualitative scale)
    impact = (detail.get("impact") or "").replace("_", " ")
    rating = cvss["severity"].capitalize() if score and cvss else impact.capitalize() if impact and impact != "not defined" else None
    return {"source": f"{SNWL_NAME} {aid}",
            "affected": [{"product": "SonicOS", "versions": entries, "defaultStatus": "unaffected"}],
            "cvss": cvss, "severity": {"rating": rating, "source": f"{SNWL_NAME} {aid}"} if rating else None,
            "configurations": _squash(" ".join(s for s in re.split(r"(?<=\.)\s+", mine or summary)
                                               if re.search(r"\bonly\b|\bif (?:enabled|in use)\b", s, re.I)), 400),
            "workarounds": _text(detail.get("workaround")),
            # a multi-CVE advisory's title covers them all: CVE.org's own title is kept instead
            "title": detail.get("title") if mine is summary else None,
            "exploited": exploited_text(mine or summary),
            "refs": [SNWL_ADVISORY + aid],
            "advisory": sonicwall_advisory(detail, aid)}


def _html_lines(html_text):
    """An HTML fragment as text, one paragraph, list item or table row per line: the line breaks
    of the source (SonicWall writes \\r\\n inside sentences) are spaces, the page's own block tags
    are the line ends."""
    t = re.sub(r"\s+", " ", html_text or "")
    t = re.sub(r"<br\s*/?>|</?(?:p|li|ul|ol|div|tr|table|tbody|h\d|blockquote)\b[^>]*>", "\n", t, flags=re.I)
    t = re.sub(r"</t[dh]>", " ", t, flags=re.I)
    t = _html.unescape(re.sub(r"<[^>]+>", "", t))
    return "\n".join(ln for ln in (" ".join(x.split()) for x in t.split("\n")) if ln)


def sonicwall_advisory(detail, aid):
    """What the run-time path (ADR 0004) reads from one SonicWall PSIRT advisory detail, each field
    with where it came from: the condition (the whole summary; an advisory that covers several CVEs
    numbers a part for each, and the model reads its CVE's part) and the workaround, both whole,
    and any show command the text gives. None when the summary is empty."""
    text = _html_lines(detail.get("summary"))
    if not text:
        return None
    url, src = SNWL_ADVISORY + aid, f"{SNWL_NAME} {aid}"
    many = len(CVE_ID.findall(detail.get("cve") or "")) > 1
    updated = str(detail.get("last_updated_when") or detail.get("updated_when") or "")
    return advisory_fields(aid, url, updated, updated[:10],
                           text_field(text, f"{src}, summary" + (" (one numbered part per CVE)" if many else ""), url),
                           text_field(_html_lines(detail.get("workaround")), f"{src}, workaround", url))


def sonicwall_advisory_ids(summary_list):
    """CVE -> SNWLID from SonicWall's advisory list (vulnsummary)."""
    out = {}
    for a in summary_list or []:
        for c in CVE_ID.findall(a.get("cve") or ""):
            if SNWL_ID.fullmatch(a.get("advisory_id") or ""):
                out.setdefault(c.upper(), a["advisory_id"].upper())
    return out


def sonicwall_advisory_id(record):
    """The SNWLID a CVE.org record points to."""
    return _ref_id(record, SNWL_ID)


class _SonicWall:
    """The advisory list (CVE -> SNWLID) once per fetch run, then one detail per advisory."""

    def __init__(self, log=print):
        self.once, self.log = _Once(), log

    def _ids(self, _):
        try:
            return sonicwall_advisory_ids(http_json(SNWL_LIST))
        except (OSError, RuntimeError, ValueError) as e:
            self.log(f"SonicWall PSIRT advisory list unreadable ({e}); using CVE.org references")
            return {}   # CVE.org's reference still names the advisory

    def detail(self, cid, rec):
        aid = self.once.get("list", self._ids).get(cid.upper()) or sonicwall_advisory_id(rec)
        return self.once.get(aid, lambda a: http_json(SNWL_DETAIL + a)) if aid else None


# ---------- Check Point Security Advisories (Gaia) ----------
# Public advisory index (getAllActive) returns every active advisory with skId, cveId, summary,
# url, cvss, cpSeverity, attackVector, published, updated and products[{name, version, affected}].
CP_GAIA_REL = re.compile(r"^(R\d+(?:\.\d+)?)(?:\s*\(EOS\))?$", re.I)
CP_SKIP_VER = re.compile(r"^(?:R\d+\.\d+\.x|E\d+|Hardware|Cloud)$", re.I)
CP_OTHER_LE = re.compile(r"^All releases from\s+(R\d+(?:\.\d+)?)\s+and\s+(?:below|lower|older|earlier)$", re.I)
CP_PRIOR_TAKE = re.compile(r"^(?:prior\s+to|below|before)\s+(?:(?:jhf|jumbo\s+hotfix)\s+)?take\s+(\d+)$", re.I)
CP_LE_TAKE = re.compile(r"^(?:(?:jhf|jumbo\s+hotfix)\s+)?take\s+(\d+)\s+(?:and|or)\s+(?:below|lowe?r?|older|earlier)$", re.I)
CP_NO_JUMBO = re.compile(r"^no\s+(?:jumbo(?:\s+hotfix)?|jhf)$", re.I)


def checkpoint_versions(version_str, affected_str):
    """CVE 5 versions[] entries from one Check Point index product row, [] when explicitly
    unaffected ('None') or non-Gaia (Spark .x, Endpoint E8x, Hardware, Cloud), or None when a Gaia
    row cannot be read cleanly ('Details in SK', ambiguous bare take numbers) so the CVE falls back
    to CVE.org."""
    ver = str(version_str or "").strip()
    aff = str(affected_str or "").strip()
    if not aff or aff.lower() == "none" or CP_SKIP_VER.match(ver):
        return []
    if ver.lower() == "other":
        m = CP_OTHER_LE.match(aff)
        if m:
            rel = "R" + m.group(1)[1:]
            return [{"version": "0", "lessThanOrEqual": f"{rel} Take *", "status": "affected"}]
        return None
    rm = CP_GAIA_REL.match(ver)
    if not rm:
        return None
    rel = "R" + rm.group(1)[1:]
    if aff.lower() == "all":
        return [{"version": rel, "lessThanOrEqual": f"{rel} Take *", "status": "affected"}]
    m = CP_PRIOR_TAKE.match(aff)
    if m:
        return [{"version": rel, "lessThan": f"{rel} Take {int(m.group(1))}", "status": "affected"}]
    m = CP_LE_TAKE.match(aff)
    if m:
        return [{"version": rel, "lessThanOrEqual": f"{rel} Take {int(m.group(1))}", "status": "affected"}]
    if CP_NO_JUMBO.match(aff):
        return [{"version": rel, "lessThanOrEqual": f"{rel} Take 0", "status": "affected"}]
    return None


def _checkpoint_cvss(item):
    raw_score = item.get("cvss")
    if raw_score in (None, ""):
        return None
    try:
        score = float(raw_score)
    except (TypeError, ValueError):
        return None
    vec = str(item.get("attackVector") or "").strip() or None
    ver = None
    if vec:
        m = re.match(r"^CVSS:(\d\.\d)/", vec)
        if m:
            ver = m.group(1)
        elif vec.startswith("AV:"):
            ver = "4.0" if ("/VC:" in vec or "/AT:" in vec) else "3.1"
            vec = f"CVSS:{ver}/{vec}"
    return {"version": ver, "score": score, "vector": vec, "severity": _cvss_rating(score)}


def checkpoint_advisory(item, aid, url):
    """What the run-time path (ADR 0004) reads from one Check Point Security Advisories index
    entry: the summary as condition text (with sk URL and revision timestamp). Workaround and
    sk-article check commands are not in the index JSON."""
    summary = _advisory_text(item.get("summary"))
    if not summary:
        return None
    src = f"{CP_NAME} {aid}" if aid else CP_NAME
    ts = item.get("updated") or item.get("published")
    updated = dt.datetime.fromtimestamp(ts / 1000, dt.timezone.utc).strftime("%Y-%m-%d") \
        if isinstance(ts, (int, float)) and ts > 0 else ""
    revision = str(int(ts)) if isinstance(ts, (int, float)) and ts > 0 else ""
    return advisory_fields(aid or str(item.get("cveId") or ""), url, revision, updated,
                           text_field(summary, f"{src}, summary", url), None)


def from_checkpoint(item, cid, product_rx, ignore_unreadable=False):
    """Check Point Security Advisories index entry (getAllActive) for one CVE and product regex.
    'Prior to JHF Take N' / 'Below take N' sets lessThan '<rel> Take N' (giving the fixed take).
    'Take N and below' / 'Take N or below' sets lessThanOrEqual without inventing Take N+1.
    An unreadable Gaia row ('Details in SK', ambiguous bare number) returns None so the CVE falls
    back to CVE.org. A matching product whose rows are all 'None' returns unaffected."""
    if not isinstance(item, dict) or cid.upper() not in {c.upper() for c in CVE_ID.findall(str(item.get("cveId") or ""))}:
        return None
    rx = re.compile(product_rx, re.I)
    blocks, seen = {}, set()
    for p in item.get("products") or []:
        name = str(p.get("name") or "").strip()
        if not name or not rx.search(name):
            continue
        seen.add(name)
        got = checkpoint_versions(p.get("version"), p.get("affected"))
        if got is None:
            if ignore_unreadable:       # the sk article supplies the ranges instead
                continue
            return None
        dest = blocks.setdefault(name, [])
        for e in got:
            if e not in dest:
                dest.append(e)
    if not seen:
        return None
    aid = str(item.get("skId") or "").strip()
    url = str(item.get("url") or "").strip() or (CP_ADVISORY + aid if aid else None)
    raw_sev = str(item.get("cpSeverity") or "").strip()
    rating = "Informational" if raw_sev.lower() == "information" else raw_sev.capitalize() if raw_sev else None
    src = f"{CP_NAME} {aid}" if aid else CP_NAME
    return {"source": src,
            "affected": [{"product": name, "versions": blocks.get(name, []), "defaultStatus": "unaffected"}
                         for name in sorted(seen)],
            "cvss": _checkpoint_cvss(item),
            "severity": {"rating": rating, "source": src} if rating else None,
            "configurations": "", "workarounds": "",
            "title": None,
            "exploited": exploited_text(item.get("summary")),
            "refs": [url] if url else [],
            "advisory": checkpoint_advisory(item, aid, url)}


def checkpoint_advisory_map(items):
    """CVE -> index entry from Check Point's getAllActive list."""
    out = {}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        for c in CVE_ID.findall(str(item.get("cveId") or "")):
            out.setdefault(c.upper(), item)
    return out


def _checkpoint_gateway_rows(item, product_rx):
    """True when the index entry has a row for this platform's product."""
    rx = re.compile(product_rx, re.I)
    return any(rx.search(str(p.get("name") or "")) for p in (item or {}).get("products") or [])


# sk articles (SecureKnowledge) carry the workaround / solution text, the check commands and the
# fixed Jumbo Hotfix takes ("Jumbo Hotfix Accumulator for R82 starting from Take 126"). The page is a
# Next.js document whose <script id="__NEXT_DATA__"> holds the article fields.
SK_NEXT = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)
SK_NAMED = re.compile(r"(?<![\w.])(R\d+(?:\.\d+)?)(?:\s+Kernel [\d.]+)?\s+(?:with\s+)?Jumbo Hotfix Accumulator\s+Take\s+\d+", re.I)
SK_TABLE = re.compile(r"(?:fix is included in these|integrated into) Jumbo Hotfix Accumulators", re.I)
SK_FIXED = re.compile(r"Jumbo Hotfix Accumulator for\s+(R\d+(?:\.\d+)?)\s+starting from\s+Take\s+(\d+)", re.I)


def _sk_text(value):
    """Plain text of an sk field (HTML, or a list of HTML parts)."""
    if isinstance(value, list):
        value = "\n".join(str(x) for x in value)
    text = str(value or "")
    text = re.sub(r"(?i)<br\s*/?>|</(?:p|li|h\d|tr|div|ul|ol|table)>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = _html.unescape(text).replace("\xa0", " ")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.split("\n")]
    return "\n".join(ln for ln in lines if ln)


def parse_checkpoint_sk(page):
    """Fields of one saved or fetched sk article page: id, title, last modified, symptoms, solution,
    and fixed Jumbo Hotfix takes per Gaia release. None when the page is not an sk article
    (for example the maintenance page support.checkpoint.com served on 2026-12-29)."""
    if isinstance(page, bytes):
        if page[:2] == b"\x1f\x8b":
            import gzip
            page = gzip.decompress(page)
        page = page.decode("utf-8", "replace")
    m = SK_NEXT.search(page or "")
    if not m:
        return None
    try:
        data = ((json.loads(m.group(1)).get("props") or {}).get("pageProps") or {}).get("data") or {}
    except ValueError:
        return None
    if not isinstance(data, dict) or not data.get("id"):
        return None
    solution = _sk_text(data.get("solution"))
    fixed = {}
    for rel, take in SK_FIXED.findall(solution):    # several fixes in one article: the last take has them all
        rel = "R" + rel[1:]
        fixed[rel] = max(int(take), fixed.get(rel, 0))
    # Older articles list the fixes as a table: "The fix is included in these Jumbo Hotfix
    # Accumulators" (or "integrated into"), then "R81.20 Jumbo Hotfix Accumulator" (or "R81") / "Take 65" pairs.
    lines = solution.split("\n")
    for n, ln in enumerate(lines):
        if not SK_TABLE.search(ln):
            continue
        rel = None
        for nxt in lines[n + 1:n + 30]:
            m2 = re.fullmatch(r"(R\d+(?:\.\d+)?)(?: \d\.\d+)?(?: Jumbo Hotfix Accumulator)?", nxt, re.I)
            m3 = re.fullmatch(r"Take\s+(\d+)", nxt, re.I)
            if m2:
                rel = "R" + m2.group(1)[1:]
            elif m3 and rel:
                fixed.setdefault(rel, int(m3.group(1)))
                rel = None
            elif rel is None and not re.fullmatch(r"Take\s*#|(?:Check Point )?Version|Jumbo Hotfix Take", nxt, re.I):
                break
    return {"id": str(data.get("id")), "title": data.get("title"), "updated": data.get("lastModified") or "",
            "symptoms": _sk_text(data.get("symptoms")), "solution": solution, "fixed_takes": fixed,
            "hotfix_releases": sorted({"R" + r[1:] for r in SK_NAMED.findall(solution)} - set(fixed))}


def rx_matches(product_rx, row):
    return bool(re.search(product_rx, str(row.get("name") or "").strip(), re.I))


def checkpoint_listed(item, affected, product_rx):
    """The Gaia releases an index entry, with what its article added (affected), says something about.
    Check Point often leaves end-of-support releases out without saying they are not affected."""
    names = [str(p.get("version") or "").strip() for p in item.get("products") or [] if rx_matches(product_rx, p)]
    names += [e["version"] for b in affected for e in b["versions"]]
    return sorted({"R" + m.group(1)[1:] for m in map(CP_GAIA_REL.match, names) if m}, key=versions._key)


def checkpoint_from_sk(sk, item, product_rx):
    """CVE 5 affected entries from the fixed Jumbo Hotfix takes an sk article names (fixed in Take N
    means affected below Take N), only for the releases the index has no readable gateway row for: a
    row that says 'All' (an end-of-support release) or 'None' stands. None when the index has an
    unreadable row for a release the article names no fixed take for: nothing then says which takes of
    it are affected, and leaving the release out would call it not affected. A release the index does not
    list and the article offers only a separate hotfix for is affected on every take (CVE-2024-24919:
    R80.40). An index entry with only 'None' rows is not Check Point's flaw: the article adds nothing."""
    said = [str(p.get("affected") or "").strip().lower() for p in item.get("products") or []
            if rx_matches(product_rx, p)]
    if all(x in ("", "none") for x in said):
        return []
    rx, readable, unreadable = re.compile(product_rx, re.I), set(), set()
    for p in item.get("products") or []:
        if not rx.search(str(p.get("name") or "").strip()):
            continue
        ver = str(p.get("version") or "").strip()
        m = CP_GAIA_REL.match(ver)
        rel = "R" + m.group(1)[1:] if m else ver
        got = checkpoint_versions(ver, p.get("affected"))
        (unreadable if got is None else readable).add(rel)
    if unreadable - set(sk["fixed_takes"]):
        return None
    vers = [{"version": rel, "lessThan": f"{rel} Take {take}", "status": "affected"}
            for rel, take in sorted(sk["fixed_takes"].items(), key=lambda x: versions._key(x[0]))
            if rel in unreadable or rel not in readable]
    vers += [{"version": rel, "lessThanOrEqual": f"{rel} Take *", "status": "affected"}
             for rel in sk.get("hotfix_releases") or [] if rel not in readable]
    return [{"product": "Security Gateway", "versions": vers, "defaultStatus": "unaffected"}] if vers else []


def checkpoint_reconcile(affected, sk):
    """Move the end of each index range up to the fixed take the sk article names for that release, in
    place. 'Take 130 or below' with a fix in Take 132 then carries that fix. Where the two disagree the
    wider range is kept, so a device is never called unaffected on the index alone: on 2026-12-29 it had
    the R81.20 and R82.10 takes of CVE-2026-62145 swapped. Returns True when a range changed."""
    changed = False
    for block in affected:
        for e in block["versions"]:
            take = sk["fixed_takes"].get(e["version"])
            m = re.search(r" Take (\d+)$", e.get("lessThan") or e.get("lessThanOrEqual") or "")
            if take is None or not m:       # no fix named, or every take is affected ('Take *')
                continue
            first_clear = int(m.group(1)) + (0 if "lessThan" in e else 1)
            if take > first_clear or (take == first_clear and "lessThan" not in e):
                e.pop("lessThanOrEqual", None)
                e["lessThan"] = f"{e['version']} Take {take}"
                changed = True
    return changed


class _CheckPoint:
    """Reads Check Point's public advisory index once per fetch run."""

    def __init__(self, log=print):
        self.once, self.log = _Once(), log
        self.site = _Gate("Check Point (support.checkpoint.com)", 0.5, log)     # one sk page at a time

    def _items(self, _):
        try:
            data = http_json(CP_INDEX)
            if not isinstance(data, list):
                raise RuntimeError(f"{CP_INDEX}: expected JSON list")
            return data
        except (OSError, RuntimeError, ValueError) as e:
            self.log(f"Check Point Security Advisories index unreadable ({e}); Check Point CVEs use CVE.org this run")
            return e

    def _map(self):
        items = self.once.get("index", self._items)
        if isinstance(items, Exception):
            raise RuntimeError(f"Check Point Security Advisories index: {items}")
        return checkpoint_advisory_map(items)

    def advisory(self, cid):
        return self._map().get(cid.upper())

    def sk_page(self, aid):
        """The sk article page, or None when it cannot be read (404, maintenance page, network error)."""
        if not aid:
            return None
        try:
            return self.once.get("sk:" + aid, lambda _: self.site.ask(lambda: http_get(CP_ADVISORY + aid, tries=2)))
        except (OSError, RuntimeError) as e:
            self.log(f"Check Point {aid} unreadable ({e}); its workaround is not read this run")
            return None

    def vendor(self, cid, product_rx):
        """The index entry for one CVE, with the sk article's workaround and check commands laid on
        its advisory. The fixed Jumbo Hotfix takes the sk article names fill in the releases the
        index cannot state ('Details in SK', bare take numbers) or does not list, and extend its
        ranges where the article fixes a later take (checkpoint_reconcile)."""
        item = self.advisory(cid)
        if not item:
            return None
        out = from_checkpoint(item, cid, product_rx)
        aid = str(item.get("skId") or "").strip()
        page = self.sk_page(aid)
        sk = parse_checkpoint_sk(page) if page else None
        if sk and (sk["fixed_takes"] or sk["hotfix_releases"]) and _checkpoint_gateway_rows(item, product_rx):
            built = checkpoint_from_sk(sk, item, product_rx)
            if out and checkpoint_reconcile(out["affected"], sk):
                out["source"] = f"{CP_NAME} {aid} (index and sk article)"
            if built:
                out = out or from_checkpoint(item, cid, product_rx, ignore_unreadable=True)
                out["affected"] += built
                out["source"] = f"{CP_NAME} {aid} (sk article)"
        if out is None:
            return None
        listed = checkpoint_listed(item, out["affected"], product_rx)
        for block in out["affected"]:
            block["x_listed"] = listed
        if sk:
            url = CP_ADVISORY + aid
            adv = out.get("advisory") or advisory_fields(aid, url, "", sk["updated"], None, None)
            if sk["solution"]:
                adv = {**adv, "workaround": text_field(sk["solution"], f"{CP_NAME} {aid}, sk solution", url)}
                out["workarounds"] = sk["solution"]
            if sk["symptoms"] and not adv.get("condition"):
                adv = {**adv, "condition": text_field(sk["symptoms"], f"{CP_NAME} {aid}, sk symptoms", url)}
            adv = {**adv, "check_commands": text_commands(adv.get("condition"), adv.get("workaround"))}
            out["advisory"] = adv
        elif sk is None and aid:
            out["advisory_unread"] = f"checkpoint_advisories {cid}: {aid} page not read"
        return out

    def cves_for(self, product_rx):
        """Candidate CVE IDs in the Check Point index that name a matching product (or [] if index is down)."""
        items = self.once.get("index", self._items)
        if isinstance(items, Exception):
            return []
        rx = re.compile(product_rx, re.I)
        out = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            if any(rx.search(str(p.get("name") or "")) for p in item.get("products") or []):
                out.update(c.upper() for c in CVE_ID.findall(str(item.get("cveId") or "")))
        return sorted(out)


# ---------- Cisco: CSAF (no key) and the PSIRT openVuln API (with the user's key) ----------
# Cisco's CSAF lists every affected release one by one (no ranges, no fixed releases, and no
# Security Impact Rating: SIR is only in openVuln). www.cisco.com/.well-known/csaf answers plain
# clients with 403, so each advisory's CSAF is read from sec.cloudapps.cisco.com, where Cisco's
# own advisory pages and openVuln's csafUrl point.
CISCO_CSAF = source("cisco_csaf", "csaf")["url"]
CISCO_ADVISORY = source("cisco_csaf", "csaf")["advisory_url"]
CISCO_ID = re.compile(r"CiscoSecurityAdvisory/(cisco-sa-[\w-]+)")
OPENVULN_TOKEN = source("cisco_csaf", "openvuln")["token_url"]
OPENVULN_API = source("cisco_csaf", "openvuln")["url"]
OPENVULN_PAUSE = 2.1        # seconds between calls: Cisco allows 30 a minute per app
# The two halves of the free openVuln app key, looked up through the shared credential lookup
# (env NETOPS_SECRET_CISCO_PSIRT_CLIENT_ID / _SECRET, the configured command, the OS store).
PSIRT_KEY = ("cisco-psirt-client-id", "cisco-psirt-client-secret")
UNTESTED, LAB_TESTED = "untested", ("lab-tested", "tested")     # profile_status (CONTEXT.md)


def for_device(pcfg, dev):
    """The platform settings for this device: the platform's, with what differs for the OS the device
    runs laid over them (by_os in platforms.yaml, keyed by the device facts' os). Classic IOS and
    IOS XE share cisco_ios; classic IOS is not lab-tested. A platform with no profile_status is
    untested: a not-affected call there is held as unconfirmed (issue #60)."""
    over = ((pcfg or {}).get("by_os") or {}).get((dev or {}).get("os")) or {}
    return {"profile_status": UNTESTED, **(pcfg or {}), **over}


def lab_tested(pcfg):
    """Whether the platform's calls are proven on a lab or real device (profile_status in
    settings/platforms.yaml): lab-tested or tested. Elsewhere a not-affected call is held (issue #60)."""
    return (pcfg or {}).get("profile_status") in LAB_TESTED


def platform_label(pcfg, dev=None, platform=None):
    """How the report names a platform: its label in settings/platforms.yaml (after by_os, so
    classic IOS is "Cisco IOS"), else the vendor with the platform's profile name."""
    pcfg = pcfg or {}
    return pcfg.get("label") or f"{pcfg.get('vendor') or 'the vendor'} ({platform or (dev or {}).get('platform')})"


def is_cisco(pcfg):
    return (pcfg or {}).get("advisory_source") == "cisco_csaf" or bool((pcfg or {}).get("openvuln_os"))


def asks_openvuln(pcfg):
    """Whether Cisco's openVuln API (the Software Checker's data) covers this platform: IOS, IOS XE,
    ASA, FTD and NX-OS do; IOS XR and ISE do not."""
    return bool((pcfg or {}).get("openvuln_os"))


def openvuln_platforms():
    """The device types Cisco's openVuln API is asked about with the user's PSIRT key
    (openvuln_os in settings/platforms.yaml)."""
    raw = yaml.safe_load((SETTINGS / "platforms.yaml").read_text(encoding="utf-8")) or {}
    return {p for p, c in raw.items() if asks_openvuln(c)}


def cisco_advisory_id(record):
    """The Cisco advisory (cisco-sa-iosxe-webui-privesc-j22SaA4z, case kept: Cisco's URLs use it) a
    CVE.org record points to."""
    for r in ((record or {}).get("containers", {}).get("cna", {}).get("references") or []):
        m = CISCO_ID.search(r.get("url", ""))
        if m:
            return m.group(1)
    return None


def _cisco_products(tree):
    """product_id -> (product family, release) from a Cisco CSAF product tree. Cisco nests vendor,
    product_family, product_version (the train), then one leaf per release. ASA and multi-product
    advisories add relationships (software installed_on hardware) whose own IDs are the affected
    ones; each points back to its software release."""
    out = {}

    def walk(branches, family=None):
        for b in branches or []:
            if b.get("category") == "product_family":
                walk(b.get("branches"), b.get("name"))
            elif "product" in b and family:
                out[b["product"]["product_id"]] = (family, str(b.get("name", "")).strip())
            else:
                walk(b.get("branches"), family)
    walk(tree.get("branches"))
    for r in tree.get("relationships") or []:
        sw = out.get(r.get("product_reference"))
        pid = (r.get("full_product_name") or {}).get("product_id")
        if sw and pid:
            out[pid] = sw
    return out


def _cisco_note(doc, title):
    return next((n.get("text", "") for n in doc.get("notes", []) if (n.get("title") or "").lower() == title), "")


# Cisco shows a check command twice in its "Vulnerable Products" text: in a sentence ("use the
# show running-config | include ip http CLI command") and as an example at a device prompt
# ("Router# show running-config | include ip http").
CISCO_PROMPT_CMD = re.compile(r"^[ \t]*[\w.:/()-]*[#>][ \t]*(show[ \t]+\S[^\r\n]*?)[ \t]*$", re.M)
CISCO_PROSE_CMD = re.compile(r"\bthe (show[ \t]+[^\r\n]*?)[ \t]+(?:(?:privileged[ \t]+)?EXEC[ \t]+|CLI[ \t]+)*"
                             r"commands?\b")


# IOS keywords are lower case, so a last word with a capital is a value of Cisco's own example
# device ('show snmp user SNMP256', 'show interfaces GigabitEthernet1').
_EXAMPLE_VALUE = re.compile(r"[ \t]+[\w./:-]*[A-Z][\w./:-]*$")
_NEEDS_VALUE = re.compile(r"[ \t]+(?:vrf|name)$")


def without_example(cmd):
    """A check command without the example value at its end: the command that prints every user or
    interface, not the one named in Cisco's example. The output filter is kept."""
    base, bar, tail = cmd.partition("|")
    plain = base.rstrip()
    while _EXAMPLE_VALUE.search(plain):
        plain = _NEEDS_VALUE.sub("", _EXAMPLE_VALUE.sub("", plain))
    if plain == base.rstrip() or len(plain.split()) < 2:
        return cmd
    return plain + (" |" + tail if bar else "")


def _cisco_checks(text):
    """{command: the commands Cisco gives as a choice instead of it ("the show A or show B command")},
    in the order the text gives them."""
    found = [(m.start(1), m.group(1), []) for m in CISCO_PROMPT_CMD.finditer(text or "")]
    for m in CISCO_PROSE_CMD.finditer(text or ""):
        pos = m.start(1)
        for group in re.split(r"[ \t]+and[ \t]+(?=show[ \t])", m.group(1)):     # "the show A and show B commands"
            choice = re.split(r"[ \t]+or[ \t]+(?=show[ \t])", group)
            for part in choice:
                found.append((pos, part, choice))
                pos += len(part) + 1
    out = {}
    for _, cmd, choice in sorted(found, key=lambda x: x[0]):
        cmd = without_example(cmd.strip())       # spaces inside a filter's pattern are part of it
        others = [c for c in (without_example(x.strip()) for x in choice) if c != cmd]
        out[cmd] = list(dict.fromkeys(out.get(cmd, []) + others))
    return out


def cisco_check_commands(text):
    """The show commands a Cisco advisory gives to check a device, in the order it gives them,
    each once, written as Cisco writes them (the output filter and its pattern kept whole), without
    the example value at the end of one (without_example)."""
    return list(_cisco_checks(text))


_LIST_ITEM = re.compile(r"\s*(?:[-*\u2022]|\d+[.)]|[a-z][.)])\s")


def _reflow(text):
    """Vendor text whose lines are hard-wrapped (HPE's CSAF, some CVE records) with each sentence
    whole on one line: a line that does not end a sentence and is followed by a line that is not a
    list item is joined to it, so a quote can be checked as whole sentences of one paragraph. Blank
    lines and list items stay as written."""
    out = []
    for line in str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if out and out[-1].strip() and line.strip() and out[-1].rstrip()[-1] not in ".!?:" \
                and not _LIST_ITEM.match(line):
            out[-1] = out[-1].rstrip() + " " + line.strip()
        else:
            out.append(line)
    return _advisory_text("\n".join(out))


def text_commands(*fields):
    """The show commands a vendor's text gives to check a device (at a device prompt, or named in a
    sentence: cisco_check_commands), condition first, each once, with the field it came from.
    instead: the commands the text gives as a choice for the same check, when it does."""
    out = []
    for f in fields:
        for c, others in _cisco_checks((f or {}).get("text")).items():
            if c not in [x["command"] for x in out]:
                out.append({"command": c, "source": f["source"], "url": f.get("url"),
                            **({"instead": others} if others else {})})
    return out


def cve_org_advisory(record):
    """What the run-time path (ADR 0004) reads from the vendor's own CVE record at CVE.org, when the
    platform has no vendor source or the vendor's source gave no text (settings/sources.yaml):
    the description and the configurations the vendor wrote (the condition), its workarounds and
    any show command they give, each with where it came from. None when the record has no text."""
    cid = ((record or {}).get("cveMetadata") or {}).get("cveId")
    # url None: the vendor advisory link stays the one the CVE record's references give
    return cve5_advisory(record, f"{CVE_ORG} record {cid}", None, "Configurations",
                         CVE_RECORD.format(cve=cid))


def keep_text(out, record, asked=(), unread=None, failed=()):
    """Make sure a cache record says where the vendor's condition text stands for the run-time
    path: 'advisory' (the vendor source's text, else the vendor's CVE.org record where sources.yaml
    lets CVE.org stand in), or 'advisory_unread' with why it could not be read: the model's web
    fetch then reads it, for a lead only (issue #58). asked: the advisory_source names asked."""
    if "advisory" in out:
        return out
    adv = cve_org_advisory(record) if condition_from_cve_org(asked) else None
    if adv:
        out["advisory"] = adv
    else:
        out["advisory_unread"] = unread or (failed[0] if failed else None) or \
            f"{asked[0] if asked else CVE_ORG} gave no advisory text for {out.get('id')}"
    return out


def _advisory_text(text):
    """A vendor's text kept whole for the model to read and quote: line ends made plain, nothing cut."""
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(ln.rstrip() for ln in text.split("\n")).strip()


def cisco_advisory(doc, aid, url):
    """What the run-time path (ADR 0004) reads from one Cisco advisory, each field with the place
    it came from: the condition (the whole "Vulnerable Products" text), the check commands Cisco
    gives in it, and the whole workaround text. None when the advisory has no condition text."""
    def field(title):
        note = next((n for n in doc.get("notes", []) if (n.get("title") or "").lower() == title), None)
        text = _advisory_text((note or {}).get("text"))
        return {"text": text, "source": f"Cisco CSAF {aid}, section {note.get('title')}", "url": url} if text else None
    cond = field("vulnerable products")
    if not cond:
        return None
    track = doc.get("tracking") or {}
    return {"id": aid, "url": url, "revision": track.get("version"),
            "updated": str(track.get("current_release_date") or "")[:10], "condition": cond,
            "check_commands": text_commands(cond),
            "workaround": field("workarounds")}


def _cisco_families(tree):
    """product_id -> product family for families that carry no release leaves (IOS XR, ISE: Cisco's
    CSAF names the product only and leaves the releases to its bug IDs and fixed-software text)."""
    out = {}
    for b in tree.get("branches") or []:
        for f in b.get("branches") or []:
            if f.get("category") == "product_family" and "product" in f:
                out[f["product"]["product_id"]] = str(f.get("name", "")).strip()
    return out


def from_cisco_csaf(csaf, cid, product_rx):
    """Cisco CSAF 2.0 for one advisory: the releases Cisco lists as known_affected for this CVE, per
    product family. When the advisory names this platform's product with no releases (IOS XR, ISE),
    Cisco's text only, with "affected": None (the versions stay CVE.org's). None when the advisory
    does not name this platform's product, so the CVE falls back to CVE.org. No vendor severity:
    the CSAF carries CVSS only (SIR comes from openVuln). "advisory": Cisco's condition text, check
    commands and workaround in full, each with its source (cisco_advisory)."""
    vulns = [v for v in csaf.get("vulnerabilities", []) if v.get("cve") == cid]
    if not vulns:
        return None
    rx = re.compile(product_rx, re.I)
    tree = csaf.get("product_tree", {})
    prods, families = _cisco_products(tree), _cisco_families(tree)
    blocks, named = {}, set()
    for v in vulns:
        for pid in (v.get("product_status") or {}).get("known_affected", []):
            fam, rel = prods.get(pid, (None, None))
            if fam and re.match(r"\d", rel or ""):
                entry = {"version": rel, "status": "affected"}
                if entry not in blocks.setdefault(fam, []):
                    blocks[fam].append(entry)
            elif pid in families:
                named.add(families[pid])
    text_only = not any(rx.search(f) for f in blocks)
    if text_only and not any(rx.search(f) for f in named):
        return None
    doc = csaf.get("document", {})
    aid = doc.get("tracking", {}).get("id") or ""
    mine = vulns[0]
    score = next((s["cvss_v3"] for s in mine.get("scores", []) if "cvss_v3" in s), None)
    self_ref = [r["url"] for r in doc.get("references", []) if r.get("category") == "self" and r.get("url")]
    refs = self_ref or ([CISCO_ADVISORY + aid] if aid else [])
    return {"source": f"{CVE_ORG} (text from Cisco CSAF {aid})" if text_only else f"Cisco CSAF {aid}",
            "affected": None if text_only else
            [{"product": f, "versions": vs, "defaultStatus": "unaffected"} for f, vs in blocks.items()],
            "cvss": {"version": score.get("version"), "score": score.get("baseScore"),
                     "vector": score.get("vectorString"), "severity": score.get("baseSeverity")} if score else None,
            "severity": None,
            "configurations": _squash(_cisco_note(doc, "vulnerable products"), 400),
            "workarounds": _cisco_note(doc, "workarounds"),
            "title": mine.get("title") or doc.get("title"),
            "exploited": exploited_text(_cisco_note(doc, "exploitation and public announcements")),
            # Cisco's text in full for the run-time path (ADR 0004); "configurations" above is a
            # short copy for the report when the full text is missing
            "advisory": cisco_advisory(doc, aid, refs[0] if refs else None),
            "refs": refs}


class _Cisco:
    """One CSAF per Cisco advisory for a fetch run (several CVEs often share one advisory)."""

    def __init__(self):
        self.once = _Once()

    def csaf(self, aid):
        return self.once.get(aid, lambda a: http_json(CISCO_CSAF.format(id=a)))


def openvuln_os(pcfg, version):
    """The openVuln OSType for a device's version: IOS (15.2(4)M3) and IOS XE (17.9.4a) share the
    cisco_ios platform, told apart by the parenthesis IOS writes in its releases."""
    os_ = (pcfg or {}).get("openvuln_os")
    if os_ == "ios_or_iosxe":
        return "ios" if "(" in str(version) else "iosxe"
    return os_


def openvuln_version(os_, version):
    """A version as Cisco's Software Checker writes it: ASA 9.18(3)56 is 9.18.3.56 there, and IOS XE
    17.09.04a (as 'show version' pads it) is 17.9.4a."""
    v = str(version).strip()
    m = re.fullmatch(r"(\d+)\.(\d+)\((\d+)\)(\d+)?", v)
    if os_ in ("asa", "ftd", "fxos") and m:
        return ".".join(x for x in m.groups() if x)
    if os_ == "iosxe":
        return re.sub(r"(?<![\d])0+(?=\d)", "", v)
    return v


def from_openvuln(adv):
    """What the scan keeps from one openVuln advisory: Cisco's SIR, its CVSS base score, the CVEs it
    covers and the first fixed releases for the version asked about."""
    fixed = [str(x) for x in adv.get("firstFixed") or [] if x]
    for p in adv.get("platforms") or []:
        fixed += [str(f.get("name") if isinstance(f, dict) else f) for f in p.get("firstFixes") or [] if f]
    try:
        cvss = float(adv["cvssBaseScore"]) if adv.get("cvssBaseScore") not in (None, "", "NA") else None
    except (TypeError, ValueError):
        cvss = None
    return {"id": adv.get("advisoryId"), "title": adv.get("advisoryTitle"), "sir": adv.get("sir"),
            "cvss": cvss, "cves": sorted({c.upper() for c in adv.get("cves") or [] if CVE_ID.fullmatch(str(c))}),
            "first_fixed": list(dict.fromkeys(fixed)), "url": adv.get("publicationUrl"),
            "published": str(adv.get("firstPublished") or "")[:10]}


def _post_form(url, fields):
    """POST a form and read JSON back. Errors name the URL and HTTP status only, never the request
    (it holds the client secret) or the response body."""
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{url}: HTTP {e.code}") from None
    except (OSError, ValueError) as e:
        raise RuntimeError(f"{url}: {type(e).__name__}") from None


class OpenVuln:
    """Cisco's PSIRT openVuln API with the user's app key: which advisories affect one software
    version (the data behind Cisco's Software Checker). Only the OS type and version string are
    sent: never a device name, address or configuration. The token is held in memory for the run."""

    def __init__(self, client_id, client_secret, log=print):
        self._id, self._secret, self.log, self._token, self.calls = client_id, client_secret, log, None, 0

    def __repr__(self):
        return "<OpenVuln key=set>"

    def token(self):
        if self._token is None:
            got = _post_form(OPENVULN_TOKEN, {"grant_type": "client_credentials", "client_id": self._id,
                                              "client_secret": self._secret})
            self._token = (got or {}).get("access_token")
            if not self._token:
                raise RuntimeError("Cisco's token service returned no access token")
        return self._token

    def version(self, os_, version):
        """[from_openvuln(...)] for this version, [] when Cisco lists none. Raises ValueError when
        Cisco does not know the version, RuntimeError when the API cannot be reached."""
        out, page = [], 1
        while True:
            if self.calls:
                time.sleep(OPENVULN_PAUSE)
            self.calls += 1
            q = urllib.parse.urlencode({"version": openvuln_version(os_, version), "pageIndex": page, "pageSize": 100})
            data = http_json(f"{OPENVULN_API}OSType/{os_}?{q}", {"Authorization": f"Bearer {self.token()}",
                                                                  "Accept": "application/json"})
            if not data:                       # 404: NO_DATA_FOUND
                return out
            code = str(data.get("errorCode") or "")
            if code:
                if "INVALID" in code.upper():
                    raise ValueError(f"Cisco's Software Checker does not know {os_} version {version} ({code})")
                return out                     # NO_..._ADVISORIES_FOUND
            advs = data.get("advisories") or []
            out += [from_openvuln(a) for a in advs]
            if len(advs) < 100:
                return out
            page += 1


def psirt_key(creds):
    """(OpenVuln-ready (client id, client secret), None) or (None, why not). Never holds a secret in
    the why: the shared lookup's errors name the methods tried only."""
    if creds is None:
        return None, "no credential lookup"
    try:
        import credentials
        return tuple(creds.get(n) for n in PSIRT_KEY), None
    except credentials.CredentialError as e:
        return None, str(e)


def _candidate_releases(version, advs):
    """Candidate fixed releases to verify with openVuln when no single release clears every
    advisory of version under the same-train rule: the latest named first_fixed release on each
    train (newer than version). Only releases Cisco's advisories name are returned."""
    fixed = {}
    for i, a in enumerate(advs or []):
        rs = [r for r in (a.get("first_fixed") or []) if versions.cmp(r, version) > 0]
        if rs:
            fixed[str(i)] = versions.first_per_train(rs)
    if not fixed or versions.upgrade_target(version, fixed)["target"] is not None:
        return []
    by_train = {}
    for rs in fixed.values():
        for r in rs:
            t = versions.train(r)
            if t not in by_train or versions.cmp(r, by_train[t]) > 0:
                by_train[t] = r
    return [by_train[t] for t in sorted(by_train)]


def _already_fetched(by_ver, os_, version):
    want = openvuln_version(os_, version)
    return any(got.get("os") == os_ and openvuln_version(os_, k) == want for k, got in by_ver.items())


def _openvuln_fetch(platforms, versions_in_use, creds, log):
    """Cisco's answer for every Cisco software version in use, plus any candidate fixed releases
    needed to verify cross-train upgrade targets: ({platform: {version: {os, advisories} or
    {os, error}}}, status). Candidate entries carry candidate: True. status: {status: used |
    no key | failed, why}."""
    if not any(asks_openvuln(c) for c in platforms.values()):     # no Cisco gear the Software Checker covers
        return {}, None
    cisco = {p: vs for p, vs in (versions_in_use or {}).items() if asks_openvuln(platforms.get(p)) and vs}
    key, why = psirt_key(creds)
    if not key:
        return {}, {"status": "no key", "why": why}
    if not cisco:       # the key is there; no Cisco version could be read to ask about
        return {}, {"status": "key set", "why": "no Cisco software version read from the snapshot"}
    ov, out, failed = OpenVuln(*key, log=log), {}, []
    try:
        ov.token()
    except (OSError, RuntimeError) as e:     # a wrong key, or Cisco's token service down
        log(f"Cisco openVuln: no token ({e}); Cisco CVEs use Cisco CSAF and CVE.org this run")
        return {}, {"status": "failed", "why": f"Cisco refused the key or could not be reached: {e}"[:300]}
    for p, vs in sorted(cisco.items()):
        for v in sorted(set(vs)):
            os_ = openvuln_os(platforms[p], v)
            if not os_:
                continue
            try:
                out.setdefault(p, {})[v] = {"os": os_, "advisories": ov.version(os_, v)}
            except ValueError as e:
                out.setdefault(p, {})[v] = {"os": os_, "error": str(e)}
            except (OSError, RuntimeError) as e:
                failed.append(f"{os_} {v}: {type(e).__name__}: {e}"[:200])
    # When a running version's fixes sit on disjoint trains so no same-train release clears them
    # all, check each named candidate release with openVuln so the offline scan has proof.
    checked_candidates = 0
    for p, by_ver in sorted(out.items()):
        cands = []
        for v, got in sorted(by_ver.items()):
            if "advisories" in got:
                cands += _candidate_releases(v, got["advisories"])
        for r in dict.fromkeys(cands):
            os_ = openvuln_os(platforms[p], r)
            if not os_ or _already_fetched(by_ver, os_, r):
                continue
            try:
                by_ver[r] = {"os": os_, "advisories": ov.version(os_, r), "candidate": True}
                checked_candidates += 1
            except ValueError as e:
                by_ver[r] = {"os": os_, "error": str(e), "candidate": True}
                checked_candidates += 1
            except (OSError, RuntimeError) as e:
                err = f"{type(e).__name__}: {e}"[:200]
                by_ver[r] = {"os": os_, "error": err, "candidate": True}
                failed.append(f"{os_} {r}: {err}")
    running = sum(1 for by_ver in out.values() for got in by_ver.values() if not got.get("candidate"))
    log(f"Cisco openVuln: {running} version(s) checked"
        + (f", {checked_candidates} candidate fix release(s)" if checked_candidates else "")
        + (f", {len(failed)} failed (first: {failed[0]})" if failed else ""))
    return out, {"status": "used" if running else "failed", "why": failed[0] if failed else None}


def _vendor(source, cid, rec, pcfg, ctx):
    if source == "paloalto_json":
        return from_paloalto_json(http_json(PAN_URL + cid))
    if source == "fortinet_csaf":
        aid = fortinet_advisory_id(rec)
        doc = ctx["fortinet"].csaf(aid) if aid else None
        rx = pcfg.get("cna_product", ".")
        if not doc or not from_fortinet_csaf(doc, cid, rx):
            return None
        # the page is read only for an advisory that names this platform's product
        out = from_fortinet_csaf(doc, cid, rx, ctx["fortinet"].page(aid))
        if aid in ctx["fortinet"].down:     # a dead link (not a 404): said, and asked again next fetch
            out["advisory_unread"] = f"fortinet_csaf {cid}: {ctx['fortinet'].page_errors[aid]}"[:200]
        return out
    if source == "hpe_aruba_csaf":
        aid = aruba_advisory_id(rec)
        doc = ctx["aruba"].csaf(aid) if aid else None
        return from_aruba_csaf(doc, cid, pcfg.get("cna_product", ".")) if doc else None
    if source == "sonicwall_psirt":
        return from_sonicwall(ctx["sonicwall"].detail(cid, rec), cid)
    if source == "checkpoint_advisories":
        return ctx["checkpoint"].vendor(cid, pcfg.get("cna_product", "."))
    if source == "cisco_csaf":
        aid = cisco_advisory_id(rec)
        doc = ctx["cisco"].csaf(aid) if aid else None
        return from_cisco_csaf(doc, cid, pcfg.get("cna_product", ".")) if doc else None
    raise ValueError(f"unknown advisory_source {source!r} in settings/platforms.yaml")


def trim(record, cpe=None, vendor=None):
    """Keep only what matching and scoring need from a CVE 5 record, with the vendor's own data
    (from_paloalto_json / from_fortinet_csaf) laid over CVE.org's where the vendor gives it."""
    cna = record["containers"]["cna"]
    adp = record["containers"].get("adp", [])
    ssvc, kev_adp = {}, None
    for a in adp:
        for m in a.get("metrics", []):
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o["content"].get("options", []):
                    ssvc.update({k.lower().replace(" ", "_"): v for k, v in opt.items()})
            elif o.get("type") == "kev":
                kev_adp = o["content"].get("dateAdded")
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "en").startswith("en")), "")
    affected = [{k: b[k] for k in ("product", "versions", "defaultStatus") if k in b}
                for b in cna.get("affected", [])]
    vendor_exploited = exploited_text(desc, *[e.get("value", "") for e in cna.get("exploits", [])])
    refs =[r["url"] for r in cna.get("references", []) if "url" in r]
    conf = " ".join(c.get("value", "") for c in cna.get("configurations", []))
    work = " ".join(w.get("value", "") for w in cna.get("workarounds", []))
    out = {"id": record["cveMetadata"]["cveId"], "title": cna.get("title") or desc[:120],
           "description": desc[:600], "published": record["cveMetadata"].get("datePublished", "")[:10],
           "cvss": _cvss([cna] + adp), "ssvc": ssvc, "kev_adp": kev_adp, "affected": affected,
           "cpe": cpe or [], "vendor_exploited": vendor_exploited, "refs": refs[:3],
           "configurations": conf[:400], "workarounds": _squash(work), "sig_ids": _sig_ids(work),
           "source": CVE_ORG}
    if vendor:
        out.update({"source": vendor["source"], "refs": list(dict.fromkeys(vendor.get("refs", []) + refs))[:3]})
        if vendor["affected"] is not None:      # None: the vendor gives text, not versions (Cisco IOS XR, ISE)
            out.update({"affected": vendor["affected"], "cve_org_affected": affected})
        if vendor.get("cvss") and out["cvss"] and vendor["cvss"].get("score") != out["cvss"].get("score"):
            out["cve_org_cvss"] = out["cvss"]       # kept to show where the sources disagree
        for k in ("cvss", "title"):
            if vendor.get(k):
                out[k] = vendor[k]
        if vendor.get("severity"):
            out["vendor_severity"] = vendor["severity"]
        if vendor.get("configurations"):
            out["configurations"] = vendor["configurations"][:400]
        if vendor.get("workarounds"):
            out["workarounds"] = _squash(vendor["workarounds"])
        if vendor.get("exploited"):
            out["vendor_exploited"] = vendor["exploited"][:300]
        out["sig_ids"] = sorted(set(out["sig_ids"]) | set(vendor.get("sig_ids", [])))
        if vendor.get("advisory"):      # the vendor's condition, check commands and workaround, uncut
            out["advisory"] = vendor["advisory"]
    return out


def fetch(platforms, used, out_dir, only=None, max_age_days=30, log=print, versions_in_use=None, creds=None,
          running=None):
    """Refresh the cache for the platforms in use. only: list of CVE IDs (for tests/fixtures).
    versions_in_use: {platform: [software versions]} (Cisco's openVuln is asked per version);
    creds: the shared credential lookup (credentials.Credentials), where the Cisco PSIRT key is read.
    running: {platform: [software versions]} of every device, kept on this machine: a record from an
    older reader (FIXES_READER) is read again only where it affects one of them, never the whole cache."""
    out_dir = Path(out_dir)
    rec_dir = out_dir / "cve"
    rec_dir.mkdir(parents=True, exist_ok=True)
    key = os.environ.get("NVD_API_KEY")  # optional; never stored
    log("CISA KEV ...")
    kev_raw = http_json(KEV_URL)
    kev = {v["cveID"]: {k: v.get(k) for k in ("vendorProject", "product", "vulnerabilityName",
                                              "dateAdded", "knownRansomwareCampaignUse", "notes")}
           for v in kev_raw["vulnerabilities"]}
    plat_ids, nvd_cpe = {}, {}
    for p in used:
        cfg = platforms[p]
        ids = {}
        if only:
            ids = {c: {} for c in only}
        else:
            for cpe in cfg.get("cpe", []):
                log(f"NVD: CVEs for cpe {cpe} ...")
                part, name = cpe_part(cpe)
                ids.update(_nvd_ids({"virtualMatchString": f"cpe:2.3:{part}:{name}"}, key))
            if cfg.get("nvd_keyword"):
                log(f"NVD: keyword '{cfg['nvd_keyword']}' ...")
                for cid, v in _nvd_ids({"keywordSearch": cfg["nvd_keyword"], "keywordExactMatch": ""}, key).items():
                    ids.setdefault(cid, v)
            rx = re.compile(cfg.get("kev", "^$"), re.I)
            for cid, v in kev.items():
                if rx.search(f"{v['vendorProject']}:{v['product']}"):
                    ids.setdefault(cid, {})
        plat_ids[p] = sorted(ids)
        for cid, v in ids.items():
            if v.get("cpe"):
                nvd_cpe[cid] = v["cpe"]
        log(f"{p}: {len(ids)} candidate CVEs")

    # Cisco openVuln (the user's PSIRT key): the CVEs Cisco lists for each version in use are
    # candidates too, even where NVD has not mapped them yet
    openvuln, psirt = _openvuln_fetch({p: platforms[p] for p in used}, versions_in_use, creds, log)
    if not only:
        for p, by_ver in openvuln.items():
            extra = {c for got in by_ver.values() if not got.get("candidate")
                     for a in got.get("advisories", []) for c in a["cves"]}
            plat_ids[p] = sorted(set(plat_ids[p]) | extra)

    wanted = sorted({c for ids in plat_ids.values() for c in ids})
    # vendor sources first (advisory_source in platforms.yaml), for their own platform's CVEs
    vendor_for = {}
    for p in used:
        if platforms[p].get("advisory_source"):
            for cid in plat_ids[p]:
                vendor_for.setdefault(cid, []).append((platforms[p]["advisory_source"], platforms[p]))
    sources = {"vendor": {s: 0 for s in {platforms[p].get("advisory_source") for p in used} - {None}},
               "cve_org_fallback": 0, "errors": []}
    ctx = {"fortinet": _Fortinet(log), "aruba": _Aruba(log), "sonicwall": _SonicWall(log),
           "checkpoint": _CheckPoint(log), "cisco": _Cisco()}
    if not only:
        for p in used:
            if platforms[p].get("advisory_source") == "checkpoint_advisories":
                extra = ctx["checkpoint"].cves_for(platforms[p].get("cna_product", "."))
                if extra:
                    plat_ids[p] = sorted(set(plat_ids[p]) | set(extra))
        wanted = sorted({c for ids in plat_ids.values() for c in ids})
        for p in used:
            if platforms[p].get("advisory_source") == "checkpoint_advisories":
                for cid in plat_ids[p]:
                    if (platforms[p]["advisory_source"], platforms[p]) not in vendor_for.get(cid, []):
                        vendor_for.setdefault(cid, []).append((platforms[p]["advisory_source"], platforms[p]))
    lock = threading.Lock()
    cutoff = time.time() - max_age_days * 86400

    def outdated(cid, rec):
        """A young record that affects a running version, made before the fixed releases were read."""
        if rec.get("reader", 0) >= FIXES_READER or str(rec.get("source")).startswith(CVE_ORG):
            return False
        return any(platforms[p].get("advisory_source") in FIXES_SOURCES and cid in plat_ids[p]
                   and any(versions.affected_by(v, rec.get("affected") or [], platforms[p]["cna_product"])[0]
                           == "affected" for v in (running or {}).get(p, []))
                   for p in used)

    def fresh(f):
        if not f.exists() or f.stat().st_mtime <= cutoff:
            return False
        try:
            rec = json.loads(f.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        # a record cached before the advisory text was kept is fetched once more for it
        return not rec.get("vendor_retry") and ("advisory" in rec or "advisory_unread" in rec)

    def saved_record(f):
        """The cached record when it holds a vendor's own data, whatever its age, else {}."""
        try:
            rec = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return rec if rec.get("source") and not rec["source"].startswith(CVE_ORG) else {}

    def read(cid):
        """(CVE ID, CVE.org's record, the saved vendor record, whether that one is still good and only
        read again for its fixed releases), or None when there is nothing to fetch."""
        f = rec_dir / f"{cid}.json"
        old, again = saved_record(f), fresh(f)
        if again and not outdated(cid, old):
            return None
        try:
            rec = http_json(CVE_URL + cid)
        except (OSError, RuntimeError):
            if again:
                return None
            raise
        if rec and rec.get("cveMetadata", {}).get("state") != "PUBLISHED":
            return None     # rejected or reserved
        return cid, rec, old, again

    def store(cid, rec, old, again):
        """Ask the CVE's vendor and write its cache record."""
        vendor, failed, owners = None, [], []      # owners: the sources that failed or answered for it
        for source, pcfg in vendor_for.get(cid, []):
            try:
                vendor = _vendor(source, cid, rec, pcfg, ctx)
            except (OSError, RuntimeError, ValueError, ET.ParseError) as e:
                failed.append(f"{source} {cid}: {e}"[:200])
                owners.append(source)
            if vendor:
                owners.append(source)
                break
        if old and not vendor and (failed or again):    # never swap the vendor's saved data for CVE.org's
            with lock:                                  # because the vendor could not be reached
                sources["errors"] += failed[:max(0, 5 - len(sources["errors"]))]
            return
        own = (vendor or {}).pop("record", None)
        unread = (vendor or {}).pop("advisory_unread", None)    # the vendor's data was read, its text was not
        rec = rec or own    # Palo Alto's JSON is a CVE record itself: enough when CVE.org has none
        if not rec:
            return
        if cid in vendor_for:
            with lock:
                if vendor:
                    sources["vendor"][source] += 1
                else:
                    sources["cve_org_fallback"] += 1
                sources["errors"] += failed[:max(0, 5 - len(sources["errors"]))]
        out = trim(rec, nvd_cpe.get(cid), vendor)
        if vendor and source in FIXES_SOURCES:
            out["reader"] = FIXES_READER
        if unread and "advisory" in old:
            out["advisory"] = old["advisory"]
            unread = None if again else unread      # young enough text: no need to ask again
        if (failed and not vendor) or unread:
            out["vendor_retry"] = True      # the next fetch asks the vendor again
        # a source that had no advisory for the CVE (another vendor's) does not decide the fallback
        keep_text(out, rec, owners or [s for s, _ in vendor_for.get(cid, [])], unread, failed)
        (rec_dir / f"{cid}.json").write_text(json.dumps(out), encoding="utf-8")

    def get_one(cid):
        got = read(cid)
        if got:
            store(*got)

    def likely(got):
        """Sort key: the CVEs CVE.org lists for a running version first, then the ones it is unclear
        on, then the rest, newest first. Only an order: CVE.org leaves out versions Fortinet lists as
        affected, so every advisory is still read."""
        cid, rec = got[:2]
        blocks = ((rec or {}).get("containers", {}).get("cna") or {}).get("affected") or []
        said = {versions.affected_by(v, blocks, pcfg["cna_product"])[0]
                for p, pcfg in ((p, platforms[p]) for p in used if cid in plat_ids[p])
                for v in (running or {}).get(p, [])}
        _, year, num = cid.split("-")
        return 0 if "affected" in said else 1 if "unknown" in said else 2, -int(year), -int(num)

    # Fortinet refuses a client that asks fast: its advisories are read one at a time (_Gate)
    paced = [c for c in wanted if any(s == "fortinet_csaf" for s, _ in vendor_for.get(c, []))]
    log(f"CVE.org: {len(wanted)} records (cached ones younger than {max_age_days} days are kept) ...")
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(get_one, sorted(set(wanted) - set(paced))))
        todo = sorted(filter(None, pool.map(read, paced)), key=likely)
    if len(todo) > 20:
        log(f"Fortinet: advisories for {len(todo)} CVEs, one at a time so Fortinet doesn't refuse them: about "
            f"{max(1, round(len(todo) * 1.5 / 60))} minute(s). Each is saved as it is read ...")
    for n, got in enumerate(todo, 1):
        store(*got)
        if n % 50 == 0:
            log(f"Fortinet: {n} of {len(todo)} ...")
    if vendor_for:
        log("vendor sources: " + ", ".join(f"{s} {n}" for s, n in sorted(sources["vendor"].items()))
            + f"; CVE.org fallback {sources['cve_org_fallback']}"
            + (f" (vendor errors, first: {sources['errors'][0]})" if sources["errors"] else ""))
    for cid in wanted:  # NVD cpe data can arrive after the record was cached
        f = rec_dir / f"{cid}.json"
        if f.exists() and nvd_cpe.get(cid):
            r = json.loads(f.read_text(encoding="utf-8"))
            if r.get("cpe") != nvd_cpe[cid]:
                r["cpe"] = nvd_cpe[cid]
                f.write_text(json.dumps(r), encoding="utf-8")

    log("FIRST EPSS ...")
    epss = {}
    for i in range(0, len(wanted), 100):
        data = http_json(EPSS_URL + ",".join(wanted[i:i + 100])) or {}
        for e in data.get("data", []):
            epss[e["cve"]] = {"epss": float(e["epss"]), "percentile": float(e["percentile"]), "date": e["date"]}
    index = {"fetched": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             "kev_version": kev_raw.get("catalogVersion"), "platform_cves": plat_ids,
             "kev": {c: kev[c] for c in wanted if c in kev}, "epss": epss, "sources": sources,
             "nvd_key": bool(key)}      # whether NVD_API_KEY was set (never the key): the report's tip
    if psirt is not None:       # Cisco gear in use: whether its PSIRT key was used, and Cisco's answers
        index.update(cisco_psirt=psirt, openvuln=openvuln)
    (out_dir / "index.json").write_text(json.dumps(index, indent=1), encoding="utf-8")
    return index


def load(cache_dir):
    cache_dir = Path(cache_dir)
    idx_file = cache_dir / "index.json"
    if not idx_file.exists():
        return None
    idx = json.loads(idx_file.read_text(encoding="utf-8"))
    recs = {}
    for f in (cache_dir / "cve").glob("CVE-*.json"):
        try:
            recs[f.stem] = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            f.unlink()      # corrupt cache entry: the next fetch gets it again
    idx.setdefault("platform_cves", {})
    idx.setdefault("kev", {})
    idx.setdefault("epss", {})
    idx["records"] = recs
    return idx


def cpe_part(cpe):
    """(part, vendor:product) of a cpe setting: 'cisco:ios_xr' is an OS (o),
    'a:cisco:identity_services_engine' an application."""
    m = re.match(r"([aoh]):(.+:.+)$", cpe)
    return (m.group(1), m.group(2)) if m else ("o", cpe)


def openvuln_entry(platform, version, cache):
    """The cached openVuln entry ({os, advisories} or {os, error}) for one platform and version
    (exact key, else versions.same), or None when the cache has none."""
    by_ver = ((cache or {}).get("openvuln") or {}).get(platform) or {}
    got = by_ver.get(version)
    if got is None and version:
        got = next((v for k, v in by_ver.items() if versions.same(k, version)), None)
    return got


def openvuln_answer(device, cache):
    """Cisco's openVuln answer for this device's version as {CVE: advisory}, or None when the cache
    has none for it (no PSIRT key, not a Cisco platform, or Cisco does not know the version)."""
    got = openvuln_entry(device.get("platform"), device.get("version"), cache)
    if not got or "advisories" not in got:
        return None
    out = {}
    for a in got["advisories"]:
        for c in a.get("cves", []):
            out.setdefault(c, a)
    return out


def _openvuln_record(cid, adv):
    """A minimal record for a CVE only openVuln named (its CVE.org record is not cached)."""
    return {"id": cid, "title": adv.get("title") or cid, "description": "", "published": adv.get("published", ""),
            "cvss": {"score": adv["cvss"]} if adv.get("cvss") is not None else None, "ssvc": {}, "kev_adp": None,
            "affected": [], "cpe": [], "vendor_exploited": None, "refs": [adv["url"]] if adv.get("url") else [],
            "configurations": "", "workarounds": "", "sig_ids": [], "source": "Cisco openVuln API"}


def match(device, pcfg, cache):
    """Every cached CVE that affects this device's version. Returns (hits, stats). For Cisco with
    the user's PSIRT key, Cisco's openVuln answer for this version first (the Software Checker's
    data: Cisco's rating and the first fixed releases come with it). Then the record's own version
    data (the vendor's, where the platform has a vendor source), then CVE.org's copy, then NVD CPE
    data. Each hit lists in "disagree" where the sources differ on this version, in words;
    stats["disagree"]: those CVEs, and the ones the vendor rules out but CVE.org's copy does not.
    stats["ruled_out"]: the non-matches, every CVE whose version data names affected ranges for
    this platform's product that leave this version out (a CVE whose data names no range for the
    product at all is another product's, not a rule-out, and is left out), as
    {cve, record, ruled_out_by (the data that decided), affected (its ranges, in words)} for the
    not-affected appendix (spec #16 story 13). A caller that keeps stats pops it first."""
    hits, stats = [], {"checked": 0, "no_version_data": 0, "disagree": [], "ruled_out": []}
    ver = device.get("version")
    if not ver:
        return hits, stats
    ov = openvuln_answer(device, cache)
    ids = list(cache["platform_cves"].get(device["platform"], []))
    ids += [c for c in sorted(ov or {}) if c not in ids]
    for cid in ids:
        rec, adv = cache["records"].get(cid), (ov or {}).get(cid)
        if not rec and not adv:
            continue
        rec = rec or _openvuln_record(cid, adv)
        stats["checked"] += 1
        disagree = []
        state, product = versions.affected_by(ver, rec["affected"], pcfg["cna_product"])
        how = rec.get("source") or "vendor CVE record"     # caches from before the source was kept
        if state == "affected" and versions.affected_only_by_eom(ver, rec["affected"], pcfg["cna_product"]):
            how += " (release train not listed: HPE presumes End of Maintenance releases affected)"
        # the vendor's list skips this release: another list that leaves it out rules nothing out either
        skipped = state == "unknown" and any(b.get("x_listed") for b in rec["affected"])
        alt = rec.get("cve_org_affected")
        if alt is not None:
            alt_state, alt_product = versions.affected_by(ver, alt, pcfg["cna_product"])
            if state == "unknown" and not (skipped and alt_state != "affected"):
                state, product, how = alt_state, alt_product, "CVE.org record"
            elif state != "unknown" and alt_state not in ("unknown", state):
                disagree.append(f"{how} lists {ver} as {_word(state)}; {CVE_ORG}'s copy lists it as "
                                f"{_word(alt_state)}: {how} is used")
        if state == "unknown":
            state = versions.affected_by_cpe(ver, rec.get("cpe", []), [cpe_part(c)[1] for c in pcfg.get("cpe", [])])
            how = "NVD CPE data"
            if skipped and state != "affected":
                state = "unknown"
        if ov is not None:
            sc = "Cisco's Software Checker (openVuln)"
            if adv and state == "unaffected" and how.startswith("Cisco CSAF"):
                # openVuln answers per advisory; Cisco's CSAF lists releases per CVE, so a bundled
                # advisory's CVE the CSAF rules out for this release stays ruled out
                disagree.append(f"{sc} lists {ver} under {adv['id']}, which covers several CVEs; {how} lists "
                                f"{ver} as not affected by this one: the CSAF's per-CVE answer is used")
            elif adv:
                if state == "unaffected":
                    disagree.append(f"{sc} lists {ver} as affected ({adv['id']}); {how} lists it as not "
                                    f"affected: {sc} is used")
                state, how = "affected", f"Cisco openVuln API {adv['id']} (Software Checker data)"
            elif state == "affected":
                disagree.append(f"{sc} does not list {ver} for this CVE; {how} lists it as affected: kept as "
                                "affected, check the advisory")
        if disagree:
            stats["disagree"].append(cid)
        if state == "unknown":
            stats["no_version_data"] += 1
            if skipped:
                stats.setdefault("not_listed", []).append(cid)
        ranges = affected_ranges(rec, pcfg, how, ver) if state == "unaffected" else ""
        if ranges:      # no range for this product at all: another product's CVE, not a version rule-out
            stats["ruled_out"].append({"cve": cid, "record": rec, "ruled_out_by": how, "affected": ranges})
        if state == "affected":
            hit = {"cve": cid, "record": rec, "matched_by": how, "product": product, "disagree": disagree}
            if adv:
                if adv.get("sir"):
                    hit["record"] = {**rec, "vendor_severity": {"rating": str(adv["sir"]).strip().capitalize(),
                                                                "source": f"Cisco SIR {adv['id']}"}}
                hit["first_fixed"] = adv.get("first_fixed") or []
            hits.append(hit)
    return hits, stats


def affected_ranges(rec, pcfg, how, version=None):
    """The affected ranges of the version data that decided a call (how, as match names it), in
    words: NVD's CPE ranges, CVE.org's copy, or the record's own (the vendor's) data; those on the
    running version's train first when there are many."""
    if how == "NVD CPE data":
        txt = versions.cpe_ranges_text(rec.get("cpe", []), [cpe_part(c)[1] for c in pcfg.get("cpe", [])])
    else:
        data = rec.get("cve_org_affected") if how == "CVE.org record" else rec.get("affected")
        txt = versions.ranges_text(data or [], pcfg["cna_product"], version)
    return txt      # '' when the data names no affected range for this platform's product


def _word(state):
    return "not affected" if state == "unaffected" else state
