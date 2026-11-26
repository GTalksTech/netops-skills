# ============================================================
# Script:       advisories.py
# Purpose:      Build and read the local advisory cache: which CVEs exist for each network
#               OS in use, which versions they affect, whether they are exploited (CISA KEV),
#               how likely exploitation is (FIRST EPSS), and CISA's SSVC answers.
#               fetch() needs the internet; match() works offline from the cache.
# Sources:      CVE.org records (vendor affected versions, CISA Vulnrichment), NVD API 2.0
#               (finding CVE IDs per product), CISA KEV, FIRST EPSS. Vendor sources first where a
#               platform names one (advisory_source in settings/platforms.yaml): Palo Alto's
#               advisory JSON and Fortinet PSIRT CSAF. CVE.org is the fallback for both.
# Author:       G Talks Tech
# Notes:        Public data only. Nothing about the user's network is sent out: queries name
#               a product (e.g. "FortiOS") or a CVE or advisory ID, never a device, address or version.
# ============================================================
import datetime as dt
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import versions

UA = "Mozilla/5.0 (compatible; netops-skills network-vuln-scan)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_URL = "https://cveawg.mitre.org/api/cve/"
PAN_URL = "https://security.paloaltonetworks.com/json/"
FORTINET_RSS = "https://www.fortiguard.com/rss/ir.xml"
FORTINET_ADVISORY = "https://fortiguard.fortinet.com/psirt/"
# CSAF files are only ever fetched from Fortinet's file store, whatever a page or feed links to.
FORTINET_CSAF = re.compile(r"https://filestore\.fortinet\.com/fortiguard/psirt/csaf_[\w.-]+\.json")
FG_IR = re.compile(r"FG-IR-\d{2}-\d{2,}", re.I)
EXPLOITED = re.compile(r"aware of (?:[\w-]+ ){0,8}exploit|actively exploited|exploited in the wild|"
                       r"(?:limited|malicious|active) exploitation|attempts? to exploit .* in the wild", re.I)
NOT_EXPLOITED = re.compile(r"\bnot (?:aware|seen|observed)\b|\bno (?:known|evidence|reports?)\b|\bunaware\b", re.I)
CVE_ORG = "CVE.org"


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
    return {"source": "Palo Alto advisory JSON", "affected": affected, "cvss": _cvss([cna]), "severity": sev,
            "configurations": " ".join(c.get("value", "") for c in cna.get("configurations", [])),
            "workarounds": work, "sig_ids": _sig_ids(work), "title": cna.get("title"),
            "exploited": exploited_text(*texts),
            "refs": [r["url"] for r in cna.get("references", []) if "url" in r], "record": pan}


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


def from_fortinet_csaf(csaf, cid, product_rx):
    """Fortinet PSIRT CSAF 2.0 for one advisory (one vulnerability entry per CVE and product).
    Only known_affected product IDs count: Fortinet also lists whole trains ('7.2 all versions')
    under known_not_affected. Any expression that cannot be read exactly means None, so the CVE
    falls back to CVE.org rather than matching on a guess."""
    vulns = [v for v in csaf.get("vulnerabilities", []) if v.get("cve") == cid]
    rx = re.compile(product_rx, re.I)
    prods = _csaf_products(csaf.get("product_tree", {}))
    blocks = {}
    for v in vulns:
        for pid in (v.get("product_status") or {}).get("known_affected", []):
            if pid not in prods:
                return None
            name, expr = prods[pid]
            entry = fortinet_versions(expr)
            if entry is None:
                return None
            blocks.setdefault(name, []).append(entry)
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


def fortinet_advisory_id(record):
    """The FG-IR advisory a CVE.org record points to."""
    for r in ((record or {}).get("containers", {}).get("cna", {}).get("references") or []):
        m = FG_IR.search(r.get("url", ""))
        if m:
            return m.group(0).upper()
    return None


class _Fortinet:
    """Finds and caches one CSAF per advisory for a fetch run: RSS first, else the advisory page."""

    def __init__(self, log=print):
        self.lock, self.links, self.docs, self.log = threading.Lock(), None, {}, log

    def csaf(self, aid):
        with self.lock:
            if self.links is None:
                try:
                    body = http_get(FORTINET_RSS)
                    self.links = fortinet_csaf_links(body.decode("utf-8")) if body else {}
                except (OSError, RuntimeError, ET.ParseError) as e:
                    self.links = {}     # the advisory pages still give each CSAF link
                    self.log(f"Fortinet PSIRT RSS unreadable ({e}); using the advisory pages")
            if aid in self.docs:
                return self.docs[aid]
        url = self.links.get(aid)
        if not url:
            page = http_get(FORTINET_ADVISORY + aid)
            url = fortinet_csaf_url_from_page(page.decode("utf-8", "replace")) if page else None
        doc = http_json(url) if url else None
        with self.lock:
            self.docs[aid] = doc
        return doc


def _vendor(source, cid, rec, pcfg, ctx):
    if source == "paloalto_json":
        return from_paloalto_json(http_json(PAN_URL + cid))
    if source == "fortinet_csaf":
        aid = fortinet_advisory_id(rec)
        doc = ctx["fortinet"].csaf(aid) if aid else None
        return from_fortinet_csaf(doc, cid, pcfg.get("cna_product", ".")) if doc else None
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
        out.update({"source": vendor["source"], "affected": vendor["affected"], "cve_org_affected": affected,
                    "refs": list(dict.fromkeys(vendor.get("refs", []) + refs))[:3]})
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
    return out


def fetch(platforms, used, out_dir, only=None, max_age_days=30, log=print):
    """Refresh the cache for the platforms in use. only: list of CVE IDs (for tests/fixtures)."""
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
                ids.update(_nvd_ids({"virtualMatchString": f"cpe:2.3:o:{cpe}"}, key))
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

    wanted = sorted({c for ids in plat_ids.values() for c in ids})
    # vendor sources first (advisory_source in platforms.yaml), for their own platform's CVEs
    vendor_for = {}
    for p in used:
        if platforms[p].get("advisory_source"):
            for cid in plat_ids[p]:
                vendor_for.setdefault(cid, []).append((platforms[p]["advisory_source"], platforms[p]))
    sources = {"vendor": {s: 0 for s in {platforms[p].get("advisory_source") for p in used} - {None}},
               "cve_org_fallback": 0, "errors": []}
    ctx, lock = {"fortinet": _Fortinet(log)}, threading.Lock()
    cutoff = time.time() - max_age_days * 86400

    def fresh(f):
        if not f.exists() or f.stat().st_mtime <= cutoff:
            return False
        try:
            return not json.loads(f.read_text(encoding="utf-8")).get("vendor_retry")
        except (ValueError, UnicodeDecodeError):
            return False

    def get_one(cid):
        f = rec_dir / f"{cid}.json"
        if fresh(f):
            return
        rec = http_json(CVE_URL + cid)
        if rec and rec.get("cveMetadata", {}).get("state") != "PUBLISHED":
            return      # rejected or reserved
        vendor, failed = None, []
        for source, pcfg in vendor_for.get(cid, []):
            try:
                vendor = _vendor(source, cid, rec, pcfg, ctx)
            except (OSError, RuntimeError, ValueError, ET.ParseError) as e:
                failed.append(f"{source} {cid}: {e}"[:200])
            if vendor:
                break
        own = (vendor or {}).pop("record", None)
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
        if failed and not vendor:
            out["vendor_retry"] = True      # the next fetch asks the vendor again
        f.write_text(json.dumps(out), encoding="utf-8")

    log(f"CVE.org: {len(wanted)} records (cached ones younger than {max_age_days} days are kept) ...")
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(get_one, wanted))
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
             "kev": {c: kev[c] for c in wanted if c in kev}, "epss": epss, "sources": sources}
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


def match(device, pcfg, cache):
    """Every cached CVE that affects this device's version. Returns (hits, stats). The record's
    own version data first (the vendor's, where the platform has a vendor source), then CVE.org's
    copy, then NVD CPE data. stats["disagree"]: CVEs where the vendor and CVE.org differ on this
    version (the vendor's answer is used)."""
    hits, stats = [], {"checked": 0, "no_version_data": 0, "disagree": []}
    ver = device.get("version")
    if not ver:
        return hits, stats
    for cid in cache["platform_cves"].get(device["platform"], []):
        rec = cache["records"].get(cid)
        if not rec:
            continue
        stats["checked"] += 1
        state, product = versions.affected_by(ver, rec["affected"], pcfg["cna_product"])
        how = rec.get("source") or "vendor CVE record"     # caches from before the source was kept
        alt = rec.get("cve_org_affected")
        if alt is not None:
            alt_state, alt_product = versions.affected_by(ver, alt, pcfg["cna_product"])
            if state == "unknown":
                state, product, how = alt_state, alt_product, "CVE.org record"
            elif alt_state not in ("unknown", state):
                stats["disagree"].append(cid)
                if state == "affected":
                    how += f" ({CVE_ORG}'s copy lists {ver} as not affected)"
        if state == "unknown":
            state = versions.affected_by_cpe(ver, rec.get("cpe", []), pcfg.get("cpe", []))
            how = "NVD CPE data"
        if state == "unknown":
            stats["no_version_data"] += 1
        if state == "affected":
            hits.append({"cve": cid, "record": rec, "matched_by": how, "product": product})
    return hits, stats
