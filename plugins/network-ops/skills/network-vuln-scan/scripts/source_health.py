# ============================================================
# Script:       source_health.py
# Purpose:      Monthly health check of every advisory source the vulnerability scan reads (issue
#               #39). Each source is fetched live and read with the scan's own reader
#               (advisories.py) on one known advisory, so a moved or dead source shows up here
#               before a scan quietly falls back to CVE.org. Run by
#               .github/workflows/advisory-health.yml, which opens ONE issue on a failure.
# Author:       G Talks Tech
# Notes:        Public data only, no secrets: Cisco's openVuln API needs the user's key, so only its
#               token service is checked for an answer. Sources and their keys: research/sources.md.
#   check --json F --markdown F   fetch every source, write the results (exit 0 once written)
#   plan --results F --issues F --body F [--run-url U]
#                                 print "create", "comment N", "close N" or "none" for the tracking
#                                 issue, and write the issue text to --body
#   status --results F            exit 1 when any source failed (or no results were written)
# ============================================================
import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

import advisories

ISSUE_TITLE = "Advisory source health check failed"
ISSUE_LABEL = "advisory-source-health"
HERE = Path(__file__).resolve().parent
SOURCES_MD = "plugins/network-ops/skills/network-vuln-scan/research/sources.md"
WORKFLOW = "advisory-health.yml"

# One known advisory per source: old enough to stay published, recorded in
# tests/fixtures/vendor-advisories so the probes are tested offline on the real files.
CID = "CVE-2024-3400"                                      # PAN-OS GlobalProtect; in the KEV
FORTINET = ("FG-IR-24-015", "CVE-2024-21762")              # FortiOS SSL VPN
ARUBA = ("HPESBNW04888", "CVE-2025-37155")                 # AOS-CX
SONICWALL = ("SNWLID-2024-0015", "CVE-2024-40766")         # SonicOS access control
CISCO = ("cisco-sa-iosxe-webui-privesc-j22SaA4z", "CVE-2023-20198")    # IOS XE web UI


class SourceFailed(Exception):
    """The source answered, but not with what the scan needs."""


def _body(get, url):
    body = get(url)
    if body is None:
        raise SourceFailed(f"HTTP 404 (not found): {url}")
    return body


def _json(get, url):
    try:
        return json.loads(_body(get, url).decode("utf-8"))
    except ValueError as e:
        raise SourceFailed(f"not JSON ({e.__class__.__name__}): {url}") from None


def _rx(platforms, name):
    try:
        return platforms[name]["cna_product"]
    except (KeyError, TypeError):
        raise SourceFailed(f"platform {name} has no cna_product in settings/platforms.yaml") from None


def _read(found, what):
    """A reader's answer, or a failure saying the reader got nothing from a file that did arrive."""
    if not found:
        raise SourceFailed(f"fetched, but the scan's reader found no {what} in it: the format may have changed")
    return found


# ---------- probes: each returns a one-line detail on success, raises on failure ----------
def cve_org(get, post, platforms):
    rec = _json(get, advisories.CVE_URL + CID)
    _read((rec.get("containers") or {}).get("cna", {}).get("affected"), f"affected versions for {CID}")
    return f"{CID} record read"


def nvd(get, post, platforms):
    data = _json(get, f"{advisories.NVD_URL}?{urllib.parse.urlencode({'cveId': CID})}")
    ids = [v.get("cve", {}).get("id") for v in data.get("vulnerabilities") or []]
    _read(CID in ids, f"{CID}")
    return f"{CID} found"


def cisa_kev(get, post, platforms):
    data = _json(get, advisories.KEV_URL)
    ids = {v.get("cveID") for v in data.get("vulnerabilities") or []}
    _read(CID in ids, f"KEV entry for {CID}")
    return f"{len(ids)} entries, {CID} among them"


def first_epss(get, post, platforms):
    data = _json(get, advisories.EPSS_URL + CID)
    row = next((d for d in data.get("data") or [] if d.get("cve") == CID), None)
    _read(row and row.get("epss") not in (None, ""), f"EPSS score for {CID}")
    return f"{CID} EPSS {row['epss']}"


def paloalto_json(get, post, platforms):
    _read(advisories.from_paloalto_json(_json(get, advisories.PAN_URL + CID)), f"PAN-OS versions for {CID}")
    return f"{CID} read"


def fortinet_rss(get, post, platforms):
    body = _body(get, advisories.FORTINET_RSS)
    try:
        links = advisories.fortinet_csaf_links(body.decode("utf-8"))
    except ET.ParseError as e:
        raise SourceFailed(f"RSS is not XML ({e})") from None
    _read(links, "CSAF links")
    return f"{len(links)} advisories with a CSAF link"


def fortinet_csaf(get, post, platforms):
    aid, cid = FORTINET
    page = _body(get, advisories.FORTINET_ADVISORY + aid).decode("utf-8", "replace")
    url = advisories.fortinet_csaf_url_from_page(page)
    if not url:
        raise SourceFailed(f"advisory page {aid} has no CSAF link on filestore.fortinet.com")
    _read(advisories.from_fortinet_csaf(_json(get, url), cid, _rx(platforms, "fortinet")), f"FortiOS versions for {cid}")
    return f"{aid} page and CSAF read"


def aruba_index(get, post, platforms):
    index = _body(get, advisories.ARUBA_CSAF + "index.txt").decode("utf-8", "replace")
    _read(advisories.aruba_csaf_path(index, ARUBA[0]), f"entry for {ARUBA[0]}")
    return f"{len(index.splitlines())} lines, {ARUBA[0]} listed"


def aruba_csaf(get, post, platforms):
    aid, cid = ARUBA
    index = _body(get, advisories.ARUBA_CSAF + "index.txt").decode("utf-8", "replace")
    path = _read(advisories.aruba_csaf_path(index, aid), f"entry for {aid} in index.txt")
    _read(advisories.from_aruba_csaf(_json(get, advisories.ARUBA_CSAF + path), cid, _rx(platforms, "aruba_aoscx")),
          f"AOS-CX versions for {cid}")
    return f"{aid} read"


def sonicwall_list(get, post, platforms):
    aid, cid = SONICWALL
    ids = advisories.sonicwall_advisory_ids(_json(get, advisories.SNWL_LIST))
    _read(ids.get(cid) == aid, f"{cid} -> {aid}")
    return f"{len(ids)} CVEs listed, {cid} -> {aid}"


def sonicwall_detail(get, post, platforms):
    aid, cid = SONICWALL
    _read(advisories.from_sonicwall(_json(get, advisories.SNWL_DETAIL + aid), cid), f"SonicOS versions for {cid}")
    return f"{aid} read"


def cisco_csaf(get, post, platforms):
    aid, cid = CISCO
    doc = _json(get, advisories.CISCO_CSAF.format(id=aid))
    found = advisories.from_cisco_csaf(doc, cid, _rx(platforms, "cisco_ios"))
    _read(found and found.get("affected"), f"IOS XE releases for {cid}")
    return f"{aid} read"


def cisco_openvuln_token(get, post, platforms):
    """openVuln needs the user's key, which CI never has. Ask the token service with no key: a
    refusal (400, 401, 403) proves it is there and answering; a 404 or 5xx means it moved or is down."""
    status = post(advisories.OPENVULN_TOKEN, {"grant_type": "client_credentials"})
    if status in (400, 401, 403):
        return f"token service answered HTTP {status} without a key; advisories not read (needs a key)"
    raise SourceFailed(f"token service answered HTTP {status}, expected a refusal (400/401/403): "
                       f"{advisories.OPENVULN_TOKEN}")


# advisory_source: the settings/platforms.yaml value a probe stands for. Every configured
# advisory_source needs at least one probe, or the run fails. To add a vendor source (Check Point
# in v1.1, issue #32): write its reader in advisories.py, record one advisory in
# tests/fixtures/vendor-advisories, add a probe here and its row in research/sources.md.
PROBES = [
    {"probe": "cve-org", "source": "cve-org-api", "vendor": "All (fallback)", "url": advisories.CVE_URL, "run": cve_org},
    {"probe": "nvd", "source": "nvd-api", "vendor": "All (CVE discovery)", "url": advisories.NVD_URL, "run": nvd},
    {"probe": "cisa-kev", "source": "cisa-kev", "vendor": "All (exploited)", "url": advisories.KEV_URL, "run": cisa_kev},
    {"probe": "first-epss", "source": "first-epss", "vendor": "All (EPSS)", "url": advisories.EPSS_URL, "run": first_epss},
    {"probe": "paloalto-json", "source": "panw-json", "vendor": "Palo Alto Networks", "url": advisories.PAN_URL,
     "advisory_source": "paloalto_json", "run": paloalto_json},
    {"probe": "fortinet-rss", "source": "fortinet-psirt", "vendor": "Fortinet", "url": advisories.FORTINET_RSS,
     "advisory_source": "fortinet_csaf", "run": fortinet_rss},
    {"probe": "fortinet-csaf", "source": "fortinet-psirt", "vendor": "Fortinet", "url": advisories.FORTINET_ADVISORY,
     "advisory_source": "fortinet_csaf", "run": fortinet_csaf},
    {"probe": "aruba-index", "source": "hpe-aruba-csaf", "vendor": "HPE Aruba Networking",
     "url": advisories.ARUBA_CSAF + "index.txt", "advisory_source": "hpe_aruba_csaf", "run": aruba_index},
    {"probe": "aruba-csaf", "source": "hpe-aruba-csaf", "vendor": "HPE Aruba Networking", "url": advisories.ARUBA_CSAF,
     "advisory_source": "hpe_aruba_csaf", "run": aruba_csaf},
    {"probe": "sonicwall-list", "source": "sonicwall-psirt", "vendor": "SonicWall", "url": advisories.SNWL_LIST,
     "advisory_source": "sonicwall_psirt", "run": sonicwall_list},
    {"probe": "sonicwall-detail", "source": "sonicwall-psirt", "vendor": "SonicWall", "url": advisories.SNWL_DETAIL,
     "advisory_source": "sonicwall_psirt", "run": sonicwall_detail},
    {"probe": "cisco-csaf", "source": "cisco-csaf", "vendor": "Cisco", "url": advisories.CISCO_CSAF,
     "advisory_source": "cisco_csaf", "run": cisco_csaf},
    {"probe": "cisco-openvuln-token", "source": "cisco-openvuln", "vendor": "Cisco", "url": advisories.OPENVULN_TOKEN,
     "openvuln": True, "run": cisco_openvuln_token},
]


def _wanted(probe, configured, openvuln):
    if probe.get("advisory_source"):
        return probe["advisory_source"] in configured
    if probe.get("openvuln"):
        return openvuln
    return True


def run(get, post, platforms):
    """One result per probe for the sources settings/platforms.yaml uses (the shared sources always),
    plus a failure for any configured advisory_source no probe covers."""
    configured = {c.get("advisory_source") for c in platforms.values() if isinstance(c, dict)} - {None}
    openvuln = any(isinstance(c, dict) and c.get("openvuln_os") for c in platforms.values())
    out = []
    for p in PROBES:
        if not _wanted(p, configured, openvuln):
            continue
        res = {k: p[k] for k in ("probe", "source", "vendor", "url")}
        try:
            res.update(status="pass", detail=p["run"](get, post, platforms))
        except Exception as e:     # noqa: BLE001: any failure of one source is that source's result
            detail = str(e) if isinstance(e, SourceFailed) else f"{type(e).__name__}: {e}"
            res.update(status="fail", detail=detail[:300])
        out.append(res)
    probed = {p.get("advisory_source") for p in PROBES}
    for src in sorted(configured - probed):
        out.append({"probe": f"{src}-no-probe", "source": src, "vendor": "?", "url": "",
                    "status": "fail", "detail": f"no health probe for advisory_source {src} in settings/platforms.yaml: "
                                                "add one to PROBES in scripts/source_health.py"})
    return out


# ---------- live fetching (CI) ----------
def live_get(url):
    return advisories.http_get(url, tries=3)


def live_post(url, fields):
    """HTTP status of a form POST. Only the status is kept: the body is not read."""
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), method="POST",
                                 headers={"User-Agent": advisories.UA, "Accept": "application/json",
                                          "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def load_platforms():
    import yaml
    return yaml.safe_load((HERE.parent / "settings" / "platforms.yaml").read_text(encoding="utf-8")) or {}


# ---------- report and issue text ----------
def _cell(text):
    """Table-safe: no pipes, newlines or backticks from an error message."""
    return re.sub(r"\s+", " ", str(text or "")).replace("|", "/").replace("`", "'").strip()


def markdown(results):
    rows = ["| Result | Probe | Vendor | Source key | URL | Detail |", "|---|---|---|---|---|---|"]
    for r in sorted(results, key=lambda r: (r.get("status") == "pass", str(r.get("probe")))):
        cells = ["PASS" if r.get("status") == "pass" else "FAIL"] + \
                [_cell(r.get(k)) for k in ("probe", "vendor", "source", "url", "detail")]
        rows.append("| " + " | ".join(cells) + " |")
    return "\n".join(rows) + "\n"


def issue_body(results, action, run_url=""):
    """(action, issue text) for plan()'s answer."""
    today = dt.date.today().isoformat()
    run = f"\n\nRun: {run_url}" if run_url else ""
    if not results:
        table = "The check did not finish, so no source was read. See the run log."
    else:
        table = markdown(results)
    if action[0] == "close":
        return action, f"All {len(results)} sources pass on {today}. Closing.\n\n{table}{run}\n"
    failed = [r["probe"] for r in results or [] if r.get("status") != "pass"]
    head = (f"Still failing on {today}: {', '.join(failed) or 'the check itself'}." if action[0] == "comment" else
            f"The monthly advisory source health check failed on {today}: {', '.join(failed) or 'the check itself'}.\n\n"
            "A failed source means the vulnerability scan falls back to CVE.org (or loses the data) for that "
            "vendor until it is fixed. Find the new location, update the URL in "
            "`plugins/network-ops/skills/network-vuln-scan/scripts/advisories.py`, its row in "
            f"`{SOURCES_MD}`, and the recorded advisory in `tests/fixtures/vendor-advisories`. "
            f"Re-run by hand: Actions > Advisory source health > Run workflow, or `gh workflow run {WORKFLOW}`. "
            "This issue closes itself on the next clean run.")
    return action, f"{head}\n\n{table}{run}\n"


# ---------- the per-vendor source table (research/sources.md) ----------
def vendor_sources(path):
    """Vendor -> [sources] from the 'Advisory sources per vendor' table in research/sources.md."""
    text = Path(path).read_text(encoding="utf-8")
    m = re.search(r"^## Advisory sources per vendor\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    out = {}
    for line in (m.group(1) if m else "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2 or not line.startswith("|") or cells[0] in ("Vendor", "") or set(cells[0]) <= {"-"}:
            continue
        out[cells[0]] = [s.strip() for s in re.split(r";|<br>", cells[1]) if s.strip() and s.strip() != "-"]
    return out


# ---------- command line ----------
def _load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Advisory source health check (issue #39)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--json", required=True)
    c.add_argument("--markdown", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--results", required=True)
    p.add_argument("--issues", required=True)
    p.add_argument("--body", required=True)
    p.add_argument("--run-url", default="")
    s = sub.add_parser("status")
    s.add_argument("--results", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "check":
        results = run(live_get, live_post, load_platforms())
        Path(a.json).write_text(json.dumps(results, indent=2), encoding="utf-8")
        Path(a.markdown).write_text("## Advisory source health\n\n" + markdown(results), encoding="utf-8")
        print(markdown(results))
        return 0
    if a.cmd == "plan":
        results = _load(a.results)
        action = plan(results, _load(a.issues) or [])
        _, body = issue_body(results, action, a.run_url)
        Path(a.body).write_text(body, encoding="utf-8")
        print(action[0] if action[1] is None else f"{action[0]} {action[1]}")
        return 0
    results = _load(a.results)
    failed = [r["probe"] for r in results or [] if r.get("status") != "pass"]
    if not results or failed:
        print(f"Advisory sources failing: {', '.join(failed) or 'no results written'}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())


# ---------- the tracking issue: one, never duplicates ----------
def _failed(results):
    """No results (the check crashed) counts as a failure."""
    return not results or any(r.get("status") != "pass" for r in results)


def _ours(issue):
    return issue.get("title") == ISSUE_TITLE or ISSUE_LABEL in {l.get("name") for l in issue.get("labels") or []}


def plan(results, open_issues):
    """(action, issue number) for the tracking issue: create on a first failure, comment on the open
    one (the oldest, should there be two) on a later failure, close it on a clean run, else none.
    An open issue counts as ours by its title or its label, so editing one of them does not make
    the next failure open a duplicate."""
    ours = sorted(i["number"] for i in open_issues or [] if _ours(i))
    if _failed(results):
        return ("comment", ours[0]) if ours else ("create", None)
    return ("close", ours[0]) if ours else ("none", None)
