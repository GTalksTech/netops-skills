# Tests for FortiOS and PAN-OS version matching from each vendor's own machine-readable advisories
# (issue #28): Fortinet PSIRT CSAF and Palo Alto's advisory JSON first, CVE.org as the fallback, and
# every FortiOS and PAN-OS version match an unconfirmed call until the platform has full depth.
# Offline: every vendor and CVE.org response is recorded in tests/fixtures/vendor-advisories
# (fetched 2026-11-26; the FortiGuard advisory pages are excerpts around the CSAF link).
import json
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
REC = FX / "vendor-advisories"
FORTIOS = {"CVE-2022-40684": "FG-IR-22-377", "CVE-2024-21762": "FG-IR-24-015",
           "CVE-2024-26010": "FG-IR-24-036", "CVE-2024-55591": "FG-IR-24-535"}
PANOS = ("CVE-2024-3400", "CVE-2024-0012", "CVE-2024-9474")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def cve_org(cid):
    return load(REC / "cveorg" / f"{cid}.json")


def csaf(aid):
    """Recorded CSAF, saved as FG-IR-YY-NNN.csaf.json (Fortinet's own file names are too long for
    Windows paths)."""
    return load(REC / "fortinet" / f"{aid}.csaf.json")


def fortios_record(cid):
    return advisories.trim(cve_org(cid), vendor=advisories.from_fortinet_csaf(csaf(FORTIOS[cid]), cid, "^FortiOS$"))


def panos_record(cid):
    return advisories.trim(cve_org(cid), vendor=advisories.from_paloalto_json(load(REC / "paloalto" / f"{cid}.json")))


def state(rec, ver, rx):
    return versions.affected_by(ver, rec["affected"], rx)[0]


# ---------- Fortinet PSIRT CSAF ----------
@pytest.mark.parametrize("cid,ver,expect", [
    # FG-IR-24-015 (SSL VPN): ranges >=7.4.0|<=7.4.2 ... fixed in 7.4.3, 7.2.7, 7.0.14
    ("CVE-2024-21762", "7.4.2", "affected"), ("CVE-2024-21762", "7.4.3", "unaffected"),
    ("CVE-2024-21762", "7.2.6", "affected"), ("CVE-2024-21762", "7.2.7", "unaffected"),
    ("CVE-2024-21762", "8.0.1", "unaffected"),
    # FG-IR-24-535: only 7.0.0-7.0.16; '7.2 all versions' is listed as NOT affected
    ("CVE-2024-55591", "7.0.16", "affected"), ("CVE-2024-55591", "7.0.17", "unaffected"),
    ("CVE-2024-55591", "7.2.5", "unaffected"), ("CVE-2024-55591", "7.4.2", "unaffected"),
    # FG-IR-24-036: '6.4 all versions' is affected (no fix on 6.4)
    ("CVE-2024-26010", "6.4.15", "affected"), ("CVE-2024-26010", "7.4.3", "affected"),
    ("CVE-2024-26010", "7.4.4", "unaffected"),
    # FG-IR-22-377: CVE.org names the product "Fortinet FortiOS, FortiProxy, FortiSwitchManager",
    # which the FortiOS product pattern never matched; the CSAF names FortiOS on its own.
    ("CVE-2022-40684", "7.2.1", "affected"), ("CVE-2022-40684", "7.2.2", "unaffected"),
    ("CVE-2022-40684", "6.4.9", "unaffected")])
def test_fortios_versions_from_the_csaf(cid, ver, expect):
    assert state(fortios_record(cid), ver, "^FortiOS$") == expect


def test_fortios_csaf_record_carries_source_severity_workaround_and_exploitation():
    rec = fortios_record("CVE-2024-21762")
    assert rec["source"] == "Fortinet PSIRT CSAF FG-IR-24-015"
    assert rec["vendor_severity"] == {"rating": "Critical", "source": "Fortinet PSIRT FG-IR-24-015"}
    assert rec["workarounds"].startswith("Workaround : disable SSL VPN (disable webmode is NOT a valid workaround)")
    assert "Virtual Patch" in rec["workarounds"]
    assert "exploited in the wild" in rec["vendor_exploited"]
    assert rec["refs"][0] == "https://fortiguard.fortinet.com/psirt/FG-IR-24-015"
    assert rec["title"] == "Out-of-bound Write in sslvpnd"
    # CVE.org's own version data is kept for the fallback
    assert any(b["product"] == "FortiOS" for b in rec["cve_org_affected"])
    assert state(fortios_record("CVE-2024-26010"), "7.4.3", "^FortiOS$") == "affected"
    assert fortios_record("CVE-2024-26010")["vendor_severity"]["rating"] == "Medium"


def test_fortinet_exploitation_wording_is_read():
    # "Fortinet is aware of an instance where this vulnerability was exploited"
    assert fortios_record("CVE-2022-40684")["vendor_exploited"]


def test_fortinet_csaf_for_another_cve_or_product_gives_nothing():
    assert advisories.from_fortinet_csaf(csaf("FG-IR-24-015"), "CVE-2099-0001", "^FortiOS$") is None
    assert advisories.from_fortinet_csaf(csaf("FG-IR-24-015"), "CVE-2024-21762", "^FortiGate-Nope$") is None


def test_fortinet_range_expressions():
    v = advisories.fortinet_versions
    assert v(">=7.4.0|<=7.4.2") == {"version": "7.4.0", "lessThanOrEqual": "7.4.2", "status": "affected"}
    assert v(" 6.4 all versions") == {"version": "6.4.x", "status": "affected"}
    assert v("7.2.0") == {"version": "7.2.0", "status": "affected"}
    assert v("<7.0.5") == {"version": "0", "lessThan": "7.0.5", "status": "affected"}
    assert v(">7.0.5|<=7.0.9") is None            # an exclusive start is not a CVE 5 range: fall back
    assert v("7.0 some versions") is None


def test_unreadable_fortinet_range_falls_back_to_cve_org():
    doc = csaf("FG-IR-24-015")
    for b in doc["product_tree"]["branches"][0]["branches"][0]["branches"]:
        b["name"] = "FortiOS/7.4 early builds"
    assert advisories.from_fortinet_csaf(doc, "CVE-2024-21762", "^FortiOS$") is None


def test_rss_and_advisory_page_give_csaf_links():
    rss = (REC / "fortinet" / "ir.xml").read_text(encoding="utf-8")
    links = advisories.fortinet_csaf_links(rss)
    assert links["FG-IR-26-273"] == ("https://filestore.fortinet.com/fortiguard/psirt/csaf_unauthenticated-adjacent-"
                                     "command-execution-via-ha_fg-ir-26-273.json")
    assert len(links) >= 40
    page = (REC / "fortinet" / "FG-IR-24-015.html").read_text(encoding="utf-8")
    assert advisories.fortinet_csaf_url_from_page(page) == \
        "https://filestore.fortinet.com/fortiguard/psirt/csaf_out-of-bound-write-in-sslvpnd_fg-ir-24-015.json"
    # a link on any other host is never followed
    assert advisories.fortinet_csaf_url_from_page(page.replace("filestore.fortinet.com", "evil.example")) is None


def test_advisory_id_from_the_cve_record():
    assert advisories.fortinet_advisory_id(cve_org("CVE-2022-40684")) == "FG-IR-22-377"
    assert advisories.fortinet_advisory_id(cve_org("CVE-2024-3400")) is None


# ---------- Palo Alto advisory JSON ----------
def test_panos_record_from_the_vendor_json_keeps_cisa_data():
    rec = panos_record("CVE-2024-3400")
    assert rec["source"] == "Palo Alto advisory JSON"
    assert rec["vendor_severity"] == {"rating": "Critical", "urgency": "Red", "source": "Palo Alto Networks"}
    assert rec["cvss"]["version"] == "4.0"            # Palo Alto's own score; CVE.org's copy has 3.1
    assert rec["configurations"].startswith("This issue is applicable only to PAN-OS 10.2")
    assert {"95187", "95189", "95191"} <= set(rec["sig_ids"])
    assert rec["ssvc"]["automatable"] == "yes"        # CISA Vulnrichment comes from CVE.org
    assert rec["vendor_exploited"]
    assert state(rec, "10.2.7-h3", "^PAN-OS$") == "affected"
    assert state(rec, "10.2.7-h8", "^PAN-OS$") == "unaffected"


def test_vendor_not_aware_of_exploitation_is_not_exploited():
    t = advisories.exploited_text
    assert t("Fortinet is aware of an instance where this vulnerability was exploited.").startswith("Fortinet is")
    assert panos_record("CVE-2024-3400")["vendor_exploited"].startswith("Palo Alto Networks is aware")
    assert t("Palo Alto Networks is not aware of any malicious exploitation of this issue.") is None
    assert t("Juniper SIRT is not aware of any malicious exploitation of this vulnerability.") is None
    assert t("A flaw. Palo Alto Networks is aware of an increasing number of attacks that leverage the "
             "exploitation of this vulnerability.").startswith("Palo Alto Networks is aware")
    # a denial in one sentence does not hide an admission in the next
    assert t("We were not aware of this at first. Cisco is aware of active exploitation.") == \
        "Cisco is aware of active exploitation."


# ---------- fetch: vendor first, CVE.org fallback (seam 2, offline) ----------
class FakeNet:
    """Serves the recorded responses by URL. down: URL prefixes that fail like a dead link."""

    def __init__(self, down=()):
        self.down, self.seen = tuple(down), []

    def get(self, url, headers=None, tries=4):
        self.seen.append(url)
        if url.startswith(self.down):
            raise RuntimeError(f"{url}: URLError (after 4 tries)")
        if url == advisories.KEV_URL:
            return json.dumps({"catalogVersion": "2026.11.26", "vulnerabilities": [
                {"cveID": "CVE-2024-21762", "vendorProject": "Fortinet", "product": "FortiOS",
                 "vulnerabilityName": "Fortinet FortiOS Out-of-Bound Write", "dateAdded": "2024-02-09"}]}).encode()
        if url.startswith(advisories.EPSS_URL):
            return b'{"data": []}'
        if url.startswith(advisories.CVE_URL):
            f = REC / "cveorg" / f"{url.rsplit('/', 1)[1]}.json"
        elif url.startswith(advisories.PAN_URL):
            f = REC / "paloalto" / f"{url.rsplit('/', 1)[1]}.json"
        elif url == advisories.FORTINET_RSS:
            f = REC / "fortinet" / "ir.xml"
        elif url.startswith(advisories.FORTINET_ADVISORY):
            f = REC / "fortinet" / f"{url.rsplit('/', 1)[1]}.html"
        elif url.startswith("https://filestore.fortinet.com/fortiguard/psirt/"):
            f = REC / "fortinet" / f"{advisories.FG_IR.search(url).group(0).upper()}.csaf.json"
        else:
            raise AssertionError(f"unexpected URL {url}")
        return f.read_bytes() if f.exists() else None


def fetch(tmp_path, monkeypatch, net, cves):
    monkeypatch.setattr(advisories, "http_get", net.get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    platforms = vulnscan.load_platforms()
    out = tmp_path / "adv"
    idx = advisories.fetch(platforms, ["fortinet", "paloalto_panos"], out, only=cves, log=lambda *a: None)
    return idx, {f.stem: load(f) for f in (out / "cve").glob("*.json")}


def test_fetch_takes_vendor_data_first(tmp_path, monkeypatch):
    net = FakeNet()
    idx, recs = fetch(tmp_path, monkeypatch, net, list(FORTIOS) + list(PANOS))
    for cid, aid in FORTIOS.items():
        assert recs[cid]["source"] == f"Fortinet PSIRT CSAF {aid}", cid
    for cid in PANOS:
        assert recs[cid]["source"] == "Palo Alto advisory JSON", cid
    assert idx["sources"] == {"vendor": {"fortinet_csaf": 4, "paloalto_json": 3}, "cve_org_fallback": 0, "errors": []}
    # the RSS is read once; old advisories are not in it, so their pages give the CSAF link
    assert net.seen.count(advisories.FORTINET_RSS) == 1
    assert advisories.FORTINET_ADVISORY + "FG-IR-24-015" in net.seen
    # each CSAF is read once even when an advisory covers several CVEs
    assert len([u for u in net.seen if "filestore" in u]) == len(set(u for u in net.seen if "filestore" in u))


def test_fetch_falls_back_to_cve_org_when_the_vendor_is_down_and_retries_next_time(tmp_path, monkeypatch):
    net = FakeNet(down=("https://filestore.fortinet.com/", advisories.PAN_URL))
    idx, recs = fetch(tmp_path, monkeypatch, net, ["CVE-2024-21762", "CVE-2024-3400"])
    assert recs["CVE-2024-21762"]["source"] == recs["CVE-2024-3400"]["source"] == "CVE.org"
    assert recs["CVE-2024-21762"]["vendor_retry"] and recs["CVE-2024-3400"]["vendor_retry"]
    assert idx["sources"]["cve_org_fallback"] == 2 and idx["sources"]["errors"]
    # CVE.org's ranges still match
    assert state(recs["CVE-2024-21762"], "7.4.2", "^FortiOS$") == "affected"
    # next run with the vendor back: the young cached record is refreshed because it needs a retry
    idx, recs = fetch(tmp_path, monkeypatch, FakeNet(), ["CVE-2024-21762", "CVE-2024-3400"])
    assert recs["CVE-2024-21762"]["source"] == "Fortinet PSIRT CSAF FG-IR-24-015"
    assert recs["CVE-2024-3400"]["source"] == "Palo Alto advisory JSON"
    assert "vendor_retry" not in recs["CVE-2024-21762"]


def test_match_falls_back_to_cve_org_version_data():
    rec = fortios_record("CVE-2024-21762")
    rec["affected"] = [{"product": "FortiProxy", "versions": [], "defaultStatus": "unaffected"}]
    cache = {"platform_cves": {"fortinet": ["CVE-2024-21762"]}, "records": {"CVE-2024-21762": rec}}
    hits, _ = advisories.match({"platform": "fortinet", "version": "7.4.2"}, {"cna_product": "^FortiOS$"}, cache)
    assert [h["matched_by"] for h in hits] == ["CVE.org record"]


def test_match_says_when_cve_org_disagrees():
    # CVE.org's copy of CVE-2024-3400 lists 10.2.7-h8 as affected; Palo Alto lists it as fixed.
    rec = panos_record("CVE-2024-3400")
    cache = {"platform_cves": {"paloalto_panos": ["CVE-2024-3400"]}, "records": {"CVE-2024-3400": rec}}
    pcfg = {"cna_product": "^PAN-OS$"}
    hits, stats = advisories.match({"platform": "paloalto_panos", "version": "10.2.7-h8"}, pcfg, cache)
    assert hits == [] and stats["disagree"] == ["CVE-2024-3400"]
    hits, stats = advisories.match({"platform": "paloalto_panos", "version": "10.2.7-h3"}, pcfg, cache)
    assert hits[0]["matched_by"] == "Palo Alto advisory JSON" and stats["disagree"] == []


# ---------- the call at depth: version ----------
def test_depth_version_call_rules():
    import applicability
    pcfg = {"depth": "version", "vendor": "Fortinet", "features": {"sslvpn": "ssl.?vpn"}}
    rec = {"id": "CVE-2026-99010", "title": "Flaw in sslvpnd", "description": "", "refs": []}
    off = {"version": "7.4.2", "features": {"sslvpn": {"state": "off", "detail": "no SSL VPN", "evidence": []}}}
    conds = {"features": {"sslvpn": {"check": ["show vpn ssl settings"]}}, "by_cve": {}, "config_check": ["show"]}
    c = applicability.call(rec, off, pcfg, conds, {"sslvpn": "SSL VPN"})
    assert c["status"] == "unconfirmed" and c["lead"] == "not affected"
    assert c["proof"]["condition"].endswith("SSL VPN looks off: no SSL VPN")
    assert c["check_commands"] == ["show vpn ssl settings"]
    # no feature named: the whole-config command, no lead
    rec2 = {**rec, "title": "Flaw in something else"}
    c = applicability.call(rec2, off, pcfg, conds, {})
    assert c["status"] == "unconfirmed" and c["check_commands"] == ["show"]
    assert "suggests" not in c["proof"]["condition"] and "lead" not in c
    # the advisory names no condition at all: affected on version alone, even at depth: version
    conds["by_cve"] = {rec2["id"]: {"id": "FG-IR-26-999", "features": [], "url": "https://x"}}
    assert applicability.call(rec2, off, pcfg, conds, {})["status"] == "affected"


# ---------- the scan: every FortiOS and PAN-OS match is unconfirmed (seam 1) ----------
@pytest.fixture(scope="module")
def rep(tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    shutil.copytree(FX / "advisories", out / "advisories")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(out), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), default=str))


def entries(rep, device):
    return [(sec, f["id"], x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
            if f.get("type", "cve") == "cve" for x in f["devices"] if x["device"] == device]


def test_panos_matches_are_all_unconfirmed(rep):
    got = entries(rep, "pa-fw-01")
    assert got
    assert {sec for sec, _, _ in got} == {"unconfirmed"}, [(s, c) for s, c, _ in got]
    for _, cid, x in got:
        assert x["status"] == "unconfirmed"
        # a cache from before the scan kept the vendor's text: the model has not judged it yet
        # (the run-time path, issue #60: test_lab_tested.py)
        assert x["proof"]["condition"].startswith("not judged yet"), (cid, x["proof"]["condition"])
        assert "version match only" not in x["proof"]["condition"]
        assert x["check_commands"] and x["conditions"] and x["workaround"], cid


def test_fortios_calls_at_full_depth_on_the_sample_firewall(rep):
    """Issue #34: the sample fw-01 (FortiOS 7.4.2) matches two cached CVEs, each decided by its
    vendor condition against show.txt, checked by hand:
    - CVE-2024-21762 (FG-IR-24-015, sslvpnd): 'config vpn ssl settings' has 'set source-interface
      "wan1"' and no 'set status disable': affected, and wan1 has 'set role wan'.
    - CVE-2024-26010 (FG-IR-24-036, fgfmd): no interface has fgfm in its allowaccess (wan1 and
      internal: ping https ssh; iot and servers: ping): not affected."""
    got = {cid: (sec, x) for sec, cid, x in entries(rep, "fw-01")}
    assert {cid: sec for cid, (sec, _) in got.items()} == {"CVE-2024-21762": "findings",
                                                         "CVE-2024-26010": "not_affected"}
    sec, x = got["CVE-2024-21762"]
    assert x["status"] == "affected" and x["matched_by"] == "Fortinet PSIRT CSAF FG-IR-24-015"
    assert x["proof"]["condition"] == "SSL VPN is on: SSL VPN listens on wan1"
    assert x["proof"]["lines"] == ["config vpn ssl settings", "set source-interface wan1"]
    assert x["proof"]["basis"] == "vendor advisory condition (conditions.yaml)"
    assert x["inputs"]["publicly_exposed"] and x["priority"] == "P1" and "lead" not in x
    sec, x = got["CVE-2024-26010"]
    assert x["status"] == "not affected" and x["feature_off"] and "lead" not in x
    assert x["proof"]["condition"].startswith("FortiManager access (fgfm) is off: no interface allows fgfm")
    assert x["proof"]["lines"] == ["wan1: set allowaccess ping https ssh", "internal: set allowaccess ping https ssh",
                                   "iot: set allowaccess ping", "servers: set allowaccess ping"]
    f = next(f for f in rep["findings"] if f["id"] == "CVE-2024-21762")
    assert f["links"]["advisory"] == "https://fortiguard.fortinet.com/psirt/FG-IR-24-015"


def test_panos_unconfirmed_call_has_vendor_condition_and_check_commands(rep):
    x = next(x for _, cid, x in entries(rep, "pa-fw-01") if cid == "CVE-2024-3400")
    assert x["matched_by"] == "Palo Alto advisory JSON"
    assert x["conditions"].startswith("This issue is applicable only to PAN-OS 10.2")
    assert x["check_commands"] == ["show config running | match global-protect"]
    assert x["workaround"].startswith("Recommended Mitigation")
    f = next(f for f in rep["unconfirmed"] if f["id"] == "CVE-2024-3400")
    assert f["links"]["advisory"] == "https://security.paloaltonetworks.com/CVE-2024-3400"
