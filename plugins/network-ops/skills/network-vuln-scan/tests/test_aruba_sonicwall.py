# Tests for AOS-CX, ArubaOS-Switch, ArubaOS 8/10 (Aruba wireless) and SonicOS version matching from
# each vendor's own advisories (issue #29): HPE Aruba Networking CSAF and SonicWall's PSIRT JSON
# first, CVE.org as the fallback; every match waits for the model's call (issue #60, test_lab_tested.py)
# Offline: every response is recorded in tests/fixtures/vendor-advisories (fetched
# 2026-11-26; aruba/ files renamed to the advisory ID, sonicwall/list.json cut to the SonicOS
# advisories).
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402

REC = HERE / "fixtures" / "vendor-advisories"
PLATFORMS = vulnscan.load_platforms()
CX, SW, AOS, SNWL = (PLATFORMS[p]["cna_product"] for p in ("aruba_aoscx", "hp_procurve", "aruba_os", "sonicwall_sonicos"))
ARUBA = {"CVE-2025-37155": ("HPESBNW04888", CX), "CVE-2026-73749": ("HPESBNW05134", CX),
         "CVE-2023-39267": ("ARUBA-PSA-2023-013", SW), "CVE-2026-76742": ("HPESBNW05156", SW),
         "CVE-2025-37168": ("HPESBNW04987", AOS), "CVE-2025-37169": ("HPESBNW04987", AOS)}
SONICWALL = {"CVE-2024-40766": "SNWLID-2024-0015", "CVE-2024-53704": "SNWLID-2025-0003",
             "CVE-2025-40601": "SNWLID-2025-0016", "CVE-2026-19868": "SNWLID-2026-0014"}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def cve_org(cid):
    return load(REC / "cveorg" / f"{cid}.json")


def aruba_record(cid):
    aid, rx = ARUBA[cid]
    return advisories.trim(cve_org(cid), vendor=advisories.from_aruba_csaf(load(REC / "aruba" / f"{aid}.json"), cid, rx))


def sonicwall_record(cid):
    return advisories.trim(cve_org(cid), vendor=advisories.from_sonicwall(load(REC / "sonicwall" / f"{SONICWALL[cid]}.json"), cid))


def state(rec, ver, rx):
    return versions.affected_by(ver, rec["affected"], rx)[0]


# ---------- HPE Aruba CSAF ----------
@pytest.mark.parametrize("cid,ver,expect", [
    # AOS-CX, HPESBNW04888: >=10.16.0000|<=10.16.1000 ... the platform prefix (FL., GL.) is not the version
    ("CVE-2025-37155", "FL.10.16.1000", "affected"), ("CVE-2025-37155", "FL.10.16.1010", "unaffected"),
    ("CVE-2025-37155", "GL.10.10.1160", "affected"), ("CVE-2025-37155", "10.13.1100", "unaffected"),
    # AOS-CX, HPESBNW05134 (fixed 10.17.1030)
    ("CVE-2026-73749", "FL.10.17.1021", "affected"), ("CVE-2026-73749", "FL.10.17.1030", "unaffected"),
    ("CVE-2026-73749", "FL.10.19.0001", "unaffected"),
    # ArubaOS-Switch, ARUBA-PSA-2023-013: hardware trains kept in HPE's ranges
    ("CVE-2023-39267", "WC.16.10.0012", "affected"), ("CVE-2023-39267", "KB.16.11.0012", "affected"),
    ("CVE-2023-39267", "KB.16.11.0013", "unaffected"), ("CVE-2023-39267", "KA.16.04.0025", "affected"),
    ("CVE-2023-39267", "KA.16.04.0026", "unaffected"), ("CVE-2023-39267", "YA.16.09.0030", "affected"),
    # 16.10 for WB is listed on its own (<=WB.16.10.0023); the KB/WC/... 16.10 range does not cover WB
    ("CVE-2023-39267", "WB.16.10.0023", "affected"), ("CVE-2023-39267", "WB.16.10.0024", "unaffected"),
    # ArubaOS-Switch, HPESBNW05156
    ("CVE-2026-76742", "WC.16.11.0031", "affected"), ("CVE-2026-76742", "WC.16.11.0032", "unaffected"),
    # ArubaOS, HPESBNW04987: CVE-2025-37168 is AOS-8 only, CVE-2025-37169 AOS-10 only
    ("CVE-2025-37168", "8.10.0.20", "affected"), ("CVE-2025-37168", "8.10.0.21", "unaffected"),
    ("CVE-2025-37168", "8.12.0.3", "affected"), ("CVE-2025-37168", "10.4.1.5", "unaffected"),
    ("CVE-2025-37169", "10.4.1.9", "affected"), ("CVE-2025-37169", "10.4.1.10", "unaffected"),
    ("CVE-2025-37169", "8.10.0.20", "unaffected")])
def test_aruba_versions_from_the_csaf(cid, ver, expect):
    assert state(aruba_record(cid), ver, ARUBA[cid][1]) == expect


def test_arubaos_switch_train_prefixes_are_normalized():
    v = advisories.aruba_versions
    assert v("vers:semver/>=KB/WC/YA/YB/YC.16.11.0000|<=KB/WC/YA/YB/YC.16.11.0012") == \
        {"version": "16.11.0000", "lessThanOrEqual": "16.11.0012", "x_trains": ["KB", "WC", "YA", "YB", "YC"],
         "status": "affected"}
    # HPE's bounds sometimes list different trains: the union counts
    assert v(">=KB/WC.16.10.0000|<=KB/WB/WC.16.10.0021")["x_trains"] == ["KB", "WB", "WC"]
    # "A.15.16" names no hardware train
    assert "x_trains" not in v(">=A.15.16.0000|<=A.15.16.0024")
    assert v("16.11.0032") == {"version": "16.11.0032", "status": "affected"}
    assert v(">10.10.0000|<=10.10.1160") is None         # exclusive start: not a CVE 5 range, fall back
    assert v("AOS-8.13.x") is None
    assert versions.train_prefixes("WC.16.10.0012") == ["WC"] and versions.train_prefixes("16.10.0012") == []
    assert versions.tokens("KB/WC/YA.16.11.0012") == versions.tokens("WC.16.11.0012") == (16, 11, 12)
    entry = {"version": "16.10.0000", "lessThanOrEqual": "16.10.9999", "x_trains": ["KB", "WC"]}
    assert versions.status_in_entry("WC.16.10.0030", entry) == "affected"
    assert versions.status_in_entry("WB.16.10.0030", entry) is None
    assert versions.status_in_entry("16.10.0030", entry) == "affected"      # no train in the version: not ruled out


def test_aruba_record_carries_source_severity_conditions_and_workaround():
    rec = aruba_record("CVE-2026-73749")
    assert rec["source"] == "HPE Aruba Networking CSAF HPESBNW05134"
    assert rec["vendor_severity"] == {"rating": "Critical", "source": "HPE Aruba Networking HPESBNW05134"}
    assert rec["configurations"].startswith("These vulnerabilities affect the following HPE Networking AOS-CX versions")
    assert rec["workarounds"].startswith("To minimize the likelihood of an attacker exploiting these vulnerabilities")
    assert rec["refs"][0] == "https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05134en_us&docLocale=en_US"
    assert rec["vendor_exploited"] is None      # "is not aware of any public discussion or exploit code"
    assert rec["cve_org_affected"][0]["defaultStatus"] == "affected"
    # a file whose tracking ID is "1": the advisory ID comes from its original-advisory link
    assert aruba_record("CVE-2023-39267")["source"] == "HPE Aruba Networking CSAF ARUBA-PSA-2023-013"


def test_end_of_maintenance_trains_are_presumed_affected():
    # HPESBNW05134: "End of Maintenance (EoM) are presumed to be affected"; maintained: 10.10 10.13 10.16-10.18
    rec = aruba_record("CVE-2026-73749")
    cache = {"platform_cves": {"aruba_aoscx": ["CVE-2026-73749"]}, "records": {"CVE-2026-73749": rec}}
    pcfg = PLATFORMS["aruba_aoscx"]
    for ver in ("GL.10.14.1000", "FL.10.09.0010"):
        hits, _ = advisories.match({"platform": "aruba_aoscx", "version": ver}, pcfg, cache)
        assert hits[0]["matched_by"] == ("HPE Aruba Networking CSAF HPESBNW05134 (release train not listed: HPE "
                                         "presumes End of Maintenance releases affected)"), ver
    hits, _ = advisories.match({"platform": "aruba_aoscx", "version": "FL.10.17.1021"}, pcfg, cache)
    assert hits[0]["matched_by"] == "HPE Aruba Networking CSAF HPESBNW05134"
    # a newer train than any listed is not presumed
    assert advisories.match({"platform": "aruba_aoscx", "version": "FL.10.19.0001"}, pcfg, cache)[0] == []
    # an advisory without the EoM statement presumes nothing (ARUBA-PSA-2023-013 lists every branch)
    assert state(aruba_record("CVE-2023-39267"), "WC.15.18.0010", SW) == "unaffected"
    # HPESBNW04987: "End of Maintenance (EoM) are affected", AOS-8.11 among them. Presumed for the AOS-8
    # CVE (8.11 is older than its newest train, 8.13), not for an AOS-10 release
    assert state(aruba_record("CVE-2025-37168"), "8.11.2.0", AOS) == "affected"
    assert state(aruba_record("CVE-2025-37168"), "10.5.0.1", AOS) == "unaffected"
    # and never across a major version: an AOS-8 controller is not presumed for an AOS-10-only CVE
    assert state(aruba_record("CVE-2025-37169"), "8.11.2.0", AOS) == "unaffected"
    assert state(aruba_record("CVE-2025-37169"), "10.5.0.1", AOS) == "affected"
    assert state(aruba_record("CVE-2026-76742"), "WC.16.10.0025", SW) == "affected"   # HPESBNW05156


def test_match_says_when_cve_org_disagrees_for_hpe():
    # CVE.org's copy says defaultStatus affected, so it calls the fixed 10.17.1030 affected; HPE's CSAF does not
    rec = aruba_record("CVE-2026-73749")
    cache = {"platform_cves": {"aruba_aoscx": ["CVE-2026-73749"]}, "records": {"CVE-2026-73749": rec}}
    hits, stats = advisories.match({"platform": "aruba_aoscx", "version": "FL.10.17.1030"}, PLATFORMS["aruba_aoscx"], cache)
    assert hits == [] and stats["disagree"] == ["CVE-2026-73749"]


def test_aruba_advisory_ids_and_index_paths():
    index = (REC / "aruba" / "index.txt").read_text(encoding="utf-8")
    assert advisories.aruba_advisory_id(cve_org("CVE-2023-39267")) == "ARUBA-PSA-2023-013"
    assert advisories.aruba_advisory_id(cve_org("CVE-2026-73749")) == "HPESBNW05134"
    assert advisories.aruba_advisory_id(cve_org("CVE-2024-40766")) is None
    assert advisories.aruba_csaf_path(index, "ARUBA-PSA-2023-013") == "2023/hpe_aruba_networking_-_2023-013.json"
    assert advisories.aruba_csaf_path(index, "HPESBNW05134") == "2026/hpe_networking_-_hpesbnw05134.json"
    assert advisories.aruba_csaf_path(index, "HPESBNW04894") == "2025/hpe_aruba_networking_-_HPESBNW04894.json"
    assert advisories.aruba_csaf_path(index + "\n../../x/hpe_-_hpesbnw09999.json", "HPESBNW09999") is None


def test_aruba_csaf_for_another_cve_or_product_gives_nothing():
    doc = load(REC / "aruba" / "HPESBNW05134.json")
    assert advisories.from_aruba_csaf(doc, "CVE-2099-0001", CX) is None
    assert advisories.from_aruba_csaf(doc, "CVE-2026-73749", SW) is None


# ---------- SonicWall PSIRT ----------
@pytest.mark.parametrize("cid,ver,expect", [
    # SNWLID-2024-0015: one row per generation, "X and older versions" within that major version
    ("CVE-2024-40766", "7.0.1-5035", "affected"), ("CVE-2024-40766", "7.0.1-5050", "unaffected"),
    ("CVE-2024-40766", "6.5.4.14-109n", "affected"), ("CVE-2024-40766", "6.5.4.15-116n", "unaffected"),
    ("CVE-2024-40766", "5.9.2.14-12o", "affected"), ("CVE-2024-40766", "7.1.1-7058", "unaffected"),
    # SNWLID-2025-0003: rows per CVE; 7.1.x only ("7.1.1-7058 and older versions of 7.1.x only")
    ("CVE-2024-53704", "7.1.1-7058", "affected"), ("CVE-2024-53704", "7.1.2-7019", "affected"),
    ("CVE-2024-53704", "7.1.3-7015", "unaffected"), ("CVE-2024-53704", "7.0.1-5035", "unaffected"),
    ("CVE-2024-53704", "8.0.0-8035", "affected"), ("CVE-2024-53704", "8.0.0-8037", "unaffected"),
    ("CVE-2024-53704", "6.5.4.15-116n", "unaffected"),
    # SNWLID-2025-0016: "7.3.0-7012 and older versions (7.0.1 branch is not affected)"
    ("CVE-2025-40601", "7.0.1-5035", "unaffected"), ("CVE-2025-40601", "7.1.1-7058", "affected"),
    ("CVE-2025-40601", "7.3.1-7013", "unaffected"), ("CVE-2025-40601", "8.0.2-8011", "affected"),
    # SNWLID-2026-0014
    ("CVE-2026-19868", "7.3.3-7015", "affected"), ("CVE-2026-19868", "7.3.4-7013", "unaffected"),
    ("CVE-2026-19868", "8.2.2-8015", "affected"), ("CVE-2026-19868", "8.2.3-8015", "unaffected")])
def test_sonicos_versions_from_the_psirt_json(cid, ver, expect):
    assert state(sonicwall_record(cid), ver, SNWL) == expect


def test_sonicwall_record_carries_source_severity_exploitation_and_workaround():
    rec = sonicwall_record("CVE-2024-40766")
    assert rec["source"] == "SonicWall PSIRT SNWLID-2024-0015"
    assert rec["vendor_severity"] == {"rating": "Critical", "source": "SonicWall PSIRT SNWLID-2024-0015"}
    assert rec["cvss"]["score"] == 9.3 and rec["cvss"]["version"] == "3.0"       # CVE.org's copy has no metrics
    assert rec["vendor_exploited"].startswith("This vulnerability is potentially being exploited in the wild")
    assert rec["workarounds"].startswith("To minimize potential impact, we recommend restricting firewall management")
    assert rec["refs"][0] == "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0015"
    # a multi-CVE advisory: the CVE's own score from its section of the summary, CVE.org's own title
    rec = sonicwall_record("CVE-2024-53704")
    assert rec["cvss"]["score"] == 8.2 and rec["vendor_severity"]["rating"] == "High"
    assert rec["title"] != "SonicOS Affected By Multiple Vulnerabilities"
    # "not aware of active exploitation" is not exploitation; the "ONLY ... if enabled" note is the condition
    rec = sonicwall_record("CVE-2025-40601")
    assert rec["vendor_exploited"] is None
    assert rec["configurations"] == "NOTE: This vulnerability ONLY impacts the SonicOS SSLVPN interface or service if enabled on the firewall."


def test_sonicwall_unreadable_or_foreign_advisory_gives_nothing():
    detail = load(REC / "sonicwall" / "SNWLID-2024-0015.json")
    assert advisories.from_sonicwall(detail, "CVE-2099-0001") is None
    bad = {**detail, "affected_products": detail["affected_products"].replace("7.0.1-5035 and older", "7.0.1 builds before 5036")}
    assert advisories.from_sonicwall(bad, "CVE-2024-40766") is None
    assert advisories.sonicwall_versions("7.1.x (7.1.1-7058 and older versions of 7.1.x only)") == \
        [{"version": "7.1", "lessThanOrEqual": "7.1.1-7058", "status": "affected"}]


def test_sonicwall_advisory_ids():
    ids = advisories.sonicwall_advisory_ids(load(REC / "sonicwall" / "list.json"))
    assert ids["CVE-2024-53704"] == ids["CVE-2024-40762"] == "SNWLID-2025-0003"
    assert ids["CVE-2024-40766"] == "SNWLID-2024-0015"
    assert advisories.sonicwall_advisory_id(cve_org("CVE-2026-19868")) == "SNWLID-2026-0014"


def test_cve_org_prose_versions_are_read_within_the_major_version():
    # SonicWall's CVE.org records: "7.0.1-5035 and older versions", defaultStatus unknown
    rec = advisories.trim(cve_org("CVE-2024-40766"))
    assert state(rec, "7.0.1-5035", SNWL) == "affected" and state(rec, "7.0.1-5036", SNWL) == "unaffected"
    assert state(rec, "6.5.4.14-109n", SNWL) == "affected"
    assert versions.from_prose({"version": "8.2.2-8015 and older versions", "status": "affected"}) == \
        {"version": "8", "lessThanOrEqual": "8.2.2-8015", "status": "affected"}


# ---------- fetch: vendor first, CVE.org fallback (offline) ----------
KEV = {"CVE-2024-40766": "SonicOS Improper Access Control", "CVE-2024-53704": "SonicOS SSLVPN Improper Authentication"}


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
                {"cveID": c, "vendorProject": "SonicWall", "product": "SonicOS", "vulnerabilityName": n,
                 "dateAdded": "2024-09-09"} for c, n in KEV.items()]}).encode()
        if url.startswith(advisories.EPSS_URL):
            return b'{"data": []}'
        if url.startswith(advisories.CVE_URL):
            f = REC / "cveorg" / f"{url.rsplit('/', 1)[1]}.json"
        elif url == advisories.ARUBA_CSAF + "index.txt":
            f = REC / "aruba" / "index.txt"
        elif url.startswith(advisories.ARUBA_CSAF):
            m = advisories.ARUBA_ID.search(url) or advisories.re.search(r"_-_(\d{4}-\d{3})\.json", url)
            aid = m.group(0).upper() if advisories.ARUBA_ID.search(url) else f"ARUBA-PSA-{m.group(1)}"
            f = REC / "aruba" / f"{aid}.json"
        elif url == advisories.SNWL_LIST:
            f = REC / "sonicwall" / "list.json"
        elif url.startswith(advisories.SNWL_DETAIL):
            f = REC / "sonicwall" / f"{url.rsplit('=', 1)[1]}.json"
        else:
            raise AssertionError(f"unexpected URL {url}")
        return f.read_bytes() if f.exists() else None


USED = ["aruba_aoscx", "hp_procurve", "aruba_os", "sonicwall_sonicos"]
ALL = list(ARUBA) + list(SONICWALL)


def fetch(out, monkeypatch, net, cves=ALL):
    monkeypatch.setattr(advisories, "http_get", net.get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    idx = advisories.fetch(PLATFORMS, USED, out, only=cves, log=lambda *a: None)
    return idx, {f.stem: load(f) for f in (out / "cve").glob("*.json")}


def test_fetch_takes_vendor_data_first(tmp_path, monkeypatch):
    net = FakeNet()
    idx, recs = fetch(tmp_path / "adv", monkeypatch, net)
    for cid, (aid, _) in ARUBA.items():
        assert recs[cid]["source"] == f"HPE Aruba Networking CSAF {aid}", cid
    for cid, aid in SONICWALL.items():
        assert recs[cid]["source"] == f"SonicWall PSIRT {aid}", cid
    assert idx["sources"]["vendor"] == {"hpe_aruba_csaf": 6, "sonicwall_psirt": 4}
    assert idx["sources"]["cve_org_fallback"] == 0 and idx["sources"]["errors"] == []
    # HPE's index and SonicWall's advisory list are read once; each advisory once
    assert net.seen.count(advisories.ARUBA_CSAF + "index.txt") == 1 and net.seen.count(advisories.SNWL_LIST) == 1
    adv = [u for u in net.seen if u.startswith((advisories.SNWL_DETAIL, advisories.ARUBA_CSAF + "20"))]
    assert len(adv) == len(set(adv)) == 5 + 4


def test_fetch_falls_back_to_cve_org_when_the_vendor_is_down_and_retries_next_time(tmp_path, monkeypatch):
    out = tmp_path / "adv"
    net = FakeNet(down=(advisories.ARUBA_CSAF + "20", advisories.SNWL_API))
    idx, recs = fetch(out, monkeypatch, net, ["CVE-2026-73749", "CVE-2024-40766"])
    assert recs["CVE-2026-73749"]["source"] == recs["CVE-2024-40766"]["source"] == "CVE.org"
    assert recs["CVE-2026-73749"]["vendor_retry"] and recs["CVE-2024-40766"]["vendor_retry"]
    assert idx["sources"]["cve_org_fallback"] == 2 and idx["sources"]["errors"]
    # without SonicWall's list, CVE.org's reference still named the advisory (its detail was down too)
    assert any("SNWLID-2024-0015" in u for u in net.seen)
    # CVE.org's prose still matches
    assert state(recs["CVE-2024-40766"], "7.0.1-5035", SNWL) == "affected"
    # HPE's index.txt down too: read once, every HPE CVE falls back and is retried
    net = FakeNet(down=(advisories.ARUBA_CSAF,))
    idx, recs = fetch(tmp_path / "adv2", monkeypatch, net, ["CVE-2026-73749", "CVE-2026-76742"])
    assert net.seen.count(advisories.ARUBA_CSAF + "index.txt") == 1
    assert idx["sources"]["cve_org_fallback"] == 2 and recs["CVE-2026-76742"]["vendor_retry"]
    idx, recs = fetch(out, monkeypatch, FakeNet(), ["CVE-2026-73749", "CVE-2024-40766"])
    assert recs["CVE-2026-73749"]["source"] == "HPE Aruba Networking CSAF HPESBNW05134"
    assert recs["CVE-2024-40766"]["source"] == "SonicWall PSIRT SNWLID-2024-0015"
    assert "vendor_retry" not in recs["CVE-2024-40766"]


# ---------- the scan: every match on these platforms is unconfirmed ----------
DEVICES = {  # name: (device_type, show-version.txt)
    "cx-01": ("aruba_aoscx", "Product Name     : JL658A 6300M\nVersion          : FL.10.17.1021\n"),
    "aos-s-01": ("hp_procurve", "Image stamp:    /ws/swbuildm/rel_quebec/code/build\n                Jan 1 2026\n"
                                "                WC.16.11.0031\n                451\nBoot Image:     Primary\n"),
    "md-01": ("aruba_os", "Aruba Operating System Software.\nArubaOS (MODEL: Aruba7205), Version 8.10.0.20\n"),
    "gw-01": ("aruba_os", "Aruba Operating System Software.\nArubaOS (MODEL: A9240), Version 10.4.1.9\n"),
    "sw-fw-01": ("sonicwall_sonicos", 'firmware-version "SonicOS 7.0.1-5035-R5175"\nmodel "TZ 370"\n'),
    "sw-fw-02": ("sonicwall_sonicos", 'firmware-version "SonicOS 7.1.1-7058-R5976"\nmodel "NSa 2700"\n'),
}


@pytest.fixture(scope="module")
def rep(tmp_path_factory):
    import yaml
    root = tmp_path_factory.mktemp("scan")
    repo, out = root / "repo", root / "out"
    for name, (_, text) in DEVICES.items():
        (repo / "lab" / name).mkdir(parents=True)
        (repo / "lab" / name / "show-version.txt").write_text(text, encoding="utf-8")
    (repo / "inventory.yaml").write_text(yaml.safe_dump({"devices": [
        {"name": n, "host": "192.0.2.10", "site": "lab", "device_type": t} for n, (t, _) in DEVICES.items()]}),
        encoding="utf-8")
    mp = pytest.MonkeyPatch()
    try:
        fetch(out / "advisories", mp, FakeNet())
    finally:
        mp.undo()
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), default=str))


def calls(rep, device):
    return {f["id"]: (sec, x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
            if f.get("type", "cve") == "cve" for x in f["devices"] if x["device"] == device}


EXPECT = {"cx-01": {"CVE-2026-73749"}, "aos-s-01": {"CVE-2026-76742"},
          "md-01": {"CVE-2025-37168"}, "gw-01": {"CVE-2025-37169"},
          "sw-fw-01": {"CVE-2024-40766", "CVE-2026-19868"},
          "sw-fw-02": {"CVE-2024-53704", "CVE-2025-40601", "CVE-2026-19868"}}


def test_every_match_waits_for_the_models_call_with_the_vendor_text(rep):
    # the model judges on every platform (issue #60): until it has, each match is unconfirmed
    for dev, cves in EXPECT.items():
        got = calls(rep, dev)
        assert set(got) == cves, (dev, sorted(got))
        for cid, (sec, x) in got.items():
            assert sec == "unconfirmed" and x["status"] == "unconfirmed", (dev, cid)
            assert x["reason"]["code"] == "not judged" and x["model_call"]["state"] == "waiting", (dev, cid)
            assert "version match only" not in json.dumps(x), (dev, cid)
            assert x["matched_by"].startswith(("HPE Aruba Networking CSAF", "SonicWall PSIRT")), (dev, cid)
            assert x["conditions"] and x["workaround"], (dev, cid)


def test_unconfirmed_calls_carry_the_vendor_condition_whole(rep):
    _, x = calls(rep, "sw-fw-02")["CVE-2025-40601"]
    assert x["conditions"].startswith("A Stack-based buffer overflow vulnerability in the SonicOS SSLVPN service")
    assert "NOTE: This vulnerability ONLY impacts the SonicOS SSLVPN interface or service if enabled on the " \
           "firewall." in x["conditions"]
    assert x["workaround"].startswith("Until the below patches can be applied")
    _, x = calls(rep, "cx-01")["CVE-2026-73749"]
    assert "Affected Products\nThese vulnerabilities affect the following HPE Networking AOS-CX versions" \
        in x["conditions"]
    f = next(f for f in rep["unconfirmed"] if f["id"] == "CVE-2024-40766")
    assert f["links"]["advisory"] == "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0015"
    f = next(f for f in rep["unconfirmed"] if f["id"] == "CVE-2026-73749")
    assert f["links"]["advisory"].startswith("https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05134")
