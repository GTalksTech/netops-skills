# Tests for Cisco advisory sources and vendor severity (issue #23): Cisco's openVuln API with the
# user's PSIRT key, then Cisco CSAF, then CVE.org; severity is the vendor's rating, else CVSS with its
# vector; source disagreements on versions or severity are shown in the finding; with Cisco gear and
# no key, every run opens with a tip on what the key adds and how to set it up.
# Offline. Cisco CSAF and CVE.org responses are recorded in tests/fixtures/vendor-advisories (fetched
# 2026-11-26; CSAF files saved under the advisory ID's last part for the Windows path limit). The
# openVuln responses (cisco/openvuln.json) are built on Cisco's published schema: no key to record one.
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import coverage  # noqa: E402
import scoring  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402
import credentials  # noqa: E402  (on the path through vulnscan's pluginlib)

FX = HERE / "fixtures"
REC = FX / "vendor-advisories"
CSAF = {"CVE-2023-20198": "j22SaA4z", "CVE-2023-20273": "j22SaA4z", "CVE-2025-20352": "x4LPhte",
        "CVE-2025-20221": "HHUVujdn", "CVE-2024-20359": "FLsNXF4h"}
IOS_RX = vulnscan.load_platforms()["cisco_ios"]["cna_product"]
ASA_RX = vulnscan.load_platforms()["cisco_asa"]["cna_product"]
SECRET = "s3cr3t-client-secret-value"
OPENVULN = json.loads((REC / "cisco" / "openvuln.json").read_text(encoding="utf-8"))


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def csaf(cid):
    return load(REC / "cisco" / f"{CSAF[cid]}.json")


def cisco_record(cid, rx=IOS_RX):
    return advisories.trim(load(REC / "cveorg" / f"{cid}.json"), vendor=advisories.from_cisco_csaf(csaf(cid), cid, rx))


def state(rec, ver, rx=IOS_RX):
    return versions.affected_by(ver, rec["affected"], rx)[0]


# ---------- Cisco CSAF (no key) ----------
def test_csaf_lists_the_affected_releases_one_by_one():
    rec = cisco_record("CVE-2023-20198")
    assert rec["source"] == "Cisco CSAF cisco-sa-iosxe-webui-privesc-j22SaA4z"
    assert state(rec, "17.09.04") == "affected"          # show version pads the release
    assert state(rec, "17.09.04a") == "unaffected"       # the rebuild with the fix
    assert state(rec, "17.15.01") == "unaffected"
    assert rec["cvss"]["score"] == 10.0 and rec["cvss"]["vector"].startswith("CVSS:3.1/AV:N")
    assert "vendor_severity" not in rec                  # the CSAF has no SIR: openVuln only
    assert rec["configurations"].startswith("These vulnerabilities affect Cisco IOS XE Software if the web UI")
    assert rec["workarounds"].startswith("There are no workarounds")
    assert rec["vendor_exploited"] == "Cisco is aware of active exploitation of these vulnerabilities."
    assert rec["refs"][0].endswith("CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z")
    assert rec["cve_org_affected"]                       # CVE.org's list kept for the fallback


def test_asa_csaf_relationships_point_back_to_the_release():
    # the ASA advisory lists software installed on each firewall family; its affected IDs are those pairs
    rec = cisco_record("CVE-2024-20359", ASA_RX)
    assert state(rec, "9.18(3)56", ASA_RX) == "affected"
    assert state(rec, "9.20.3", ASA_RX) == "unaffected"
    assert rec["vendor_exploited"].startswith("Cisco has confirmed that this vulnerability has been exploited")


def test_csaf_for_another_product_or_cve_gives_nothing():
    assert advisories.from_cisco_csaf(csaf("CVE-2024-20359"), "CVE-2024-20359", IOS_RX) is None
    assert advisories.from_cisco_csaf(csaf("CVE-2023-20198"), "CVE-2099-0001", IOS_RX) is None


def test_advisory_id_keeps_cisco_case():
    assert advisories.cisco_advisory_id(load(REC / "cveorg" / "CVE-2025-20352.json")) == "cisco-sa-snmp-x4LPhte"
    assert advisories.cisco_advisory_id(load(REC / "cveorg" / "CVE-2024-3400.json")) is None


def test_openvuln_os_and_version_forms():
    ios = vulnscan.load_platforms()["cisco_ios"]
    assert advisories.openvuln_os(ios, "17.09.04a") == "iosxe"
    assert advisories.openvuln_os(ios, "15.2(4)M3") == "ios"
    assert advisories.openvuln_version("iosxe", "17.09.04a") == "17.9.4a"
    assert advisories.openvuln_version("iosxe", "17.10.1") == "17.10.1"
    assert advisories.openvuln_version("asa", "9.18(3)56") == "9.18.3.56"
    assert advisories.openvuln_version("asa", "9.20(2)") == "9.20.2"
    assert advisories.openvuln_version("nxos", "9.3(10)") == "9.3(10)"


# ---------- fetch: openVuln (key) > Cisco CSAF > CVE.org, recorded responses ----------
class FakeNet:
    """Serves the recorded responses by URL; records every request and its headers."""

    def __init__(self, down=(), token_status=200):
        self.down, self.seen, self.headers, self.token_status, self.posts = tuple(down), [], [], token_status, []

    def get(self, url, headers=None, tries=4):
        self.seen.append(url)
        self.headers.append(headers or {})
        if url.startswith(self.down):
            raise RuntimeError(f"{url}: URLError (after 4 tries)")
        if url == advisories.KEV_URL:
            return json.dumps({"catalogVersion": "2026.11.26", "vulnerabilities": [
                {"cveID": "CVE-2023-20198", "vendorProject": "Cisco", "product": "IOS XE",
                 "vulnerabilityName": "Cisco IOS XE Web UI Privilege Escalation", "dateAdded": "2023-10-16"}]}).encode()
        if url.startswith(advisories.EPSS_URL):
            return b'{"data": []}'
        if url.startswith(advisories.CVE_URL):
            f = REC / "cveorg" / f"{url.rsplit('/', 1)[1]}.json"
        elif url.startswith("https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/"):
            f = REC / "cisco" / f"{url.rsplit('/', 1)[1][:-5].rsplit('-', 1)[1]}.json"
        elif url.startswith(advisories.OPENVULN_API):
            os_, q = url[len(advisories.OPENVULN_API) + len("OSType/"):].split("?", 1)
            ver = dict(p.split("=", 1) for p in q.split("&"))["version"]
            body = OPENVULN.get(f"{os_} {ver}")
            return json.dumps(body).encode() if body is not None else None
        else:
            raise AssertionError(f"unexpected URL {url}")
        return f.read_bytes() if f.exists() else None

    def post(self, url, fields):
        self.posts.append((url, dict(fields)))
        if self.token_status != 200:
            raise RuntimeError(f"{url}: HTTP {self.token_status}")
        return {"access_token": "tok-123", "token_type": "Bearer", "expires_in": 3599}


CISCO_CVES = list(CSAF) + ["CVE-2017-6742"]
IN_USE = {"cisco_ios": ["17.09.04", "17.09.04a", "17.15.01"], "cisco_asa": ["9.18(3)56"]}


@pytest.fixture
def no_store(monkeypatch):
    """No OS credential store: the key comes from the environment or nowhere."""
    monkeypatch.setattr(credentials.keyring, "get_password", lambda *a: None)
    for n in advisories.PSIRT_KEY:
        monkeypatch.delenv(credentials.env_name(n), raising=False)


def with_key(monkeypatch):
    monkeypatch.setenv(credentials.env_name("cisco-psirt-client-id"), "my-client-id")
    monkeypatch.setenv(credentials.env_name("cisco-psirt-client-secret"), SECRET)


def fetch(tmp_path, monkeypatch, net, cves=CISCO_CVES, logs=None):
    monkeypatch.setattr(advisories, "http_get", net.get)
    monkeypatch.setattr(advisories, "_post_form", net.post)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    out = tmp_path / "out" / "advisories"
    idx = advisories.fetch(vulnscan.load_platforms(), ["cisco_asa", "cisco_ios"], out, only=cves,
                           log=(logs.append if logs is not None else lambda *a: None), versions_in_use=IN_USE,
                           creds=credentials.Credentials())
    return idx, {f.stem: load(f) for f in (out / "cve").glob("*.json")}


def test_without_a_key_cisco_csaf_comes_first_and_cve_org_is_the_fallback(tmp_path, monkeypatch, no_store):
    net = FakeNet()
    idx, recs = fetch(tmp_path, monkeypatch, net)
    for cid in CSAF:
        assert recs[cid]["source"].startswith("Cisco CSAF cisco-sa-"), cid
    # no CSAF recorded for the 2017 SNMP advisory (a 404): CVE.org, and no retry flag for a 404
    assert recs["CVE-2017-6742"]["source"] == "CVE.org" and "vendor_retry" not in recs["CVE-2017-6742"]
    # Cisco has no CSAF for it: no advisory text either, said without asking again every run
    assert recs["CVE-2017-6742"]["advisory_unread"] == "cisco_csaf gave no advisory text for CVE-2017-6742"
    assert all("advisory_unread" not in recs[c] and recs[c]["advisory"]["condition"]["text"] for c in CSAF)
    assert idx["cisco_psirt"]["status"] == "no key" and idx["openvuln"] == {}
    assert not any(u.startswith(advisories.OPENVULN_API) for u in net.seen) and not net.posts
    # one CSAF per advisory, even when two CVEs share it
    assert sum("j22SaA4z/csaf" in u for u in net.seen) == 1


def test_csaf_down_falls_back_to_cve_org_and_retries_next_time(tmp_path, monkeypatch, no_store):
    idx, recs = fetch(tmp_path, monkeypatch, FakeNet(down=("https://sec.cloudapps.cisco.com/",)), ["CVE-2023-20198"])
    assert recs["CVE-2023-20198"]["source"] == "CVE.org" and recs["CVE-2023-20198"]["vendor_retry"]
    # the run-time path is told the advisory text did not arrive, and why (issue #58)
    assert "advisory" not in recs["CVE-2023-20198"]
    assert recs["CVE-2023-20198"]["advisory_unread"].startswith("cisco_csaf CVE-2023-20198: https://sec.cloudapps")
    _, recs = fetch(tmp_path, monkeypatch, FakeNet(), ["CVE-2023-20198"])
    assert recs["CVE-2023-20198"]["source"].startswith("Cisco CSAF")


def test_with_a_key_openvuln_is_asked_per_version_and_the_key_never_leaks(tmp_path, monkeypatch, no_store):
    with_key(monkeypatch)
    net, logs = FakeNet(), []
    idx, _ = fetch(tmp_path, monkeypatch, net, logs=logs)
    assert idx["cisco_psirt"] == {"status": "used", "why": None}
    # client credentials go to Cisco's token service only, once a run
    assert net.posts == [(advisories.OPENVULN_TOKEN, {"grant_type": "client_credentials",
                                                      "client_id": "my-client-id", "client_secret": SECRET})]
    asked = sorted(u.split("OSType/")[1] for u in net.seen if u.startswith(advisories.OPENVULN_API))
    assert [a.split("&")[0] for a in asked] == ["asa?version=9.18.3.56", "iosxe?version=17.15.1",
                                                "iosxe?version=17.9.4", "iosxe?version=17.9.4a"]
    assert all(h.get("Authorization") == "Bearer tok-123" for u, h in zip(net.seen, net.headers)
               if u.startswith(advisories.OPENVULN_API))
    ov = idx["openvuln"]
    assert [a["id"] for a in ov["cisco_ios"]["17.09.04"]["advisories"]] == [
        "cisco-sa-iosxe-webui-privesc-j22SaA4z", "cisco-sa-snmp-x4LPhte"]
    assert ov["cisco_asa"]["9.18(3)56"]["advisories"][0]["first_fixed"] == ["9.18.4.22"]   # platforms[].firstFixes
    assert "does not know iosxe version 17.15.01" in ov["cisco_ios"]["17.15.01"]["error"]
    # never in the cache or the log
    for f in (tmp_path / "out").rglob("*.json"):
        assert SECRET not in f.read_text(encoding="utf-8") and "tok-123" not in f.read_text(encoding="utf-8"), f
    assert not any(SECRET in m or "tok-123" in m for m in logs)


def test_a_refused_key_is_reported_without_the_secret(tmp_path, monkeypatch, no_store):
    with_key(monkeypatch)
    idx, recs = fetch(tmp_path, monkeypatch, FakeNet(token_status=401))
    assert idx["cisco_psirt"]["status"] == "failed" and "HTTP 401" in idx["cisco_psirt"]["why"]
    assert SECRET not in json.dumps(idx)
    assert recs["CVE-2023-20198"]["source"].startswith("Cisco CSAF")      # CSAF still used
    tips = coverage.setup_tips([{"name": "r1", "platform": "cisco_ios"}], idx)
    assert tips[0]["id"] == "cisco-psirt-key" and "could not be used" in tips[0]["text"]


def test_the_key_is_read_through_the_shared_credential_lookup(monkeypatch, no_store):
    key, why = advisories.psirt_key(credentials.Credentials())
    assert key is None and "NETOPS_SECRET_CISCO_PSIRT_CLIENT_ID" in why
    monkeypatch.setattr(credentials.keyring, "get_password",
                        lambda svc, name: {"cisco-psirt-client-id": "id-from-store",
                                           "cisco-psirt-client-secret": SECRET}.get(name))
    assert advisories.psirt_key(credentials.Credentials()) == (("id-from-store", SECRET), None)
    assert SECRET not in repr(advisories.OpenVuln("id", SECRET))


# ---------- matching with openVuln's answer ----------
def ov_cache(advs, version="17.09.04", recs=None, ids=()):
    return {"platform_cves": {"cisco_ios": list(ids)}, "records": recs or {},
            "openvuln": {"cisco_ios": {version: {"os": "iosxe", "advisories": advs}}}}


ADV = {"id": "cisco-sa-test-ABCD", "title": "Test", "sir": "Critical", "cvss": 7.2, "cves": ["CVE-2023-20273"],
       "first_fixed": ["17.9.4a"], "url": "https://sec.cloudapps.cisco.com/x", "published": "2023-10-16"}
DEV = {"platform": "cisco_ios", "version": "17.09.04"}
PCFG = {"cna_product": IOS_RX}


def test_openvuln_match_brings_cisco_rating_and_first_fixed():
    rec = cisco_record("CVE-2023-20273")
    hits, stats = advisories.match(DEV, PCFG, ov_cache([ADV], recs={"CVE-2023-20273": rec}, ids=["CVE-2023-20273"]))
    h = hits[0]
    assert h["matched_by"] == "Cisco openVuln API cisco-sa-test-ABCD (Software Checker data)"
    assert h["first_fixed"] == ["17.9.4a"] and h["disagree"] == []
    assert h["record"]["vendor_severity"] == {"rating": "Critical", "source": "Cisco SIR cisco-sa-test-ABCD"}
    assert "vendor_severity" not in rec                  # the cached record is not changed


def test_openvuln_and_csaf_disagreements_are_named_both_ways():
    rec = cisco_record("CVE-2023-20273")
    # openVuln lists 17.09.04a under the advisory, the CSAF rules it out for this CVE: openVuln
    # answers per advisory, the CSAF per CVE, so the CSAF's answer stands and the disagreement is said
    hits, stats = advisories.match({**DEV, "version": "17.09.04a"}, PCFG,
                                   ov_cache([ADV], "17.09.04a", {"CVE-2023-20273": rec}, ["CVE-2023-20273"]))
    assert hits == [] and stats["disagree"] == ["CVE-2023-20273"]
    # against CVE.org's list alone (no CSAF), openVuln's answer is used and the disagreement is said
    org = advisories.trim(load(REC / "cveorg" / "CVE-2023-20273.json"))
    hits, _ = advisories.match({**DEV, "version": "17.09.04a"}, PCFG,
                               ov_cache([ADV], "17.09.04a", {"CVE-2023-20273": org}, ["CVE-2023-20273"]))
    assert hits[0]["matched_by"].startswith("Cisco openVuln API")
    assert hits[0]["disagree"][0].startswith("Cisco's Software Checker (openVuln) lists 17.09.04a as affected")
    # the CSAF lists 17.09.04, openVuln does not: kept as affected, with the disagreement
    hits, _ = advisories.match(DEV, PCFG, ov_cache([], recs={"CVE-2023-20273": rec}, ids=["CVE-2023-20273"]))
    assert hits[0]["matched_by"].startswith("Cisco CSAF")
    assert hits[0]["disagree"][0].startswith("Cisco's Software Checker (openVuln) does not list 17.09.04")


def test_a_cve_only_openvuln_names_is_still_matched():
    adv = {**ADV, "cves": ["CVE-2026-99001"]}
    hits, _ = advisories.match(DEV, PCFG, ov_cache([adv]))
    assert [h["cve"] for h in hits] == ["CVE-2026-99001"] and hits[0]["record"]["cvss"] == {"score": 7.2}


def test_without_openvuln_data_the_csaf_answer_stands():
    rec = cisco_record("CVE-2023-20198")
    cache = {"platform_cves": {"cisco_ios": ["CVE-2023-20198"]}, "records": {"CVE-2023-20198": rec}}
    hits, _ = advisories.match(DEV, PCFG, cache)
    assert hits[0]["matched_by"] == "Cisco CSAF cisco-sa-iosxe-webui-privesc-j22SaA4z" and "first_fixed" not in hits[0]


# ---------- severity: the vendor's rating, else CVSS with its vector ----------
def test_severity_is_the_vendor_rating_else_cvss_with_vector():
    rec = {"cvss": {"version": "3.1", "score": 7.2, "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
           "vendor_severity": {"rating": "Critical", "source": "Cisco SIR cisco-sa-x"}}
    s = scoring.severity(rec)
    assert (s["rating"], s["basis"]) == ("Critical", "vendor")
    assert s["text"] == "Critical (Cisco SIR cisco-sa-x); CVSS 7.2 (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)"
    s = scoring.severity({"cvss": rec["cvss"]})
    assert (s["rating"], s["basis"]) == ("High", "cvss") and "CVSS:3.1/AV:N" in s["text"]
    assert scoring.severity({})["basis"] == "none" and scoring.magnitude(scoring.severity({})) == 1.0
    assert scoring.severity({"vendor_severity": {"rating": "Informational"}})["rating"] == "None"


def test_magnitude_follows_the_vendor_band():
    assert scoring.magnitude(scoring.severity({"cvss": {"score": 7.2}})) == pytest.approx(0.72)
    # Cisco says Critical over a CVSS 7.2: held at the bottom of the Critical band
    assert scoring.magnitude(scoring.severity({"cvss": {"score": 7.2}, "vendor_severity": {"rating": "Critical"}})) \
        == pytest.approx(0.9)
    # inside its band, the CVSS score refines it
    assert scoring.magnitude(scoring.severity({"cvss": {"score": 9.8}, "vendor_severity": {"rating": "critical"}})) \
        == pytest.approx(0.98)
    assert scoring.magnitude(scoring.severity({"vendor_severity": {"rating": "High"}})) == pytest.approx(0.795)


def test_severity_disagreements():
    rec = {"source": "Fortinet PSIRT CSAF FG-IR-1", "cvss": {"score": 7.2},
           "cve_org_cvss": {"score": 9.8}, "vendor_severity": {"rating": "Critical", "source": "Fortinet PSIRT FG-IR-1"}}
    got = scoring.severity_disagreements(rec)
    assert got[0] == "Fortinet PSIRT FG-IR-1 rates it Critical; its CVSS base score 7.2 is High: the vendor's rating is used"
    assert got[1] == "Fortinet PSIRT CSAF FG-IR-1 scores it CVSS 7.2; CVE.org's copy scores it CVSS 9.8 (Critical)"
    assert scoring.severity_disagreements({"cvss": {"score": 9.1}, "vendor_severity": {"rating": "Critical"}}) == []


# ---------- the scan (seam: fixture snapshots and a fetched cache in, the report out) ----------
def scan(tmp_path, monkeypatch, key):
    monkeypatch.delenv("NVD_API_KEY", raising=False)     # the refresh runs without an NVD key
    if key:
        with_key(monkeypatch)
    fetch(tmp_path, monkeypatch, FakeNet())
    monkeypatch.setattr(vulnscan, "_today", lambda: dt.date(2026, 12, 10))    # the recorded answers are dated
    # endoflife.date's recorded answers (issue #62): 17.9 is past its end of security support
    shutil.copytree(FX / "advisories" / "endoflife", tmp_path / "out" / "advisories" / "endoflife")
    # These tests are about the sources (rating, first fixed, disagreements), not the calls: the
    # stand-in model makes the calls (fake_model.SAMPLE) between the two passes.
    import fake_model
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path / "out"), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    rep, _ = fake_model.scan_judged(args)
    rep = json.loads(json.dumps(rep, default=str))
    return rep, vulnscan.report.markdown(rep, vulnscan.load_checks()), vulnscan.report.html_report(rep, vulnscan.load_checks())


def finding(rep, cid):
    return next(f for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec] if f["id"] == cid)


def device(rep, cid, name):
    return next(x for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec] if f["id"] == cid
                for x in f["devices"] if x["device"] == name)


def test_no_key_scan_closes_with_the_psirt_tip_and_has_a_key_gap(tmp_path, monkeypatch, no_store):
    rep, md, page = scan(tmp_path, monkeypatch, key=False)
    tip = rep["setup_tips"][0]
    assert tip["id"] == "cisco-psirt-key"
    assert "first fixed release" in tip["text"] and "SIR" in tip["text"] and "exact matching" in tip["text"]
    assert "apiconsole.cisco.com" in tip["fix"] and "cisco-psirt-client-secret" in tip["fix"]
    assert "never a device name, address or config" in tip["text"]
    # the refresh ran without an NVD API key too: that tip follows, in the report's closing section
    assert [t["id"] for t in rep["setup_tips"]] == ["cisco-psirt-key", "nvd-api-key"]
    assert md.index("## Coverage gaps") < md.index("## Summary") < md.index("## Ways to improve this scan (2)")
    assert "apiconsole.cisco.com" in page
    g = next(g for g in rep["coverage"]["gaps"] if g["key"] == "key:cisco-psirt")
    assert g["kind"] == "key" and set(g["devices"]) == {"hq-edge-rtr-01", "hq-core-sw-01", "hq-acc-sw-01", "asa-01"}
    # severity is CVSS with its vector: Cisco's CSAF has no rating of its own
    f = finding(rep, "CVE-2025-20352")
    assert f["severity"]["basis"] == "cvss" and f["severity"]["vector"].startswith("CVSS:3.1/")
    x = device(rep, "CVE-2025-20352", "hq-core-sw-01")
    assert x["matched_by"] == "Cisco CSAF cisco-sa-snmp-x4LPhte" and "first_fixed" not in x
    assert x["why"]["severity"].startswith("High from CVSS 7.7 (CVSS:3.1/")


def test_keyed_scan_uses_cisco_rating_first_fixed_and_shows_disagreements(tmp_path, monkeypatch, no_store):
    rep, md, page = scan(tmp_path, monkeypatch, key=True)
    assert [t["id"] for t in rep["setup_tips"]] == ["nvd-api-key"]      # no PSIRT tip with the key
    assert "key:cisco-psirt" not in {g["key"] for g in rep["coverage"]["gaps"]}
    # Cisco does not know 17.15.01: a gap, and that device keeps the CSAF answer
    g = next(g for g in rep["coverage"]["gaps"] if g["key"] == "by_hand:openvuln:hq-acc-sw-01")
    assert "17.15.01" in g["fix"] or "17.15.01" in g["what"]
    assert device(rep, "CVE-2025-20352", "hq-acc-sw-01")["matched_by"] == "Cisco CSAF cisco-sa-snmp-x4LPhte"
    # exact matching, Cisco's rating and the first fixed releases
    x = device(rep, "CVE-2025-20352", "hq-core-sw-01")
    assert x["matched_by"] == "Cisco openVuln API cisco-sa-snmp-x4LPhte (Software Checker data)"
    assert x["first_fixed"] == ["17.9.8", "17.12.6", "17.15.4"]
    assert device(rep, "CVE-2024-20359", "asa-01")["first_fixed"] == ["9.18.4.22"]
    f = finding(rep, "CVE-2023-20273")
    assert (f["severity"]["rating"], f["severity"]["basis"]) == ("Critical", "vendor")
    assert f["severity"]["source"] == "Cisco SIR cisco-sa-iosxe-webui-privesc-j22SaA4z"
    # Cisco rates the advisory Critical; this CVE's CVSS 7.2 is High: shown in the finding
    assert any(d["about"] == "severity" and "rates it Critical; its CVSS base score 7.2 is High" in d["text"]
               for d in f["disagreements"])
    # the CSAF lists 17.09.04 for CVE-2025-20221; openVuln's answer for 17.9.4 does not
    f = finding(rep, "CVE-2025-20221")
    d = next(d for d in f["disagreements"] if d["about"] == "versions")
    assert d["devices"] == ["hq-edge-rtr-01"] and "does not list 17.09.04" in d["text"]
    assert "Sources disagree on versions: Cisco's Software Checker (openVuln) does not list 17.09.04" in md
    assert "Sources disagree on severity: Cisco SIR cisco-sa-iosxe-webui-privesc-j22SaA4z rates it Critical" in md
    # CVE-2025-20352 is P1 on the router and P2 on the switches: listed under each priority
    assert "First fixed (Cisco Software Checker): hq-edge-rtr-01 (17.09.04): 17.9.8, 17.12.6, 17.15.4\n" in md
    assert "First fixed (Cisco Software Checker): hq-core-sw-01 (17.09.04a): 17.9.8, 17.12.6, 17.15.4\n" in md
    assert "Sources disagree on" in page and "First fixed (Cisco Software Checker)" in page
    assert "severity Critical (Cisco SIR cisco-sa-iosxe-webui-privesc-j22SaA4z)" in md


def test_keyed_scan_upgrade_target_from_cisco_first_fixed(tmp_path, monkeypatch, no_store):
    """Issue #24: one target per device from the Software Checker's first fixed releases. 17.9 is past
    its end of vulnerability support (2026-09-30), so 17.12.6 is chosen over 17.9.8."""
    rep, md, page = scan(tmp_path, monkeypatch, key=True)       # scan() pins the clock
    r = next(r for r in rep["upgrade_plan"] if r["device"] == "hq-core-sw-01")
    assert r["fixed_per_cve"] == {"CVE-2025-20352": ["17.9.8", "17.12.6", "17.15.4"]}
    assert (r["upgrade_to"], r["upgrade_options"]) == ("17.12.6", ["17.9.8", "17.12.6", "17.15.4"])
    assert r["end_of_security_support"]["train"] == "17.9"
    assert "- **hq-core-sw-01** (17.09.04a): upgrade to 17.12.6: fixes its 1 affected CVE. " \
           "Also fixes them all: 17.9.8, 17.15.4." in md
    # ASA is left unjudged here: its calls are unconfirmed, so they set no upgrade target,
    # but the unconfirmed call still carries Cisco's first fixed release
    assert not [r for r in rep["upgrade_plan"] if r["device"] == "asa-01"]
    assert device(rep, "CVE-2024-20359", "asa-01")["fixed_releases"] == ["9.18.4.22"]


def test_a_stored_key_with_no_cisco_version_read_shows_no_tip(monkeypatch, no_store):
    with_key(monkeypatch)
    ov, status = advisories._openvuln_fetch({"cisco_ios": vulnscan.load_platforms()["cisco_ios"]}, {},
                                            credentials.Credentials(), lambda *a: None)
    assert ov == {} and status["status"] == "key set"
    assert coverage.setup_tips([{"name": "r1", "platform": "cisco_ios"}], {"cisco_psirt": status}) == []


def test_a_record_cached_before_the_advisory_text_was_kept_is_fetched_once_more(tmp_path, monkeypatch, no_store):
    cve = tmp_path / "out" / "advisories" / "cve"
    cve.mkdir(parents=True)
    old = {k: v for k, v in cisco_record("CVE-2023-20198").items() if k != "advisory"}
    (cve / "CVE-2023-20198.json").write_text(json.dumps(old), encoding="utf-8")
    asked = {"id": "CVE-2017-6742", "advisory_unread": "said"}
    (cve / "CVE-2017-6742.json").write_text(json.dumps(asked), encoding="utf-8")
    net = FakeNet()
    _, recs = fetch(tmp_path, monkeypatch, net, ["CVE-2023-20198", "CVE-2017-6742"])
    assert recs["CVE-2023-20198"]["advisory"]["condition"]["text"]      # young, but it had no vendor text
    assert recs["CVE-2017-6742"] == asked                               # already asked for it: kept
    assert not any(u.endswith("CVE-2017-6742") for u in net.seen)


# ---------- issue #80: openVuln candidate-release verification for in-between train fixes ----------
def _ov_adv(aid, cves, first_fixed):
    return {"advisoryId": aid, "advisoryTitle": aid, "cves": list(cves), "cvssBaseScore": "7.5",
            "sir": "High", "firstFixed": list(first_fixed), "firstPublished": "2025-09-01T00:00:00",
            "publicationUrl": f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{aid}"}


def _mock_openvuln(monkeypatch, responses):
    """Patch http_get, _post_form and time.sleep for an offline _openvuln_fetch test.
    responses: {'iosxe 17.16.1a': {'advisories': [...]} | None}. Returns (asked_versions, sleeps)."""
    asked, sleeps = [], []

    def fake_get(url, headers=None, tries=4):
        assert url.startswith(advisories.OPENVULN_API), url
        os_, q = url[len(advisories.OPENVULN_API) + len("OSType/"):].split("?", 1)
        ver = dict(p.split("=", 1) for p in q.split("&"))["version"]
        key = f"{os_} {ver}"
        asked.append(key)
        body = responses.get(key)
        return json.dumps(body).encode() if body is not None else None

    monkeypatch.setattr(advisories, "http_get", fake_get)
    monkeypatch.setattr(advisories, "_post_form", lambda url, fields: {"access_token": "tok"})
    monkeypatch.setattr(advisories.time, "sleep", sleeps.append)
    return asked, sleeps


def test_openvuln_in_between_train_fetches_candidates_and_picks_17_18_4(monkeypatch, no_store):
    """Issue #80: IOS XE 17.16.1a with fixes on 17.17.1, 17.18.1a and 17.18.4. fetch() checks the
    named candidate releases with openVuln (respecting OPENVULN_PAUSE) and stores the answers in
    the cache; the offline scan proves 17.18.4 clears all three CVEs."""
    with_key(monkeypatch)
    adv_20338 = _ov_adv("cisco-sa-20338", ["CVE-2025-20338"], ["17.17.1"])
    adv_20352 = _ov_adv("cisco-sa-20352", ["CVE-2025-20352"], ["17.18.1a"])
    adv_20272 = _ov_adv("cisco-sa-20272", ["CVE-2026-20272"], ["17.18.4"])
    asked, sleeps = _mock_openvuln(monkeypatch, {
        "iosxe 17.16.1a": {"advisories": [adv_20338, adv_20352, adv_20272]},
        "iosxe 17.17.1": {"advisories": [adv_20352, adv_20272]},
        "iosxe 17.18.4": {"advisories": []},
    })
    platforms = vulnscan.load_platforms()
    ov, status = advisories._openvuln_fetch({"cisco_ios": platforms["cisco_ios"]},
                                            {"cisco_ios": ["17.16.1a"]}, credentials.Credentials(), lambda *a: None)
    assert status == {"status": "used", "why": None}
    # running version first, then only the named candidate releases (latest per train), rate-limited
    assert asked == ["iosxe 17.16.1a", "iosxe 17.17.1", "iosxe 17.18.4"]
    assert sleeps == [advisories.OPENVULN_PAUSE, advisories.OPENVULN_PAUSE]
    assert ov["cisco_ios"]["17.17.1"]["candidate"] is True and ov["cisco_ios"]["17.18.4"]["candidate"] is True

    # Offline scan from cache
    cache = {"platform_cves": {"cisco_ios": []}, "records": {}, "openvuln": ov}
    dev = {"name": "core-1", "platform": "cisco_ios", "os": "ios_xe", "version": "17.16.1a",
           "model": "C9300", "kind": "switch", "site": "hq", "internet_facing": False}
    hits, _ = advisories.match(dev, platforms["cisco_ios"], cache)
    fixed = vulnscan.fixed_releases(hits, "17.16.1a", platforms["cisco_ios"], cache, "cisco_ios")
    assert fixed == {"CVE-2025-20338": ["17.17.1", "17.18.4"],
                     "CVE-2025-20352": ["17.18.1a"],
                     "CVE-2026-20272": ["17.18.4"]}
    findings = [{"type": "cve", "id": h["cve"], "title": h["cve"], "kev": None, "priority": "P3", "score": 50,
                 "links": {"advisory": (h["record"].get("refs") or [None])[0]},
                 "devices": [{"device": "core-1", "version": "17.16.1a", "priority": "P3", "score": 50,
                              "feature_off": False, "fixed_releases": fixed[h["cve"]]}]} for h in hits]
    (plan_row,) = vulnscan.upgrade_plan(findings, [dev], platforms, today=dt.date(2026, 12, 10), cache=cache)
    assert plan_row["upgrade_to"] == "17.18.4" and plan_row["clears"] == 3
    assert plan_row["no_target_reason"] is None and plan_row["no_fixed_release"] == []
    assert plan_row["fixed_per_cve"] == fixed


def test_openvuln_later_train_still_affected_is_not_chosen_and_unnamed_release_ignored(monkeypatch, no_store):
    """Regression: when a later-train candidate is still affected by an earlier-train CVE, it must
    not be chosen; an empty openVuln answer for an unnamed release (17.18.5) is never used; and the
    report explains why no single release clears every CVE."""
    with_key(monkeypatch)
    adv_20338 = _ov_adv("cisco-sa-20338", ["CVE-2025-20338"], ["17.17.1"])
    adv_20352 = _ov_adv("cisco-sa-20352", ["CVE-2025-20352"], ["17.18.1a"])
    _mock_openvuln(monkeypatch, {
        "iosxe 17.16.1a": {"advisories": [adv_20338, adv_20352]},
        "iosxe 17.17.1": {"advisories": [adv_20352]},
        "iosxe 17.18.1a": {"advisories": [adv_20338]},        # later train still affected!
    })
    platforms = vulnscan.load_platforms()
    ov, _ = advisories._openvuln_fetch({"cisco_ios": platforms["cisco_ios"]},
                                       {"cisco_ios": ["17.16.1a"]}, credentials.Credentials(), lambda *a: None)
    # Even if an unnamed release 17.18.5 returned 0 advisories in the cache, it is never chosen
    ov["cisco_ios"]["17.18.5"] = {"os": "iosxe", "advisories": [], "candidate": True}
    cache = {"platform_cves": {"cisco_ios": []}, "records": {}, "openvuln": ov}
    dev = {"name": "core-1", "platform": "cisco_ios", "os": "ios_xe", "version": "17.16.1a",
           "model": "C9300", "kind": "switch", "site": "hq", "internet_facing": False}
    hits, _ = advisories.match(dev, platforms["cisco_ios"], cache)
    fixed = vulnscan.fixed_releases(hits, "17.16.1a", platforms["cisco_ios"], cache, "cisco_ios")
    assert fixed == {"CVE-2025-20338": ["17.17.1"], "CVE-2025-20352": ["17.18.1a"]}
    findings = [{"type": "cve", "id": h["cve"], "title": h["cve"], "kev": None, "priority": "P3", "score": 50,
                 "links": {}, "devices": [{"device": "core-1", "version": "17.16.1a", "priority": "P3", "score": 50,
                                           "feature_off": False, "fixed_releases": fixed[h["cve"]]}]} for h in hits]
    (plan_row,) = vulnscan.upgrade_plan(findings, [dev], platforms, today=dt.date(2026, 12, 10), cache=cache)
    assert plan_row["upgrade_to"] is None and plan_row["clears"] == 0
    assert "17.17.1 is still affected by CVE-2025-20352" in plan_row["no_target_reason"]
    assert "17.18.1a is still affected by CVE-2025-20338" in plan_row["no_target_reason"]
    headline = vulnscan.report._upgrade_headline(plan_row)
    assert "17.18.1a is still affected by CVE-2025-20338" in headline


def test_csaf_affected_blocks_empty_openvuln_candidate():
    """If openVuln omits a CVE for a cross-train candidate but the CVE's own CSAF lists that
    candidate as affected, the candidate must not be counted as clearing the CVE."""
    pcfg = vulnscan.load_platforms()["cisco_ios"]
    hits = [
        {"cve": "CVE-2025-20338", "first_fixed": ["17.17.1"],
         "record": {"id": "CVE-2025-20338", "source": "Cisco CSAF test", "cpe": [],
                    "affected": [{"product": "Cisco IOS XE Software", "defaultStatus": "unaffected",
                                  "versions": [{"version": "17.16.1a", "status": "affected"},
                                               {"version": "17.18.4", "status": "affected"}]}]}},
        {"cve": "CVE-2026-20272", "first_fixed": ["17.18.4"],
         "record": {"id": "CVE-2026-20272", "source": "Cisco CSAF test", "cpe": [], "affected": []}},
    ]
    cache = {"openvuln": {"cisco_ios": {"17.18.4": {"os": "iosxe", "advisories": [], "candidate": True}}}}
    fixed = vulnscan.fixed_releases(hits, "17.16.1a", pcfg, cache, "cisco_ios")
    assert fixed["CVE-2025-20338"] == ["17.17.1"]
    assert versions.upgrade_target("17.16.1a", fixed)["target"] is None
