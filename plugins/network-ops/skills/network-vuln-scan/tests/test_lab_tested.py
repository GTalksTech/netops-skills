# Tests for model calls on every platform (issue #60): the advisory sources file and what each
# source provides, Palo Alto, HPE Aruba and SonicWall condition text arriving whole with the source
# of every field (CVE.org's vendor record where the vendor's source has none), and the
# not-lab-tested rule: a not-affected call on a platform that is not lab-tested is held as
# unconfirmed with its proof and the lead 'looks not affected'; affected calls stand; the report
# lists the lab-tested platforms and how to report a wrong call.
# Seam 2 (advisory fetch): recorded vendor responses in (fixtures/vendor-advisories), the cache
# record out. Seam 1 (the scan run): modelcalls_lab's network and recorded model calls in, the report
# out. Offline; the clock is pinned.
import json

import pytest

import modelcalls_lab as lab
from modelcalls_lab import SDWAN, SNMP, WEBUI, WEBUI_2

import advisories  # noqa: E402  (on the path through modelcalls_lab)
import modelcalls  # noqa: E402
import report  # noqa: E402
import vulnscan  # noqa: E402
import test_aruba_sonicwall as hpe_snwl
import test_vendor_sources as pan_fgt

REC = lab.REC
PLATFORMS = vulnscan.load_platforms()
SOURCES = advisories.load_sources()
STRUCTURED = ("api", "feed")


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    lab.pin_clock(monkeypatch)


# ---------- seam 2: the sources file ----------
def test_every_vendor_source_of_the_platforms_is_in_the_sources_file_in_order():
    used = {c["advisory_source"] for c in PLATFORMS.values() if c.get("advisory_source")}
    assert used <= set(SOURCES), used - set(SOURCES)
    for vendor, entry in SOURCES.items():
        srcs = entry["sources"]
        kinds = [s["kind"] for s in srcs]
        if vendor != "common":
            # structured feed first (only a discover source may come before it), CVE.org last
            assert next(k for k in kinds if k != "discover") in STRUCTURED + ("fallback",), vendor
            assert srcs[-1]["id"] == "cve_org" and srcs[-1]["kind"] == "fallback", vendor
        structured = {f for s in srcs if s["kind"] in STRUCTURED for f in s["provides"]}
        for s in srcs:
            assert s["name"] and s["provides"], (vendor, s["id"])
            if s["kind"] == "discover":         # RSS or an index only finds advisories
                assert s["provides"] == ["advisory_links"], (vendor, s["id"])
            if s["kind"] == "page":             # the page only for what no structured source gives
                assert not set(s["provides"]) & structured, (vendor, s["id"])


def test_the_script_reads_its_urls_from_the_sources_file():
    assert advisories.PAN_URL == advisories.source("paloalto_json", "json")["url"]
    assert advisories.SNWL_DETAIL == advisories.source("sonicwall_psirt", "detail")["url"]
    assert advisories.ARUBA_CSAF == advisories.source("hpe_aruba_csaf", "csaf")["url"]
    assert advisories.FORTINET_ADVISORY == advisories.source("fortinet_csaf", "page")["url"]
    assert advisories.CISCO_CSAF == advisories.source("cisco_csaf", "csaf")["url"]
    assert advisories.KEV_URL == advisories.source("common", "kev")["url"]
    # CVE.org stands in for the condition text except where the vendor's CVE records carry none
    assert advisories.condition_from_cve_org(["paloalto_json"]) and advisories.condition_from_cve_org([])
    assert not advisories.condition_from_cve_org(["cisco_csaf"])
    assert not advisories.condition_from_cve_org(["fortinet_csaf"])


# ---------- seam 2: Palo Alto, HPE Aruba, SonicWall text, whole, with its sources ----------
def words(text):
    return " ".join(str(text).split())


def test_palo_alto_condition_and_workaround_arrive_whole_with_their_fields():
    pan = lab.load(REC / "paloalto" / "CVE-2024-3400.json")
    adv = advisories.from_paloalto_json(pan)["advisory"]
    cna = pan["containers"]["cna"]
    for field in ("descriptions", "configurations"):
        assert words(cna[field][0]["value"]) in words(adv["condition"]["text"]), field
    assert words(cna["workarounds"][0]["value"]) == words(adv["workaround"]["text"])
    assert adv["condition"]["source"] == "Palo Alto advisory JSON CVE-2024-3400, fields descriptions, configurations"
    assert adv["workaround"]["source"] == "Palo Alto advisory JSON CVE-2024-3400, field workarounds"
    assert adv["url"] == "https://security.paloaltonetworks.com/CVE-2024-3400" and adv["revision"]
    assert "Required Configuration for Exposure\nThis issue is applicable only to PAN-OS 10.2" in adv["condition"]["text"]
    quote = "This issue is applicable only to PAN-OS 10.2, PAN-OS 11.0, and PAN-OS 11.1 firewalls configured " \
            "with GlobalProtect gateway or GlobalProtect portal (or both)."
    assert modelcalls.quote_source(quote, adv)["source"] == adv["condition"]["source"]


def test_hpe_aruba_condition_is_the_details_and_affected_products_with_wrapped_lines_joined():
    csaf = lab.load(REC / "aruba" / "ARUBA-PSA-2023-013.json")
    rx = PLATFORMS["hp_procurve"]["cna_product"]
    adv = advisories.from_aruba_csaf(csaf, "CVE-2023-39267", rx)["advisory"]
    text = adv["condition"]["text"]
    assert text.startswith("An authenticated remote code execution vulnerability exists in the command line interface")
    assert "Affected Products\nHPE Aruba Networking Switch Models:\n  - Aruba 5400R Series Switches" in text
    assert "ArubaOS-Switch 16.11.xxxx: KB/WC/YA/YB/YC.16.11.0012 and below." in text
    assert "Unaffected Products\nAny other HPE Aruba Networking products not listed above" in text
    assert adv["condition"]["source"] == ("HPE Aruba Networking CSAF ARUBA-PSA-2023-013, CVE-2023-39267 Details, "
                                          "Affected Products, Unaffected Products")
    assert adv["workaround"] is None        # HPE gives this CVE none
    # HPE hard-wraps a sentence over two lines: joined, so the model can quote it whole
    adv = advisories.from_aruba_csaf(csaf, "CVE-2023-39266", rx)["advisory"]
    sentence = ("Please see the ArubaOS-Switch hardening guide at "
                "https://support.hpe.com/hpesc/public/docDisplay?docId=a00056155en_us for details.")
    assert "\n" not in adv["workaround"]["text"] and sentence in adv["workaround"]["text"]
    assert modelcalls.quote_source(sentence, adv)["field"] == "workaround"
    assert adv["workaround"]["source"] == "HPE Aruba Networking CSAF ARUBA-PSA-2023-013, CVE-2023-39266 workaround"
    assert adv["url"] == "https://www.arubanetworks.com/assets/alert/ARUBA-PSA-2023-013.txt"
    # every CVE of a multi-CVE advisory reads its own details
    adv = advisories.from_aruba_csaf(lab.load(REC / "aruba" / "HPESBNW04987.json"), "CVE-2025-37168",
                                     PLATFORMS["aruba_os"]["cna_product"])["advisory"]
    assert adv["condition"]["text"].startswith("Arbitrary file deletion vulnerability")
    assert "  - AOS-8.10.x.x: 8.10.0.20 and below" in adv["condition"]["text"]


def test_sonicwall_condition_is_the_whole_summary_one_paragraph_per_line():
    detail = lab.load(REC / "sonicwall" / "SNWLID-2025-0003.json")
    adv = advisories.from_sonicwall(detail, "CVE-2024-53704")["advisory"]
    text = adv["condition"]["text"]
    assert "\r" not in text and "<" not in text
    lines = text.split("\n")
    assert "2) CVE-2024-53704 - SonicOS SSLVPN Authentication Bypass Vulnerability" in lines
    sentence = ("An Improper Authentication vulnerability in the SSLVPN authentication mechanism allows a remote "
                "attacker to bypass authentication.")
    assert sentence in lines and modelcalls.quote_source(sentence, adv)["field"] == "condition"
    # the whole summary: the other CVEs' parts and the closing note too
    assert "4) CVE-2024-53706" in text and "If applying the firmware update is not possible, disable SSLVPN." in text
    assert adv["condition"]["source"] == "SonicWall PSIRT SNWLID-2025-0003, summary (one numbered part per CVE)"
    assert adv["workaround"]["text"].startswith("Apply the patch as soon as possible for impacted products")
    assert adv["url"] == "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2025-0003"


def test_fetch_keeps_palo_alto_text_and_falls_back_to_the_cve_org_record(tmp_path, monkeypatch):
    _, recs = pan_fgt.fetch(tmp_path / "a", monkeypatch, pan_fgt.FakeNet(), ["CVE-2024-3400"])
    adv = recs["CVE-2024-3400"]["advisory"]
    assert adv["condition"]["source"].startswith("Palo Alto advisory JSON CVE-2024-3400")
    # Palo Alto's JSON down: its own record at CVE.org gives the text, with that source named
    _, recs = pan_fgt.fetch(tmp_path / "b", monkeypatch, pan_fgt.FakeNet(down=(advisories.PAN_URL,)),
                            ["CVE-2024-3400"])
    adv = recs["CVE-2024-3400"]["advisory"]
    assert adv["condition"]["source"] == "CVE.org record CVE-2024-3400, fields descriptions, configurations"
    assert adv["condition"]["url"] == "https://www.cve.org/CVERecord?id=CVE-2024-3400" and adv["url"] is None
    assert recs["CVE-2024-3400"]["vendor_retry"]
    # Fortinet's CVE records carry no condition: its page down means the model's web fetch
    _, recs = pan_fgt.fetch(tmp_path / "c", monkeypatch, pan_fgt.FakeNet(down=(advisories.FORTINET_ADVISORY,)),
                            ["CVE-2024-21762"])
    assert "advisory" not in recs["CVE-2024-21762"] and recs["CVE-2024-21762"]["advisory_unread"]


def test_fetch_keeps_hpe_aruba_and_sonicwall_text(tmp_path, monkeypatch):
    _, recs = hpe_snwl.fetch(tmp_path / "a", monkeypatch, hpe_snwl.FakeNet())
    for cid in hpe_snwl.ARUBA:
        assert recs[cid]["advisory"]["condition"]["source"].startswith("HPE Aruba Networking CSAF"), cid
    for cid, aid in hpe_snwl.SONICWALL.items():
        assert recs[cid]["advisory"]["condition"]["source"].startswith(f"SonicWall PSIRT {aid}, summary"), cid
        assert recs[cid]["advisory"]["workaround"]["source"] == f"SonicWall PSIRT {aid}, workaround", cid


def test_a_platform_with_no_vendor_source_reads_the_vendors_cve_record():
    record = lab.load(REC / "cveorg" / "CVE-2023-36844.json")       # Juniper, J-Web
    out = advisories.keep_text(advisories.trim(record), record, [])
    adv = out["advisory"]
    assert adv["condition"]["source"] == "CVE.org record CVE-2023-36844, fields descriptions, configurations"
    assert "Configurations\nThe following minimal configuration is necessary:" in adv["condition"]["text"]
    assert "[system services web-management http]" in adv["condition"]["text"]
    assert adv["workaround"]["text"] == "Disable J-Web, or limit access to only trusted hosts."
    # Cisco's record carries no condition: the advisory goes to the model's web fetch
    record = lab.load(REC / "cveorg" / "CVE-2025-20352.json")
    out = advisories.keep_text(advisories.trim(record), record, ["cisco_csaf"])
    assert "advisory" not in out and out["advisory_unread"] == "cisco_csaf gave no advisory text for CVE-2025-20352"


# ---------- the settings: who is lab-tested ----------
def test_only_ios_xe_and_fortios_are_lab_tested_and_every_platform_gets_model_calls():
    def cfg(p, os_=None):
        return advisories.for_device(PLATFORMS[p], {"os": os_} if os_ else {})
    assert advisories.lab_tested(cfg("cisco_ios", "IOS XE")) and advisories.lab_tested(cfg("fortinet"))
    assert not advisories.lab_tested(cfg("cisco_ios", "IOS"))
    for p in PLATFORMS:
        if p not in ("cisco_ios", "fortinet"):
            assert not advisories.lab_tested(cfg(p)), p
        assert "calls" not in cfg(p) and "depth" not in cfg(p), p      # one path: the model's (issue #61)
    assert advisories.platform_label(cfg("cisco_ios", "IOS")) == "Cisco IOS"
    assert advisories.platform_label(cfg("paloalto_panos")) == "Palo Alto PAN-OS"
    assert advisories.platform_label({"vendor": "Acme"}, platform="acme_os") == "Acme (acme_os)"


# ---------- seam 1: the scan run ----------
def untested(monkeypatch):
    """IOS XE as a platform that is not lab-tested: the same recorded calls, judged off the lab."""
    real = vulnscan.load_platforms

    def load():
        plats = real()
        plats["cisco_ios"] = {**plats["cisco_ios"], "profile_status": "untested", "label": "Cisco IOS XE"}
        return plats
    monkeypatch.setattr(vulnscan, "load_platforms", load)


def scan(tmp_path, calls=None):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls() if calls is None else calls)
    return lab.build(repo, out), repo, out


def test_a_not_affected_call_off_the_lab_is_held_with_its_proof(tmp_path, monkeypatch):
    untested(monkeypatch)
    (rep, doc), _, _ = scan(tmp_path)
    call = next(c for c in lab.recorded_calls() if (c["cve"], c["device"]) == (WEBUI, "rtr-02"))
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert sec == "unconfirmed" and x["status"] == "unconfirmed" and not x["feature_off"]
    assert x["reason"]["code"] == "not lab-tested"
    assert x["reason"]["text"].startswith("looks not affected on Cisco IOS XE, which is not lab-tested yet")
    assert "sanitize.py --cve" in x["reason"]["closes"]
    assert x["lead"] == "not affected" and x["lead_basis"] == modelcalls.LEAD_HELD
    assert x["model_call"] == {"state": "held"}
    # its proof, checked word for word, stays with it
    assert x["proof"]["vendor_quote"]["text"] == " ".join(call["vendor_quote"].split())
    assert x["proof"]["basis"] == modelcalls.BASIS_HELD and x["proof"]["checks"]
    # held, not waiting: the model has nothing left to do for it
    assert not [r for r in doc["to_judge"] if (r["cve"], r["device"]) == (WEBUI, "rtr-02")]
    assert rep["model_calls"]["held"] == 4 and rep["model_calls"]["to_judge"] == 0


def test_a_held_call_is_ranked_at_the_priority_it_would_have_if_affected(tmp_path, monkeypatch):
    untested(monkeypatch)
    (held, _), _, _ = scan(tmp_path / "held")
    (waiting, _), _, _ = scan(tmp_path / "waiting", calls=[])
    for cid in (WEBUI, WEBUI_2, SNMP, SDWAN):
        h, w = lab.entry(held, cid, "rtr-02")[1], lab.entry(waiting, cid, "rtr-02")[1]
        assert (h["priority"], h["score"]) == (w["priority"], w["score"]), cid


def test_affected_calls_stand_off_the_lab(tmp_path, monkeypatch):
    untested(monkeypatch)
    (rep, _), _, _ = scan(tmp_path)
    for cid in (WEBUI, WEBUI_2, SNMP):
        sec, x = lab.entry(rep, cid, "rtr-01")
        assert (sec, x["status"], x["model_call"]) == ("findings", "affected", {"state": "accepted"}), cid
    assert lab.entry(rep, SDWAN, "rtr-01")[1]["reason"]["code"] == "output missing"    # its own unconfirmed


def test_on_a_lab_tested_platform_the_same_not_affected_call_stands(tmp_path):
    (rep, _), _, _ = scan(tmp_path)
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert (sec, x["status"], x["model_call"]) == ("not_affected", "not affected", {"state": "accepted"})
    assert rep["model_calls"]["held"] == 0 and rep["lab_tested"]["not_lab_tested"] == []


def test_the_report_lists_the_lab_tested_platforms_and_how_to_report_a_wrong_call(tmp_path, monkeypatch):
    untested(monkeypatch)
    (rep, _), _, _ = scan(tmp_path)
    lt = rep["lab_tested"]
    assert "Fortinet FortiOS" in lt["platforms"] and "Cisco IOS" not in lt["platforms"]
    assert lt["not_lab_tested"] == [{"platform": "Cisco IOS XE", "devices": ["rtr-01", "rtr-02"]}]
    assert lt["held"] == 4 and "sanitize.py --cve" in lt["report_wrong_call"]
    checks = vulnscan.load_checks()
    md, page = report.markdown(rep, checks), report.html_report(rep, checks)
    sec = md[md.index("## Lab-tested platforms"):]
    assert "The model's calls are lab-tested on: Fortinet FortiOS." in sec
    assert "Not lab-tested yet, in this run: Cisco IOS XE (rtr-01, rtr-02)" in sec and "(4 held this run)" in sec
    assert "If a call looks wrong on any platform, report it: run scripts/sanitize.py --cve" in sec
    assert "<h2>Lab-tested platforms</h2>" in page
    unc = md[md.index("## Unconfirmed"):md.index("## Lab-tested platforms")]
    assert "rtr-02: why unconfirmed: looks not affected on Cisco IOS XE" in unc and "lead (" in unc
    for text in (md, page, json.dumps(rep)):
        assert "version match only" not in text
    # held calls are not coverage gaps: the run had all it needed
    assert not [g for g in rep["coverage"]["gaps"] if WEBUI in g.get("cves", [])]


def test_the_lab_tested_list_names_every_lab_tested_platform_of_the_settings(tmp_path):
    (rep, _), _, _ = scan(tmp_path)
    assert rep["lab_tested"]["platforms"] == ["Cisco IOS XE", "Fortinet FortiOS"]
