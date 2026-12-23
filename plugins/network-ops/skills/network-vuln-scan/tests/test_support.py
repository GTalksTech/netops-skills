# Tests for end of security support looked up at run time (support.py, issue #62): endoflife.date
# with a per-platform note of which date ends security fixes, then the model reading the vendor's
# support-dates page, then a coverage gap. Recorded endoflife.date answers (read 2026-12-09) are in
# fixtures/advisories/endoflife; the clock is pinned, and no test reads the network.
import datetime as dt
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import advisories  # noqa: E402
import coverage  # noqa: E402
import support  # noqa: E402
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
EOL = FX / "advisories" / "endoflife"
TODAY = dt.date(2026, 12, 10)
PLATFORMS = vulnscan.load_platforms()
JUNOS_PAGE = "https://support.juniper.net/support/eol/software/junos/"


def recorded(product):
    return json.loads((EOL / f"{product}.json").read_text(encoding="utf-8"))


def out_dir(tmp_path, dates=None):
    """A scan folder with the recorded endoflife.date answers and, when given, the model's reads."""
    shutil.copytree(EOL, tmp_path / "advisories" / "endoflife")
    if dates is not None:
        (tmp_path / "calls").mkdir()
        (tmp_path / "calls" / support.DATES_FILE).write_text(json.dumps(dates), encoding="utf-8")
    return tmp_path


def pc(platform, os_=None):
    return advisories.for_device(PLATFORMS[platform], {"os": os_} if os_ else {})


def find(look, platform, version, os_=None):
    c = pc(platform, os_)
    return look.find(c, version, advisories.platform_label(c))


# ---------- the skill holds no dates ----------
def test_no_release_dates_ship_in_the_skill():
    assert not (SKILL / "settings" / "lifecycle.yaml").exists()
    assert not (SKILL / "scripts" / "lifecycle.py").exists()
    text = (SKILL / "settings" / "platforms.yaml").read_text(encoding="utf-8")
    assert not re.search(r"\b20\d\d-\d\d-\d\d\b", text)


@pytest.mark.parametrize("platform,product,field,label", [
    ("cisco_ios", "cisco-ios-xe", "eol", "Security Support"),
    ("fortinet", "fortios", "eoas", "End of Engineering Support"),
    ("paloalto_panos", "panos", "eol", "End-of-life Date")])
def test_each_note_names_the_date_that_ends_security_fixes(platform, product, field, label):
    """The per-platform note matches what endoflife.date says that date is (its own labels)."""
    cfg = support.setting(PLATFORMS[platform])
    assert (cfg["endoflife"], cfg["date"]) == (product, field)
    assert recorded(product)["response"]["result"]["labels"][field] == label
    assert cfg["vendor_page"].startswith("https://")


@pytest.mark.parametrize("version,expect", [
    ("17.09.04a", "17.9"), ("17.15.01", "17.15"), ("v7.4.2", "7.4"), ("7.4.2,build2571", "7.4"),
    ("10.2.7-h3", "10.2"), ("21.4R3-S5.4", "21.4"), ("9.18(3)56", "9.18"), ("15.1X49-D110", None), ("", None)])
def test_train(version, expect):
    assert support.train(version) == expect


# ---------- endoflife.date ----------
def test_endoflife_dates_with_the_lookup_day(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)
    s, why = find(look, "cisco_ios", "17.09.04a")
    assert why is None
    assert (s["name"], s["train"], s["end"], s["past"]) == ("Cisco IOS XE", "17.9", "2026-09-30", True)
    assert (s["via"], s["looked_up"], s["source"]) == ("endoflife.date", "2026-12-09",
                                                       "https://endoflife.date/cisco-ios-xe")
    assert find(support.Lookup(tmp_path, dt.date(2026, 9, 30)), "cisco_ios", "17.9.4")[0]["past"] is False
    assert find(look, "cisco_ios", "17.15.01")[0]["past"] is False
    # a current release endoflife.date gives no date yet: supported, no end
    s, _ = find(look, "cisco_ios", "26.1.1")
    assert (s["end"], s["past"]) == (None, False)


def test_fortios_names_two_dates(tmp_path):
    """FortiOS: end of engineering support (eoas) warns, end of support (eol) is critical."""
    cfg = support.setting(PLATFORMS["fortinet"])
    assert (cfg["date"], cfg["critical_date"]) == ("eoas", "eol")
    assert recorded("fortios")["response"]["result"]["labels"]["eol"] == "End of Support"
    look = support.Lookup(out_dir(tmp_path), TODAY)
    s, _ = find(look, "fortinet", "v7.4.2")
    assert (s["end"], s["critical_end"], s["past"], s["level"]) == ("2027-05-11", "2028-11-11", False, None)
    assert find(look, "fortinet", "8.0.1")[0]["past"] is False


FGT = {"name": "fw", "version": "v7.2.8"}


def test_fortios_before_end_of_engineering_support_has_no_line(tmp_path):
    look = support.Lookup(out_dir(tmp_path), dt.date(2025, 3, 31))      # 7.2's end of engineering support
    s, _ = find(look, "fortinet", FGT["version"])
    assert s["level"] is None and support.warning(FGT, s) is None
    assert look.state(pc("fortinet"), FGT["version"], "Fortinet FortiOS") == "supported"


def test_fortios_between_the_dates_is_a_warning(tmp_path):
    look = support.Lookup(out_dir(tmp_path), dt.date(2026, 6, 1))       # 7.2: past 2025-03-31, before 2026-09-30
    w = support.warning(FGT, find(look, "fortinet", FGT["version"])[0])
    assert (w["level"], w["fixes_ended"], w["past"]) == ("warning", False, True)
    assert w["line"] == ("Fortinet FortiOS 7.2: end of engineering support 2025-03-31: no new releases; security "
                         "fixes end 2026-09-30 (endoflife.date, looked up 2026-12-09): plan the move to a "
                         "supported release before 2026-09-30")
    # the upgrade target still avoids a train past its end of engineering support
    assert look.state(pc("fortinet"), FGT["version"], "Fortinet FortiOS") == "past"


def test_fortios_after_end_of_support_is_critical(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)                     # 7.2: past 2026-09-30
    w = support.warning(FGT, find(look, "fortinet", FGT["version"])[0])
    assert (w["level"], w["fixes_ended"]) == ("critical", True)
    assert w["line"] == ("Fortinet FortiOS 7.2: end of support 2026-09-30: no more security fixes (endoflife.date, "
                         "looked up 2026-12-09): no patch will come for v7.2.8; move to a supported release, or "
                         "replace the device if it cannot run one")
    assert vulnscan.report.support_level(w) == "Critical"


def test_panos_is_one_standard_support_date(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)
    s, _ = find(look, "paloalto_panos", "10.2.7-h3")
    assert "critical_end" not in s and (s["level"], s["fixes_ended"]) == ("warning", True)
    w = support.warning({"name": "pa", "version": "10.2.7-h3"}, s)
    assert w["line"] == ("Palo Alto PAN-OS 10.2 no longer receives security fixes (end of standard support "
                         "2025-08-27; endoflife.date, looked up 2026-12-09): no patch will come for 10.2.7-h3; move "
                         "to a supported release, or replace the device if it cannot run one (extended support "
                         "contracts are not counted)")
    assert "Extended Support+" not in (SKILL / "settings" / "platforms.yaml").read_text(encoding="utf-8")
    assert vulnscan.report.support_level(w) == "Warning"
    assert support.warning({"name": "pa", "version": "12.1.2"}, find(look, "paloalto_panos", "12.1.2")[0]) is None


def test_a_train_endoflife_date_does_not_list_goes_to_the_vendor_page(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)
    c = pc("cisco_ios")
    assert look.device({"name": "old-rtr", "version": "16.9.8"}, c, "Cisco IOS XE") is None
    (ask,) = look.document()["to_read"]
    assert (ask["platform"], ask["train"], ask["devices"]) == ("Cisco IOS XE", "16.9", ["old-rtr"])
    assert ask["vendor_page"] == support.setting(c)["vendor_page"]
    assert "endoflife.date lists no release 16.9 for cisco-ios-xe" in ask["why"]


def test_fetch_saves_each_answer_with_the_day_and_keeps_it_on_failure(tmp_path):
    asked, adv = [], tmp_path / "advisories"

    def get(url):
        asked.append(url)
        return recorded(url.rsplit("/", 1)[1])["response"]
    errs = support.fetch(PLATFORMS, ["cisco_ios", "fortinet", "cisco_asa"], adv, log=lambda m: None,
                         get=get, today=TODAY)
    assert errs == {"cisco-ios-xe": None, "fortios": None}           # ASA: endoflife.date has no product
    assert asked == ["https://endoflife.date/api/v1/products/cisco-ios-xe",
                     "https://endoflife.date/api/v1/products/fortios"]
    saved = support.load(adv)["fortios"]
    assert (saved["looked_up"], saved["response"]["result"]["name"]) == ("2026-12-10", "fortios")

    def down(url):
        raise RuntimeError(f"{url}: URLError: offline (after 2 tries)")
    errs = support.fetch(PLATFORMS, ["fortinet"], adv, log=lambda m: None, get=down,
                         today=TODAY + dt.timedelta(days=3))
    assert "offline" in errs["fortios"]
    saved = support.load(adv)["fortios"]
    assert saved["looked_up"] == "2026-12-10" and saved["response"] and saved["error_on"] == "2026-12-13"
    # the last answer still gives the date, with the day it was read
    s, _ = find(support.Lookup(tmp_path, TODAY), "fortinet", "7.4.2")
    assert (s["end"], s["looked_up"]) == ("2027-05-11", "2026-12-10")


def test_an_old_endoflife_answer_gets_a_note(tmp_path):
    later = dt.date(2026, 12, 9) + dt.timedelta(days=support.ENDOFLIFE_STALE_DAYS + 1)
    look = support.Lookup(out_dir(tmp_path), later)
    find(look, "cisco_ios", "17.9.4")
    find(look, "cisco_ios", "17.12.1")
    (note,) = look.problems
    assert note.startswith("end-of-support dates for cisco-ios-xe were read from endoflife.date 31 days ago, "
                           "on 2026-12-09")
    assert support.Lookup(out_dir(tmp_path / "b"), TODAY).problems == []


def test_a_failed_first_read_is_a_reason_not_a_date(tmp_path):
    adv = tmp_path / "advisories"
    support.fetch(PLATFORMS, ["fortinet"], adv, log=lambda m: None, get=lambda url: None, today=TODAY)
    s, why = find(support.Lookup(tmp_path, TODAY), "fortinet", "7.4.2")
    assert s is None and "endoflife.date could not be read (endoflife.date has no such product)" in why


# ---------- the model's read of the vendor page ----------
ASA_READ = {"platform": "Cisco ASA", "train": "9.18", "end": "2025-09-30", "label": "end of vulnerability support",
            "source_url": "https://www.cisco.com/c/en/us/products/eos-eol-listing.html",
            "quote": "Made-up test record: 9.18 End of Vulnerability/Security Support 2025-09-30",
            "read": "2026-11-20"}


def test_no_endoflife_product_hands_the_vendor_page_to_the_model(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)
    c = pc("cisco_asa")
    for n in ("asa-01", "asa-02"):
        assert look.device({"name": n, "version": "9.18(3)56"}, c, "Cisco ASA") is None
    doc = look.document()
    assert doc["dates_file"] == str(tmp_path / "calls" / "support-dates.json") and "--judged" in doc["how"]
    (ask,) = doc["to_read"]
    assert ask["devices"] == ["asa-01", "asa-02"] and ask["vendor_page"] == ASA_READ["source_url"]
    assert [u["device"] for u in look.unknown] == ["asa-01", "asa-02"]


def test_the_models_date_gives_the_warning(tmp_path):
    look = support.Lookup(out_dir(tmp_path, [ASA_READ]), TODAY)
    s = look.device({"name": "asa-01", "version": "9.18(3)56"}, pc("cisco_asa"), "Cisco ASA")
    w = support.warning({"name": "asa-01", "version": "9.18(3)56"}, s)
    assert w["line"].startswith("Cisco ASA 9.18 no longer receives security fixes (end of vulnerability support "
                                "2025-09-30; the vendor's page, read by the model, looked up 2026-11-20)")
    assert w["source"] == ASA_READ["source_url"] and look.document() is None and look.unknown == []


def test_the_models_read_is_saved_and_reused_after_its_file_is_gone(tmp_path):
    """Issue #65: the model's reads are saved by the script like its CVE calls, so a later run (a
    scheduled one with no model too) reuses them until they are too old."""
    support.Lookup(out_dir(tmp_path, [ASA_READ]), TODAY)
    (tmp_path / "calls" / support.DATES_FILE).unlink()
    look = support.Lookup(tmp_path, TODAY)
    s = look.device({"name": "asa-01", "version": "9.18(3)56"}, pc("cisco_asa"), "Cisco ASA")
    assert s["end"] == "2025-09-30" and look.document() is None
    later = dt.date.fromisoformat(ASA_READ["read"]) + dt.timedelta(days=support.MODEL_MAX_AGE_DAYS + 1)
    old = support.Lookup(tmp_path, later)
    assert old.device({"name": "asa-01", "version": "9.18(3)56"}, pc("cisco_asa"), "Cisco ASA") is None
    # a saved file that cannot be read is never overwritten
    saved = tmp_path / "calls" / support.SAVED_DATES_FILE
    saved.write_text("{not json", encoding="utf-8")
    (tmp_path / "calls" / support.DATES_FILE).write_text(json.dumps([ASA_READ]), encoding="utf-8")
    look = support.Lookup(tmp_path, TODAY)
    assert any("saved end-of-support dates file" in p for p in look.problems)
    assert saved.read_text(encoding="utf-8") == "{not json"


JUNOS_READ = {"platform": "Juniper Junos", "train": "21.4", "end": "2026-06-30", "label": "end of engineering",
              "critical_end": "2027-06-30", "critical_label": "end of support",
              "critical_quote": "Made-up test record: 21.4 End of Support 2027-06-30",
              "source_url": JUNOS_PAGE, "quote": "Made-up test record: 21.4 End of Engineering 2026-06-30",
              "read": "2026-11-20"}


@pytest.mark.parametrize("today,level,start", [
    (dt.date(2026, 6, 30), None, None),
    (TODAY, "warning", "Juniper Junos 21.4: end of engineering 2026-06-30: no new releases; security fixes end "
                       "2027-06-30 (the vendor's page, read by the model, looked up 2026-12-10)"),
    (dt.date(2027, 7, 1), "critical", "Juniper Junos 21.4: end of support 2027-06-30: no more security fixes (the "
                                      "vendor's page, read by the model, looked up 2027-07-01)")])
def test_a_model_read_with_two_dates(tmp_path, today, level, start):
    """Each case reads the page on its own day (a read is never later than today, nor too old)."""
    look = support.Lookup(out_dir(tmp_path, [{**JUNOS_READ, "read": today.isoformat()}]), today)
    s = look.device({"name": "srx-01", "version": "21.4R3-S5.4"}, pc("juniper_junos"), "Juniper Junos")
    assert (s["end"], s["critical_end"], s["level"]) == ("2026-06-30", "2027-06-30", level)
    w = support.warning({"name": "srx-01", "version": "21.4R3-S5.4"}, s)
    assert (w is None) if level is None else w["line"].startswith(start)


@pytest.mark.parametrize("bad,problem", [
    ({"critical_end": "June 2027"}, "critical_end must be YYYY-MM-DD"),
    ({"critical_end": "2026-01-01"}, "critical_end must not be before end"),
    ({"critical_quote": ""}, "critical_quote must hold the page's words")])
def test_an_unusable_second_date_is_reported_and_asked_again(tmp_path, bad, problem):
    look = support.Lookup(out_dir(tmp_path, [{**JUNOS_READ, **bad}]), TODAY)
    assert any(problem in p for p in look.problems)
    assert look.device({"name": "srx-01", "version": "21.4R3-S5.4"}, pc("juniper_junos"), "Juniper Junos") is None
    assert look.document()["to_read"][0]["train"] == "21.4"


def test_a_page_with_no_date_is_a_gap_and_not_asked_again(tmp_path):
    look = support.Lookup(out_dir(tmp_path, [{**ASA_READ, "end": None, "quote": None}]), TODAY)
    assert look.device({"name": "asa-01", "version": "9.18(3)56"}, pc("cisco_asa"), "Cisco ASA") is None
    assert look.document() is None
    (u,) = look.unknown
    assert "names no date for 9.18, read by the model on 2026-11-20" in u["why"]


@pytest.mark.parametrize("bad,problem", [
    ({"end": "30 Sep 2025"}, "end must be YYYY-MM-DD"),
    ({"quote": ""}, "quote must hold the page's words"),
    ({"source_url": "http://x"}, "source_url must be the https page"),
    ({"read": "2026-12-31"}, "read must be the day you read the page"),        # after the pinned today
    ({"train": None}, "it needs platform and train")])
def test_an_unusable_read_is_reported_and_asked_again(tmp_path, bad, problem):
    look = support.Lookup(out_dir(tmp_path, [{**ASA_READ, **bad}]), TODAY)
    assert any(problem in p for p in look.problems)
    look.device({"name": "asa-01", "version": "9.18(3)56"}, pc("cisco_asa"), "Cisco ASA")
    assert look.document()["to_read"][0]["train"] == "9.18"


def test_an_old_read_is_asked_again(tmp_path):
    old = (TODAY - dt.timedelta(days=support.MODEL_MAX_AGE_DAYS + 1)).isoformat()
    look = support.Lookup(out_dir(tmp_path, [{**ASA_READ, "read": old}]), TODAY)
    assert look.device({"name": "asa-01", "version": "9.18(3)56"}, pc("cisco_asa"), "Cisco ASA") is None
    assert look.document()["to_read"][0]["platform"] == "Cisco ASA"


def test_classic_ios_is_not_read_from_the_ios_xe_product(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)
    c = pc("cisco_ios", "IOS")
    assert look.device({"name": "old-sw", "version": "15.2(7)E9"}, c, advisories.platform_label(c)) is None
    assert look.document()["to_read"][0]["platform"] == "Cisco IOS"


# ---------- neither: a coverage gap, never a guess ----------
def test_no_source_is_a_coverage_gap(tmp_path):
    look = support.Lookup(out_dir(tmp_path), TODAY)
    c = pc("dell_os10")
    assert look.device({"name": "dell-sw-01", "version": "10.5.5.4"}, c, advisories.platform_label(c)) is None
    assert look.document() is None
    (g,) = coverage.with_support_gaps([], look.unknown)
    assert (g["key"], g["kind"], g["devices"]) == ("support:dell-sw-01", "support", ["dell-sw-01"])
    assert "no support-dates page is set for Dell SmartFabric OS10" in g["what"]
    assert "settings/platforms.yaml" in g["fix"]
    assert coverage.KIND_LABEL["support"] == "end of security support not known"


def test_the_scan_reports_gaps_and_asks_for_the_pages(tmp_path, monkeypatch):
    """The sample network: endoflife.date answers for IOS XE, FortiOS and PAN-OS; the other
    platforms with a vendor page wait for the model; the rest are coverage gaps."""
    monkeypatch.setattr(vulnscan, "_today", lambda: TODAY)
    shutil.copytree(FX / "advisories", tmp_path / "advisories")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    rep = json.loads(json.dumps(vulnscan.build(args), default=str))
    asked = {(a["platform"], a["train"]) for a in args.to_judge["end_of_support"]["to_read"]}
    assert ("Juniper Junos", "21.4") in asked and ("Cisco ASA", "9.18") in asked
    assert rep["model_calls"]["end_of_support_to_read"] == len(asked)
    gaps = {g["devices"][0] for g in rep["coverage"]["gaps"] if g["kind"] == "support"}
    assert {"srx-01", "asa-01", "dell-sw-01"} <= gaps
    assert not gaps & {"hq-core-sw-01", "fw-01", "pa-fw-01"}          # dated by endoflife.date
    assert {w["device"] for w in rep["end_of_security_support"]} >= {"hq-core-sw-01", "pa-fw-01"}
    assert all("looked up 2026-12-09" in w["line"] for w in rep["end_of_security_support"])


def test_the_refresh_reads_endoflife_date_only_through_the_patched_getter(tmp_path):
    """conftest.py keeps endoflife.date off the network: a refresh keeps the recorded answers."""
    shutil.copytree(EOL, tmp_path / "endoflife")
    errs = support.fetch(PLATFORMS, ["cisco_ios"], tmp_path, log=lambda m: None, today=TODAY)
    assert "no network in tests" in errs["cisco-ios-xe"]
    assert support.load(tmp_path)["cisco-ios-xe"]["looked_up"] == "2026-12-09"
    assert sorted(os.listdir(tmp_path / "endoflife")) == sorted(os.listdir(EOL))


def test_the_report_heads_a_critical_line_critical(tmp_path):
    """The upgrade plan and the workbook head the line Critical after the end of security fixes,
    Warning otherwise; the CLI summary does the same."""
    import workbook
    look = support.Lookup(out_dir(tmp_path), TODAY)
    crit = support.warning(FGT, find(look, "fortinet", FGT["version"])[0])
    pa = support.warning({"name": "pa", "version": "10.2.7-h3"}, find(look, "paloalto_panos", "10.2.7-h3")[0])
    rep = {"upgrade_plan": [{"device": "fw", "version": "v7.2.8", "upgrade_to": "7.4.8", "cves": 1, "clears": 1,
                             "end_of_security_support": crit}],
           "end_of_security_support": [{"device": "fw", "version": "v7.2.8", **crit},
                                       {"device": "pa", "version": "10.2.7-h3", **pa}]}
    md = "\n".join(vulnscan.report._md_upgrade(rep))
    assert "  - Critical: Fortinet FortiOS 7.2: end of support 2026-09-30: no more security fixes" in md
    assert "  - Warning: Palo Alto PAN-OS 10.2 no longer receives security fixes" in md
    assert "<strong>Critical:</strong> Fortinet FortiOS 7.2" in "".join(vulnscan.report._html_upgrade(rep))
    (row,) = workbook.upgrade_rows(rep)
    assert row["End of security support"].startswith("Critical: Fortinet FortiOS 7.2: end of support 2026-09-30")


@pytest.mark.parametrize("today,reason", [
    (TODAY, "past end of security support"),
    (dt.date(2026, 6, 1), "past end of engineering support; security fixes end 2026-09-30")])
def test_the_top_action_names_the_support_line(tmp_path, today, reason):
    look = support.Lookup(out_dir(tmp_path), today)
    w = support.warning(FGT, find(look, "fortinet", FGT["version"])[0])
    rep = {"ranking": "priority", "devices": [{"name": "fw", "platform": "fortinet", "version": "v7.2.8"}],
           "findings": [{"type": "cve", "id": "CVE-2099-0001", "kev": False,
                         "devices": [{"device": "fw", "version": "v7.2.8", "priority": "P2", "score": 50}]}],
           "upgrade_plan": [{"device": "fw", "version": "v7.2.8", "upgrade_to": "7.4.8",
                             "end_of_security_support": w}]}
    (act,) = vulnscan.report.upgrade_actions(rep)
    assert act["reasons"][0].lower() == reason
