# Tests for one upgrade target per device (issue #24): the release that fixes every affected CVE
# on a device, the per-CVE fixed releases it rests on, the workaround where no fixed release
# exists, and the one-line warning when the running release no longer receives security fixes.
# Dates are pinned with `today` so the tests do not change as the calendar moves.
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import support  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

FX = HERE / "fixtures"
TODAY = dt.date(2026, 12, 10)
PLATFORMS = vulnscan.load_platforms()


# ---------- the target (versions.upgrade_target) ----------
def test_target_is_the_earliest_release_that_fixes_every_cve():
    t = versions.upgrade_target("17.9.4", {"A": ["17.9.5", "17.12.4"], "B": ["17.9.6", "17.12.3"]})
    assert t == {"target": "17.9.6", "options": ["17.9.6", "17.12.4"], "no_fix": []}


def test_target_is_never_a_downgrade():
    t = versions.upgrade_target("17.12.4", {"A": ["17.9.8", "17.12.6", "17.15.4"]})
    assert t["target"] == "17.12.6" and "17.9.8" not in t["options"]
    # a fix only on an older train is no fix for this device
    assert versions.upgrade_target("17.12.4", {"A": ["17.9.8"]}) == {"target": None, "options": [], "no_fix": ["A"]}


def test_target_prefers_a_train_still_getting_security_fixes():
    sup = {"17.9": "past", "17.12": "supported"}
    t = versions.upgrade_target("17.9.4", {"A": ["17.9.8", "17.12.6", "17.15.4"]},
                                lambda r: sup.get(support.train(r)))
    assert t["target"] == "17.12.6" and t["options"] == ["17.9.8", "17.12.6", "17.15.4"]
    # a train not in the table is preferred over one known past its end
    t = versions.upgrade_target("17.9.4", {"A": ["17.9.8", "17.15.4"]}, lambda r: sup.get(support.train(r)))
    assert t["target"] == "17.15.4"
    # only past trains fix them: the earliest is still named
    assert versions.upgrade_target("17.9.4", {"A": ["17.9.8"]}, lambda r: "past")["target"] == "17.9.8"
    # the running train with no known end is not left for a newer supported one (no needless jump)
    t = versions.upgrade_target("17.13.1", {"A": ["17.13.2", "17.15.4"]},
                                lambda r: {"17.15": "supported"}.get(support.train(r)))
    assert t["target"] == "17.13.2"


def test_vendor_style_releases_map_to_their_train():
    """IOS-XE writes 17.09.05: the same train (17.9) and the same endoflife.date release as 17.9.5."""
    assert versions.clears("17.09.05", ["17.9.5"]) and not versions.clears("17.09.04", ["17.9.5"])
    assert support.train("17.09.05") == "17.9"
    t = versions.upgrade_target("17.09.04", {"A": ["17.09.05", "17.12.4"]},
                                lambda r: "past" if support.train(r) == "17.9" else "supported")
    assert t["target"] == "17.12.4"


def test_cves_without_a_fixed_release_are_listed_not_blocking():
    t = versions.upgrade_target("7.4.2", {"A": ["7.4.3"], "B": [], "C": None})
    assert t == {"target": "7.4.3", "options": ["7.4.3"], "no_fix": ["B", "C"]}
    assert versions.upgrade_target("7.4.2", {"B": []}) == {"target": None, "options": [], "no_fix": ["B"]}


def test_no_single_release_fixes_them_all():
    t = versions.upgrade_target("17.9.4", {"A": ["17.9.8"], "B": ["17.12.6"]})
    assert t["target"] is None and t["no_fix"] == []


def test_fix_points_from_cve5_and_nvd():
    blocks = [{"product": "Junos OS", "versions": [
        {"version": "21.4", "lessThan": "21.4R3-S5", "status": "affected"},
        {"version": "22.4", "lessThan": "22.4R2-S2, 22.4R3", "status": "affected"},
        {"version": "21.1", "lessThan": "21.1*", "status": "affected"},           # wildcard: no release
        {"version": "10.2", "status": "affected", "changes": [{"at": "10.2.7-h8", "status": "unaffected"}]}]},
        {"product": "Other", "versions": [{"version": "0", "lessThan": "9.9", "status": "affected"}]}]
    cpe = [{"criteria": "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", "versionEndExcluding": "23.2R2"}]
    assert versions.fix_points(blocks, "^Junos", cpe, ["juniper:junos"]) == \
        ["21.4R3-S5", "22.4R2-S2", "22.4R3", "10.2.7-h8", "23.2R2"]


# ---------- the scan (fixture snapshots and the recorded advisory cache in, the report out) ----------
@pytest.fixture
def rep(tmp_path, monkeypatch):
    """The sample network with the model's calls (fake_model.SAMPLE), and srx-01's two J-Web CVEs
    judged affected, so its upgrade target shows the train rule. CVE-2023-36845 was cached before
    the scan kept the vendor's text: the test gives it Juniper's description as its text."""
    monkeypatch.setattr(vulnscan, "_today", lambda: TODAY)
    # the model's recorded reads of vendor support-dates pages (endoflife.date has no Junos or ASA)
    (tmp_path / "calls").mkdir()
    shutil.copy(FX / "model-calls" / "support-dates-sample.json", tmp_path / "calls" / "support-dates.json")
    shutil.copytree(FX / "advisories", tmp_path / "advisories")
    f = tmp_path / "advisories" / "cve" / "CVE-2023-36845.json"
    r = json.loads(f.read_text(encoding="utf-8"))
    r["advisory"] = {"id": "CVE-2023-36845", "url": None, "revision": r["published"], "updated": r["published"],
                     "condition": {"text": r["description"], "source": "CVE.org record CVE-2023-36845", "url": None},
                     "workaround": None, "check_commands": []}
    f.write_text(json.dumps(r), encoding="utf-8")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    srx = {("CVE-2023-36844", "srx-01"): "affected", ("CVE-2023-36845", "srx-01"): "affected"}
    out, _ = fake_model.scan_judged(args, {**fake_model.SAMPLE, **srx})
    return json.loads(json.dumps(out, default=str))


def plan(rep):
    return {r["device"]: r for r in rep["upgrade_plan"]}


def affected(rep, device):
    return {f["id"]: x for f in rep["findings"] if f["type"] == "cve" for x in f["devices"] if x["device"] == device}


def test_the_target_clears_every_affected_cve_on_the_device(rep):
    p = plan(rep)
    for name, r in p.items():
        mine = affected(rep, name)
        assert r["cves"] == len(mine)
        if r["upgrade_to"]:
            no_fix = {x["cve"] for x in r["no_fixed_release"]}
            for cid, x in mine.items():
                assert cid in no_fix or versions.clears(r["upgrade_to"], x["fixed_releases"]), (name, cid)
                assert not x["fixed_releases"] or cid in r["fixed_per_cve"]
            assert versions.cmp(r["upgrade_to"], r["version"]) > 0
    # dell-sw-01's calls are unconfirmed (cached before the vendor text): no target from them, but
    # each call still carries its fixed releases, read from Dell's own range end
    assert "dell-sw-01" not in p
    dell = {f["id"]: x for f in rep["unconfirmed"] for x in f["devices"] if x["device"] == "dell-sw-01"}
    assert len(dell) == 3 and dell["CVE-2026-63695"]["fixed_releases"] == ["10.6.1.3"]
    assert dell["CVE-2024-38486"]["fixed_releases"] == ["10.5.5.11", "10.6.1.3"]


def test_the_target_skips_a_train_past_its_security_support(rep):
    """srx-01 runs Junos 21.4 (end of engineering 2024-12-20, read by the model from Juniper's page):
    Juniper names 21.4R3-S5, but the target is the earliest release on a train not known past its
    end, and 21.4R3-S5 stays an option."""
    r = plan(rep)["srx-01"]
    assert r["upgrade_to_past_support"] is False
    assert r["upgrade_to"].startswith("23.2") and "21.4R3-S5" in r["upgrade_options"]
    assert r["clears"] == 2 and r["no_fixed_release"] == []
    assert set(r["fixed_per_cve"]) == {"CVE-2023-36844", "CVE-2023-36845"}
    assert "21.4R3-S5" in r["fixed_per_cve"]["CVE-2023-36845"]


def test_no_fix_shows_the_vendor_workaround(rep):
    r = plan(rep)["fw-01"]
    assert r["upgrade_to"] is None and r["clears"] == 0
    (nf,) = r["no_fixed_release"]
    assert nf["cve"] == "CVE-2024-21762" and nf["workaround"].startswith("Workaround : disable SSL VPN")
    assert nf["advisory"] == "https://fortiguard.fortinet.com/psirt/FG-IR-24-015"
    acc = {x["cve"]: x for x in plan(rep)["hq-acc-sw-01"]["no_fixed_release"]}
    assert acc["CVE-2025-20352"]["workaround"].startswith("There are no workarounds that address this "
                                                          "vulnerability. However, there is a mitigation.")


def test_releases_past_security_support_carry_the_warning(rep):
    p = plan(rep)
    w = p["srx-01"]["end_of_security_support"]
    assert w["line"] == ("Juniper Junos 21.4 no longer receives security fixes (end of engineering 2024-12-20; "
                         "the vendor's page, read by the model, looked up 2026-11-20): no patch will come for "
                         "21.4R3-S4.9; move to a supported release, or replace the device if it cannot run one")
    assert w["source"] == "https://support.juniper.net/support/eol/software/junos/"
    core = p["hq-core-sw-01"]["end_of_security_support"]                     # IOS XE 17.9, from endoflife.date
    assert (core["end"], core["via"], core["looked_up"]) == ("2026-09-30", "endoflife.date", "2026-12-09")
    assert core["line"].startswith("Cisco IOS XE 17.9 no longer receives security fixes (end of "
                                   "vulnerability/security support 2026-09-30; endoflife.date, looked up 2026-12-09)")
    assert p["hq-acc-sw-01"]["end_of_security_support"] is None              # 17.15: fixes until 2028
    assert p["fw-01"]["end_of_security_support"] is None
    # pa-fw-01 runs PAN-OS 10.2: endoflife.date's date is Palo Alto's end of standard support;
    # extended support contracts are not counted
    pa = next(w for w in rep["end_of_security_support"] if w["device"] == "pa-fw-01")
    assert (pa["train"], pa["end"], pa["label"]) == ("10.2", "2025-08-27", "end of standard support")
    assert pa["line"].endswith("(extended support contracts are not counted)")
    assert {w["device"] for w in rep["end_of_security_support"]} == {"hq-edge-rtr-01", "hq-core-sw-01", "srx-01",
                                                                       "pa-fw-01"}


def test_the_report_shows_the_plan(rep):
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    page = vulnscan.report.html_report(rep, vulnscan.load_checks())
    sec = md[md.index("## Upgrade plan"):md.index("## Findings by priority")]
    assert "- **srx-01** (21.4R3-S4.9): upgrade to 23.2R2: fixes all 2 affected CVEs." in sec
    assert "dell-sw-01" not in sec      # unconfirmed calls are not counted
    assert "  - Warning: Juniper Junos 21.4 no longer receives security fixes" in sec
    assert "  - No fixed release for [CVE-2024-21762](https://fortiguard.fortinet.com/psirt/FG-IR-24-015). " \
           "Workaround: Workaround : disable SSL VPN" in sec
    assert "Fixed in, per CVE: CVE-2023-36844: 21.4R3-S5," in sec
    assert "<h2>Upgrade plan (" in page and "no longer receives security fixes" in page
    acts = {a["key"]: a for a in rep["summary"]["actions"]}
    assert "(to 23.2R2: fixes all its CVEs)" in acts["upgrade:juniper_junos:21.4R3-S4.9"]["action"]
    assert "upgrade:dell_os10:10.5.5.4" not in acts
    assert "past end of security support" in acts["upgrade:juniper_junos:21.4R3-S4.9"]["reasons"][0].lower()


# --- independent review 2026-12-05 ---

def test_placeholder_only_version_data_is_unknown_not_unaffected():
    import versions
    blk = [{"product": "Cisco IOS XE Software", "versions": [{"version": "n/a"}]}]
    assert versions.affected_by("17.9.1", blk, "IOS XE") == ("unknown", None)
    blk = [{"product": "Cisco IOS XE Software", "versions": [{"version": "0", "lessThan": "unspecified"}]}]
    assert versions.affected_by("17.9.1", blk, "IOS XE") == ("unknown", None)


def test_iosxe_3x_rebuild_with_dotted_letters_matches_cisco_form():
    import versions
    assert versions.same("03.16.04b.S", "3.16.4bS") and versions.same("03.08.05.E", "3.8.5E")


# ---------- issue #80: in-between train fixes, evidence-based cross-train clearing, and why-no-target ----------
def test_upgrade_target_uses_cross_train_evidence_without_overriding_same_train():
    fixed = {"CVE-2025-20338": ["17.17.1"], "CVE-2025-20352": ["17.18.1a"], "CVE-2026-20272": ["17.18.4"]}
    # without evidence, same-train semantics stay: no single release clears them all
    assert versions.upgrade_target("17.16.1a", fixed) == {"target": None, "options": [], "no_fix": []}
    # with evidence proving 17.18.4 clears CVE-2025-20338: 17.18.4 wins
    t = versions.upgrade_target("17.16.1a", fixed, cleared=lambda c, r: c == "CVE-2025-20338" and r == "17.18.4")
    assert t == {"target": "17.18.4", "options": ["17.18.4"], "no_fix": []}
    # a later-train release that is still affected (evidence returns False) is not chosen
    t = versions.upgrade_target("17.16.1a", fixed, cleared=lambda c, r: False)
    assert t == {"target": None, "options": [], "no_fix": []}
    # cross-train evidence never overrides a same-train first_fixed (17.18.1a < 17.18.4 for CVE-2026-20272)
    t = versions.upgrade_target("17.16.1a", fixed, cleared=lambda c, r: True)
    assert t["options"] == ["17.17.1", "17.18.4"] and "17.18.1a" not in t["options"]


def test_fixed_releases_without_key_checks_affected_list_for_later_trains():
    """Without a PSIRT key (no first_fixed), fixed_releases uses each CVE's own affected list:
    a later-train candidate clears an in-between-train CVE only when the record marks it unaffected."""
    pcfg = PLATFORMS["cisco_ios"]

    def make_hit(cid, affected_versions):
        return {"cve": cid, "record": {"id": cid, "source": "Cisco CSAF test", "cpe": [],
                "affected": [{"product": "Cisco IOS XE Software", "defaultStatus": "unaffected",
                              "versions": affected_versions}]}}

    # 17.18.4 is NOT affected by CVE-2025-20338 -> 17.18.4 clears all three
    hits = [
        make_hit("CVE-2025-20338", [{"version": "17.16.1a", "lessThan": "17.17.1", "status": "affected"}]),
        make_hit("CVE-2025-20352", [{"version": "17.16.1a", "lessThan": "17.18.1a", "status": "affected"}]),
        make_hit("CVE-2026-20272", [{"version": "17.16.1a", "lessThan": "17.18.4", "status": "affected"}]),
    ]
    fixed = vulnscan.fixed_releases(hits, "17.16.1a", pcfg)
    assert fixed["CVE-2025-20338"] == ["17.17.1", "17.18.1a"]
    assert versions.upgrade_target("17.16.1a", fixed)["target"] == "17.18.4"

    # Regression: later-train release 17.18.4 IS still affected by CVE-2025-20338 -> not chosen
    hits_affected = [
        make_hit("CVE-2025-20338", [
            {"version": "17.16.1a", "lessThan": "17.17.1", "status": "affected"},
            {"version": "17.18.1a", "status": "affected"},
            {"version": "17.18.4", "status": "affected"},
        ]),
        make_hit("CVE-2025-20352", [
            {"version": "17.16.1a", "lessThan": "17.18.1a", "status": "affected"},
            {"version": "17.17.1", "status": "affected"},
        ]),
        make_hit("CVE-2026-20272", [
            {"version": "17.16.1a", "lessThan": "17.18.4", "status": "affected"},
            {"version": "17.17.1", "status": "affected"},
        ]),
    ]
    fixed_bad = vulnscan.fixed_releases(hits_affected, "17.16.1a", pcfg)
    assert fixed_bad["CVE-2025-20338"] == ["17.17.1"]
    assert versions.upgrade_target("17.16.1a", fixed_bad)["target"] is None


def test_no_single_release_report_explains_why():
    """When no named release can be proven to clear every CVE, the JSON, Markdown, HTML and
    workbook all say why instead of leaving the target blank."""
    import workbook
    facts = [{"name": "sw-1", "platform": "cisco_ios", "os": "ios_xe", "version": "17.16.1a",
              "model": "C9300", "kind": "switch", "site": "hq", "internet_facing": False}]
    findings = [
        {"type": "cve", "id": "CVE-2025-20338", "title": "In-between fix", "kev": None,
         "priority": "P4", "score": 30, "links": {"advisory": "https://example.com/a"},
         "devices": [{"device": "sw-1", "version": "17.16.1a", "priority": "P4", "score": 30,
                      "feature_off": False, "fixed_releases": ["17.17.1"]}]},
        {"type": "cve", "id": "CVE-2025-20352", "title": "Later train fix", "kev": None,
         "priority": "P3", "score": 60, "links": {"advisory": "https://example.com/b"},
         "devices": [{"device": "sw-1", "version": "17.16.1a", "priority": "P3", "score": 60,
                      "feature_off": False, "fixed_releases": ["17.18.1a"]}]},
    ]
    cache = {
        "records": {},
        "openvuln": {"cisco_ios": {
            "17.17.1": {"os": "iosxe", "advisories": [{"id": "a2", "cves": ["CVE-2025-20352"]}]},
            "17.18.1a": {"os": "iosxe", "error": "Cisco's Software Checker does not know iosxe version 17.18.1a (INVALID_IOS_VERSION)"},
        }},
    }
    rows = vulnscan.upgrade_plan(findings, facts, PLATFORMS, today=TODAY, cache=cache)
    (r,) = rows
    assert r["upgrade_to"] is None and r["clears"] == 0
    assert "17.17, 17.18" in r["no_target_reason"]
    assert "17.17.1 is still affected by CVE-2025-20352" in r["no_target_reason"]
    assert "17.18.1a could not be verified for CVE-2025-20338" in r["no_target_reason"]
    rep = {"kind": "vuln-scan", "ranking": "priority", "generated": "2026-12-10T10:00:00",
           "devices": facts, "counts": {"P1": 0, "P2": 0, "P3": 1, "P4": 1},
           "counts_unique": {"P1": 0, "P2": 0, "P3": 1, "P4": 1},
           "upgrade_plan": rows, "end_of_security_support": [], "findings": findings,
           "findings_unique": findings, "unconfirmed": [], "not_affected": [],
           "not_affected_by_version": [], "hygiene": [], "accepted_risk": [], "exceptions": None, "notes": []}
    import html as _html
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    page = vulnscan.report.html_report(rep, vulnscan.load_checks())
    assert r["no_target_reason"] in md and _html.escape(r["no_target_reason"], quote=True) in page
    assert "no single release proven to fix them all: see the upgrade plan" in md
    assert workbook.upgrade_rows(rep)[0]["Upgrade to"] == r["no_target_reason"]
    # Fallback when _upgrade_headline is called on a row without precomputed no_target_reason
    fallback = vulnscan.report._upgrade_headline({k: v for k, v in r.items() if k != "no_target_reason"})
    assert "17.17.1 is not proven to clear CVE-2025-20352" in fallback
    assert "17.18.1a is not proven to clear CVE-2025-20338" in fallback
