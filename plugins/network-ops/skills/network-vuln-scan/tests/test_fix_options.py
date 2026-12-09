# Tests for fix options per finding and the upgrade-path note per device (fixoptions.py, issue #63):
# the vendor's workaround beside the fixed release, each with a one-line trade-off the model writes
# from the advisory and cites (the quote checked word for word), a plain statement when patching is
# the only fix, and the model's read of the vendor's upgrade-path page or the generic notice. The
# advisory texts are the recorded cache (fixtures/advisories); the clock is pinned; no network.
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import advisories  # noqa: E402
import fixoptions  # noqa: E402
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

FX = HERE / "fixtures"
TODAY = dt.date(2026, 12, 10)
PLATFORMS = vulnscan.load_platforms()
FGT_WORK = "Workaround : disable SSL VPN (disable webmode is NOT a valid workaround)"
CISCO_NONE = "There are no workarounds that address these vulnerabilities."
CISCO_MITIGATION = ("Disabling the HTTP Server feature eliminates the attack vector for these vulnerabilities and may "
                    "be a suitable mitigation until affected devices can be upgraded.")
CISCO_COND = "These vulnerabilities affect Cisco IOS XE Software if the web UI feature is enabled."


def record(cve):
    return json.loads((FX / "advisories" / "cve" / f"{cve}.json").read_text(encoding="utf-8"))


def finding(cve, releases=("7.4.3",)):
    return {"type": "cve", "id": cve, "links": {"advisory": "https://example.invalid/advisory"},
            "devices": [{"device": "dev-1", "fixed_releases": list(releases)}]}


def saved(tmp_path, trade_offs=None, paths=None):
    calls = tmp_path / "calls"
    calls.mkdir(exist_ok=True)
    if trade_offs is not None:
        (calls / fixoptions.TRADE_OFFS_FILE).write_text(json.dumps(trade_offs), encoding="utf-8")
    if paths is not None:
        (calls / fixoptions.PATHS_FILE).write_text(json.dumps(paths), encoding="utf-8")
    return tmp_path


def entry(cve, workaround, fixed_quote):
    return {"cve": cve, "text_id": fixoptions.text_id(record(cve)["advisory"]), "workaround": workaround,
            "fixed_release": {"trade_off": "Removes the flaw; needs a reload in a maintenance window.",
                              "quote": fixed_quote}}


# ---------- trade-offs ----------
def test_a_workaround_and_the_fixed_release_side_by_side_each_cited(tmp_path):
    cond = record("CVE-2024-21762")["advisory"]["condition"]["text"].split("\n")[0]
    t = fixoptions.TradeOffs(saved(tmp_path, [entry("CVE-2024-21762", {
        "exists": True, "trade_off": "SSL VPN users lose remote access until it is turned back on.",
        "quote": FGT_WORK}, cond)]))
    fo = t.options(finding("CVE-2024-21762"), record("CVE-2024-21762"))
    assert fo["model_call"] == {"state": "accepted"} and fo["patch_only"] is False
    w, f = fo["workaround"], fo["fixed_release"]
    assert (w["exists"], w["kind"]) == (True, "workaround") and w["text"].startswith(FGT_WORK)
    assert w["source"] == "FortiGuard advisory page FG-IR-24-015, workaround"
    assert w["trade_off"]["line"] == "SSL VPN users lose remote access until it is turned back on."
    assert w["trade_off"]["quote"] == {"text": FGT_WORK, "field": "workaround",
                                       "source": "FortiGuard advisory page FG-IR-24-015, workaround",
                                       "url": "https://fortiguard.fortinet.com/psirt/FG-IR-24-015"}
    assert f["releases"] == {"dev-1": ["7.4.3"]} and f["available"] is True
    assert f["trade_off"]["quote"]["field"] == "condition"
    assert fo["statement"] == "Two options: the vendor's workaround or a fixed release; see the trade-off of each."
    assert t.document() is None and t.summary()["trade_offs_accepted"] == 1


def test_the_vendor_says_there_is_no_workaround_patching_is_the_only_fix(tmp_path):
    t = fixoptions.TradeOffs(saved(tmp_path, [entry("CVE-2023-20198", {"exists": False, "quote": CISCO_NONE},
                                                    CISCO_COND)]))
    fo = t.options(finding("CVE-2023-20198", ["17.9.4a"]), record("CVE-2023-20198"))
    assert fo["patch_only"] is True and fo["workaround"]["exists"] is False
    assert fo["workaround"]["trade_off"] is None
    assert fo["statement"] == (f"Patching is the only fix: Cisco CSAF cisco-sa-iosxe-webui-privesc-j22SaA4z, section "
                               f"Workarounds says \"{CISCO_NONE}\".")


def test_a_mitigation_is_an_option_with_its_trade_off(tmp_path):
    t = fixoptions.TradeOffs(saved(tmp_path, [entry("CVE-2023-20198", {
        "exists": True, "kind": "mitigation", "trade_off": "The web UI is gone until it is turned back on.",
        "quote": CISCO_MITIGATION}, CISCO_COND)]))
    fo = t.options(finding("CVE-2023-20198"), record("CVE-2023-20198"))
    assert fo["workaround"]["kind"] == "mitigation" and fo["patch_only"] is False
    assert fo["statement"].startswith("Two options: the vendor's mitigation or a fixed release")


def test_no_workaround_text_says_patching_is_the_only_fix_without_the_model():
    """FortiGuard gave CVE-2022-40684 no workaround: the finding says so before any trade-off."""
    t = fixoptions.TradeOffs(None)
    fo = t.options(finding("CVE-2022-40684", []), record("CVE-2022-40684"))
    assert fo["patch_only"] is True and fo["workaround"]["text"] is None
    assert fo["statement"].startswith("Patching is the only fix: the advisory text the scan read")
    assert "gives no workaround; no fixed release in the advisory data: check the vendor advisory." in fo["statement"]
    assert fo["model_call"]["state"] == "waiting"


def test_waiting_until_the_model_writes_it(tmp_path):
    t = fixoptions.TradeOffs(saved(tmp_path))
    fo = t.options(finding("CVE-2024-21762"), record("CVE-2024-21762"))
    assert fo["patch_only"] is None and fo["workaround"]["exists"] is None
    assert "waits for the model's read" in fo["statement"]
    (ask,) = t.document()["to_write"]
    assert (ask["cve"], ask["advisory"], ask["has_workaround_text"], ask["state"]) == \
        ("CVE-2024-21762", "FG-IR-24-015", True, "waiting")
    assert ask["text_id"] == fixoptions.text_id(record("CVE-2024-21762")["advisory"])
    assert "FG-IR-24-015" in t.advisories and "--judged" in t.document()["how"]
    # one ask per CVE, however many findings carry it
    t.options(finding("CVE-2024-21762"), record("CVE-2024-21762"))
    assert len(t.document()["to_write"]) == 1


@pytest.mark.parametrize("change,problem", [
    ({"workaround": {"exists": True, "trade_off": "x", "quote": "disable SSL VPN"}}, "workaround: the quote is not"),
    ({"workaround": {"exists": True, "quote": FGT_WORK}}, "workaround.trade_off must be one line"),
    ({"workaround": {"exists": True, "trade_off": "one\ntwo", "quote": FGT_WORK}}, "must be one line"),
    ({"workaround": {"exists": True, "kind": "patch", "trade_off": "x", "quote": FGT_WORK}}, "workaround.kind"),
    ({"workaround": None}, "workaround must say exists"),
    ({"workaround": {"exists": True, "trade_off": "x", "quote": record("CVE-2024-21762")["advisory"]["condition"]
                     ["text"].split("\n")[0]}}, "workaround: the quote is not in the advisory's workaround text"),
    ({"fixed_release": {"trade_off": "x", "quote": "made up sentence that is nowhere."}}, "fixed_release: the quote"),
    ({"fixed_release": None}, "fixed_release must be")])
def test_an_unchecked_trade_off_is_rejected_and_asked_again(tmp_path, change, problem):
    good = entry("CVE-2024-21762", {"exists": True, "trade_off": "x", "quote": FGT_WORK},
                 record("CVE-2024-21762")["advisory"]["condition"]["text"].split("\n")[0])
    t = fixoptions.TradeOffs(saved(tmp_path, [{**good, **change}]))
    fo = t.options(finding("CVE-2024-21762"), record("CVE-2024-21762"))
    assert fo["model_call"]["state"] == "rejected" and fo["workaround"]["trade_off"] is None
    assert any(problem in p for p in fo["model_call"]["problems"]), fo["model_call"]["problems"]
    (ask,) = t.document()["to_write"]
    assert ask["state"] == "rejected" and t.summary()["trade_offs_rejected"][0]["cve"] == "CVE-2024-21762"


def test_no_workaround_must_quote_the_vendors_workaround_text(tmp_path):
    """'There is none' rests on the vendor's own words in its workaround section, not the condition."""
    t = fixoptions.TradeOffs(saved(tmp_path, [entry("CVE-2023-20198", {"exists": False, "quote": CISCO_COND},
                                                    CISCO_COND)]))
    fo = t.options(finding("CVE-2023-20198"), record("CVE-2023-20198"))
    assert fo["model_call"]["state"] == "rejected"
    assert any("the advisory's workaround text" in p for p in fo["model_call"]["problems"])


def test_a_workaround_the_advisory_does_not_give_is_rejected(tmp_path):
    cond = record("CVE-2022-40684")["advisory"]["condition"]["text"].split("\n")[0]
    t = fixoptions.TradeOffs(saved(tmp_path, [entry("CVE-2022-40684", {"exists": True, "trade_off": "x",
                                                                       "quote": cond}, cond)]))
    fo = t.options(finding("CVE-2022-40684"), record("CVE-2022-40684"))
    assert fo["model_call"]["state"] == "rejected" and fo["patch_only"] is True


def test_a_changed_advisory_asks_again(tmp_path):
    e = entry("CVE-2024-21762", {"exists": True, "trade_off": "x", "quote": FGT_WORK}, FGT_WORK)
    t = fixoptions.TradeOffs(saved(tmp_path, [{**e, "text_id": "0000000000000000"}]))
    fo = t.options(finding("CVE-2024-21762"), record("CVE-2024-21762"))
    assert fo["model_call"]["state"] == "stale" and t.document()["to_write"][0]["state"] == "stale"


def test_an_advisory_the_script_could_not_read_has_no_trade_off_to_cite(tmp_path):
    t = fixoptions.TradeOffs(saved(tmp_path))
    fo = t.options(finding("CVE-2024-55591"), record("CVE-2024-55591"))
    assert fo["model_call"]["state"] == "source not fetched" and fo["patch_only"] is None
    assert fo["statement"] == ("The advisory text could not be read: see its fixed releases and workarounds at "
                               "https://example.invalid/advisory.")
    assert t.document() is None


# ---------- the upgrade-path note ----------
FGT = advisories.for_device(PLATFORMS["fortinet"], {})
STEP = {"platform": "Fortinet FortiOS", "from": "7.2.4", "to": "7.4.5", "path": "step", "via": ["7.2.8", "7.4.3"],
        "note": "the Upgrade Path Tool lists two releases in between",
        "source_url": "https://docs.fortinet.com/upgrade-tool", "quote": "Made-up test record: 7.2.8 > 7.4.3 > 7.4.5",
        "read": "2026-12-01"}


def test_no_upgrade_table_ships_only_the_vendors_page():
    assert fixoptions.page(FGT) == "https://docs.fortinet.com/upgrade-tool"
    ios = advisories.for_device(PLATFORMS["cisco_ios"], {"os": "IOS"})
    assert fixoptions.page(ios) is None                     # the IOS XE release notes are not classic IOS's
    for cfg in PLATFORMS.values():
        assert set((cfg.get("upgrade_path") or {})) <= {"vendor_page"}


def test_the_models_read_gives_a_cited_step_upgrade(tmp_path):
    p = fixoptions.UpgradePaths(saved(tmp_path, paths=[STEP]), TODAY)
    n = p.note(FGT, "Fortinet FortiOS", "fw-01", "7.2.4", "7.4.5")
    assert n["line"] == ("Upgrade path: step upgrade: 7.2.4 -> 7.2.8 -> 7.4.3 -> 7.4.5 (the Upgrade Path Tool lists two "
                         "releases in between); Fortinet's upgrade-path page, read by the model on 2026-12-01")
    assert (n["path"], n["source"], n["read"]) == ("step", "https://docs.fortinet.com/upgrade-tool", "2026-12-01")
    assert p.document() is None and p.problems == []


def test_unread_page_is_asked_for_and_the_note_says_check_the_guide(tmp_path):
    p = fixoptions.UpgradePaths(saved(tmp_path), TODAY)
    for dev in ("fw-01", "fw-02"):
        n = p.note(FGT, "Fortinet FortiOS", dev, "7.2.4", "7.4.5")
    assert n["path"] is None and n["line"].startswith("Upgrade path: check Fortinet's upgrade guide for a step "
                                                      "upgrade or hotfix before moving 7.2.4 to 7.4.5 "
                                                      "(https://docs.fortinet.com/upgrade-tool)")
    (ask,) = p.document()["to_read"]
    assert ask == {"platform": "Fortinet FortiOS", "from": "7.2.4", "to": "7.4.5",
                   "vendor_page": "https://docs.fortinet.com/upgrade-tool", "devices": ["fw-01", "fw-02"]}
    assert p.note(FGT, "Fortinet FortiOS", "fw-01", "7.2.4", None) is None


def test_a_page_that_does_not_say_and_no_page_give_the_generic_notice(tmp_path):
    p = fixoptions.UpgradePaths(saved(tmp_path, paths=[{**STEP, "path": "not stated", "quote": None}]), TODAY)
    n = p.note(FGT, "Fortinet FortiOS", "fw-01", "7.2.4", "7.4.5")
    assert n["path"] is None and "does not say, read by the model on 2026-12-01" in n["line"]
    assert p.document() is None
    junos = advisories.for_device(PLATFORMS["juniper_junos"], {})
    n = p.note(junos, "Juniper Junos", "srx-01", "21.4R3-S4.9", "23.2R2")
    assert n["line"] == ("Upgrade path: check Juniper's upgrade guide for a step upgrade or hotfix before moving "
                         "21.4R3-S4.9 to 23.2R2: no upgrade-path page is set for Juniper Junos")
    assert p.document() is None


@pytest.mark.parametrize("bad,problem", [
    ({"path": "maybe"}, "path must be one of"), ({"via": []}, "lists the releases in between"),
    ({"quote": ""}, "quote must hold the page's words"), ({"source_url": "http://x"}, "source_url must be"),
    ({"read": "2026-12-31"}, "read must be the day"), ({"to": None}, "it needs platform, from and to")])
def test_an_unusable_path_read_is_reported_and_asked_again(tmp_path, bad, problem):
    p = fixoptions.UpgradePaths(saved(tmp_path, paths=[{**STEP, **bad}]), TODAY)
    assert any(problem in x for x in p.problems)
    p.note(FGT, "Fortinet FortiOS", "fw-01", "7.2.4", "7.4.5")
    assert p.document()["to_read"][0]["to"] == "7.4.5"


def test_an_old_path_read_is_asked_again(tmp_path):
    old = (TODAY - dt.timedelta(days=fixoptions.MODEL_MAX_AGE_DAYS + 1)).isoformat()
    p = fixoptions.UpgradePaths(saved(tmp_path, paths=[{**STEP, "read": old}]), TODAY)
    assert p.note(FGT, "Fortinet FortiOS", "fw-01", "7.2.4", "7.4.5")["path"] is None
    assert len(p.document()["to_read"]) == 1


# ---------- the scan ----------
@pytest.fixture
def net(tmp_path, monkeypatch):
    monkeypatch.setattr(vulnscan, "_today", lambda: TODAY)
    shutil.copytree(FX / "advisories", tmp_path / "advisories")
    (tmp_path / "calls").mkdir()
    shutil.copy(FX / "model-calls" / "support-dates-sample.json", tmp_path / "calls" / "support-dates.json")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return args


def by_id(findings, cve):
    return next(f for f in findings if f["id"] == cve)


def test_the_scan_asks_then_reports_fix_options_with_and_without_a_workaround(net):
    """First pass: every CVE waiting for a call also waits for its trade-offs. After the model's
    calls and trade-offs: fw-01's SSL VPN CVE has a workaround beside the fixed release, each with
    its cited trade-off; hq-edge-rtr-01's web UI CVE says patching is the only fix, in Cisco's words."""
    vulnscan.build(net)
    asked = {a["cve"] for a in net.to_judge["fix_options"]["trade_offs"]["to_write"]}
    assert {"CVE-2024-21762", "CVE-2023-20198", "CVE-2025-20352"} <= asked
    assert all(a["advisory"] in net.to_judge["advisories"] for a in net.to_judge["fix_options"]["trade_offs"]["to_write"])
    fake_model.judge(net.to_judge, net.out, fake_model.SAMPLE)
    fake_model.fix_options(net.to_judge, net.out, TODAY, {"CVE-2023-20198": False, "CVE-2023-20273": False})
    rep = json.loads(json.dumps(vulnscan.build(net), default=str))

    fgt = by_id(rep["findings"], "CVE-2024-21762")["fix_options"]
    assert fgt["model_call"]["state"] == "accepted" and fgt["patch_only"] is False
    assert fgt["workaround"]["trade_off"]["quote"]["source"] == "FortiGuard advisory page FG-IR-24-015, workaround"
    assert fgt["workaround"]["trade_off"]["line"].startswith("fake model: closes the attack path")
    assert fgt["fixed_release"]["trade_off"]["quote"]["source"]
    assert fgt["fixed_release"]["releases"] == {"fw-01": []}          # FortiGuard named no fixed release here
    assert fgt["statement"] == "Two options: the vendor's workaround or no fixed release in the advisory data; see " \
                               "the trade-off of each."

    web = by_id(rep["findings"], "CVE-2023-20198")["fix_options"]
    assert web["patch_only"] is True and web["workaround"]["trade_off"] is None
    assert web["statement"].startswith(f"Patching is the only fix: Cisco CSAF cisco-sa-iosxe-webui-privesc-j22SaA4z, "
                                       f"section Workarounds says \"{CISCO_NONE}\"")
    assert web["fixed_release"]["releases"]["hq-edge-rtr-01"]
    assert rep["model_calls"]["trade_offs_to_write"] == 0 and rep["model_calls"]["trade_offs_accepted"] >= 3
    # unconfirmed findings carry their options too
    assert all("fix_options" in f for f in rep["unconfirmed"])


def test_the_scan_notes_the_upgrade_path_from_the_vendors_page(net):
    """The upgrade targets stand once the calls are in: the second pass asks for the vendor's
    upgrade-path page of each move; the model's read gives the note with its source, and a
    platform with no page set gets the plain notice."""
    vulnscan.build(net)
    fake_model.judge(net.to_judge, net.out, fake_model.SAMPLE)
    vulnscan.build(net)
    reads = net.to_judge["fix_options"]["upgrade_paths"]["to_read"]
    edge = next(a for a in reads if "hq-edge-rtr-01" in a["devices"])
    assert edge["vendor_page"] == fixoptions.page(advisories.for_device(PLATFORMS["cisco_ios"], {}))
    (net_out := Path(net.out) / "calls" / fixoptions.PATHS_FILE).write_text(json.dumps([{
        "platform": edge["platform"], "from": edge["from"], "to": edge["to"], "path": "direct",
        "source_url": edge["vendor_page"], "quote": "Made-up test record: upgrade directly", "read": "2026-12-09"}]),
        encoding="utf-8")
    rep = json.loads(json.dumps(vulnscan.build(net), default=str))
    plan = {r["device"]: r for r in rep["upgrade_plan"]}
    up = plan["hq-edge-rtr-01"]["upgrade_path"]
    assert up["path"] == "direct" and up["source"] == edge["vendor_page"] and up["read"] == "2026-12-09"
    assert up["line"].startswith(f"Upgrade path: direct upgrade from {edge['from']} to {edge['to']}")
    assert net_out.exists()
    for r in plan.values():
        if r["upgrade_to"] and r["device"] != "hq-edge-rtr-01":
            assert r["upgrade_path"]["line"].startswith("Upgrade path: check ")
        if not r["upgrade_to"]:
            assert r["upgrade_path"] is None
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert f"  - Upgrade path: direct upgrade from {edge['from']} to {edge['to']}" in md


def test_run_waits_once_more_for_the_upgrade_paths_then_ends(tmp_path, monkeypatch, capsys):
    """The run command: the first pass asks for the calls and the trade-offs; the --judged pass
    finds the upgrade targets and waits once more for their upgrade-path pages; the next ends."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    (out / "calls").mkdir()
    shutil.copy(FX / "model-calls" / "support-dates-sample.json", out / "calls" / "support-dates.json")
    monkeypatch.setattr(vulnscan, "_today", lambda: TODAY)
    monkeypatch.setattr(vulnscan.advisories, "fetch", lambda *a, **k: {})

    def run(*argv):
        monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--out", str(out),
                                          "--keep-snapshot", *argv])
        monkeypatch.setattr(sys, "stdin", None)
        assert vulnscan.main() == 0
        return json.loads(capsys.readouterr().out)

    def doc(res):
        return json.loads(Path(res["model_calls"]["to_judge_file"]).read_text(encoding="utf-8"))

    first = run()
    assert first["status"] == "judge" and first["model_calls"]["trade_offs_to_write"] > 0
    assert "references/judging-calls.md" in first["model_calls"]["trade_offs_how"]
    fake_model.judge(doc(first), out, fake_model.SAMPLE, default=fake_model.UNCONFIRMED)
    fake_model.fix_options(doc(first), out, TODAY)
    second = run("--judged")
    assert second["status"] == "judge" and second["model_calls"]["upgrade_paths_to_read"] > 0
    assert "trade_offs_to_write" not in second["model_calls"] and "rejected_calls" not in second["model_calls"]
    rep = json.loads((out / "reports" / "last-report.json").read_text(encoding="utf-8"))
    assert rep["model_calls"]["pass"].endswith("the fix options' trade-offs and upgrade paths")
    fake_model.fix_options(doc(second), out, TODAY)
    last = run("--judged")
    assert "status" not in last
    rep = json.loads((out / "reports" / "last-report.json").read_text(encoding="utf-8"))
    assert rep["model_calls"]["pass"] == "final" and rep["model_calls"]["upgrade_paths_to_read"] == 0
    edge = {r["device"]: r for r in rep["upgrade_plan"]}["hq-edge-rtr-01"]["upgrade_path"]
    assert "does not say, read by the model on 2026-12-10" in edge["line"]       # the fake read: 'not stated'
