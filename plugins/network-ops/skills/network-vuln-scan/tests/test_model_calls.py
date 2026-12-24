# Tests for the run-time path of ADR 0004 on Cisco IOS XE (issue #57): the vendor's full advisory
# text and check commands reach the scan, the script runs those commands on the saved snapshot
# output and records the exact lines, the model's call is accepted only when every quote exists
# word for word, and the accepted call shows in the report JSON with its proof and sources.
# Seam 2 (advisory fetch): recorded vendor responses in, the cache record out.
# Seam 1 (the scan run): a snapshot folder, a recorded advisory cache and recorded model calls in
# (fixtures/model-calls), the report JSON out. Offline; the clock is pinned (modelcalls_lab.NOW).
import json
import sys

import pytest

import modelcalls_lab as lab
from modelcalls_lab import NO_COND, SDWAN, SNMP, WEBUI, WEBUI_2, CONFIG

import advisories  # noqa: E402  (on the path through modelcalls_lab)
import coverage  # noqa: E402
import evidence  # noqa: E402
import modelcalls  # noqa: E402
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

WEBUI_CMD = "show running-config | include ip http server|secure|active"
WEBUI_SOURCE = "Cisco CSAF cisco-sa-iosxe-webui-privesc-j22SaA4z, section Vulnerable Products"


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    lab.pin_clock(monkeypatch)


def judged(tmp_path, calls=None, **kw):
    repo, out = lab.network(tmp_path, **kw)
    lab.write_calls(out, lab.recorded_calls() if calls is None else calls)
    return lab.build(repo, out)


def recorded(cid, device):
    return next(dict(c) for c in lab.recorded_calls() if c["cve"] == cid and c["device"] == device)


# ---------- seam 2: the advisory text reaches the cache in full, with its sources ----------
def test_cisco_condition_text_and_check_commands_reach_the_cache_uncut():
    rec = next(r for r in lab.records() if r["id"] == WEBUI)
    adv = rec["advisory"]
    raw = next(n["text"] for n in lab.load(lab.REC / "cisco" / "j22SaA4z.json")["document"]["notes"]
               if n["title"] == "Vulnerable Products")
    assert len(raw) > 1300                                         # well past the old 400-character cut
    assert adv["condition"]["text"].split() == raw.split()         # every word of Cisco's section
    assert adv["condition"]["text"].endswith("these vulnerabilities are not exploitable over HTTPS.")
    assert adv["condition"]["source"] == WEBUI_SOURCE
    assert adv["check_commands"] == [{"command": WEBUI_CMD, "source": WEBUI_SOURCE, "url": adv["url"]}]
    assert adv["workaround"]["text"].startswith("There are no workarounds that address these vulnerabilities.")
    assert "access-list 75 deny   any" in adv["workaround"]["text"]     # the example config, spacing kept
    assert adv["workaround"]["source"].endswith("section Workarounds")
    assert adv["id"] == "cisco-sa-iosxe-webui-privesc-j22SaA4z" and adv["revision"] == "2.6.0"
    assert adv["url"].endswith("/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z")


def test_every_check_command_cisco_gives_is_found_once_in_its_order():
    adv = next(r for r in lab.records() if r["id"] == SNMP)["advisory"]
    assert [c["command"] for c in adv["check_commands"]] == [
        "show running-config | include snmp-server community",
        "show running-config | include snmp-server group", "show snmp user"]
    # a command named only in a sentence, and one after a bare prompt
    assert advisories.cisco_check_commands(
        "use the show running-config | section router bgp EXEC CLI command. If\n# show ip bgp summary\nBGP") == [
        "show running-config | section router bgp", "show ip bgp summary"]
    assert advisories.cisco_check_commands("This vulnerability affects all releases.") == []


def test_a_value_from_ciscos_example_device_is_not_part_of_the_check_command():
    text = """To see the SNMPv3 users, use the show snmp user CLI command, as in this example:

Router# show snmp user SNMP256
User name: SNMP256
Router# show ip interface vrf RED | include ACL
Router# show policy-map interface GigabitEthernet0/0/1
Router# show processes | include IKEv2"""
    assert advisories.cisco_check_commands(text) == [
        "show snmp user", "show ip interface | include ACL", "show policy-map interface", "show processes | include IKEv2"]


def test_commands_cisco_gives_as_a_choice_are_two_commands_and_one_is_enough():
    # cisco-sa-asa-ftd-ios-dos-kPEpQGGK (CVE-2026-20012): was read as one command with a broken filter
    got = advisories.text_commands({"source": "s", "text": "use the show ip socket | include 500 or show udp | include 500 "
                                    "EXEC command in the CLI. Then use the show crypto map EXEC command."})
    assert [(c["command"], c.get("instead")) for c in got] == [
        ("show ip socket | include 500", ["show udp | include 500"]),
        ("show udp | include 500", ["show ip socket | include 500"]), ("show crypto map", None)]
    ev = [{"command": c["command"], "status": s, **({"instead": c["instead"]} if "instead" in c else {})}
          for c, s in zip(got, (evidence.MISSING, evidence.RAN, evidence.MISSING))]
    req = {"device": "r1", "evidence": ev}
    assert modelcalls.reason(modelcalls.OUTPUT_MISSING, req)["commands"] == ["show crypto map"]
    ev[1]["status"] = evidence.MISSING
    assert len(modelcalls.reason(modelcalls.OUTPUT_MISSING, req)["commands"]) == 3


# ---------- the vendor's check commands, run on the saved files ----------
ASA_CFG = """hostname fw1
crypto ikev2 policy 1
 encryption aes-256
crypto ikev2 enable outside client-services port 443
crypto ikev1 enable outside
webvpn
 enable outside
"""
ASA_CONFIG = "show-running-config.txt"


def test_an_asa_config_section_is_read_from_the_saved_config(tmp_path):
    f = folder(tmp_path, **{ASA_CONFIG: ASA_CFG})
    ask = lambda c: evidence.run(c, f, ASA_CONFIG, syntax=evidence.ASA)
    assert shown(ask("show running-config crypto ikev2 | include enable")) == [
        (4, "crypto ikev2 enable outside client-services port 443")]
    assert shown(ask("show run webvpn")) == [(6, "webvpn"), (7, " enable outside")]
    none = ask("show running-config snmp-server")
    assert (none["status"], none["lines"]) == ("ran", [])
    # with the defaults, or a section this script does not know: not in the saved config
    assert ask("show running-config all")["status"] == ask("show running-config object")["status"] == "no saved output"
    # a cut-short config never shows that a section is absent
    (tmp_path / ASA_CONFIG).write_text(": Saved\n", encoding="utf-8")
    assert ask("show running-config webvpn")["status"] == "no saved output"


def test_an_asa_check_is_never_asked_of_an_ios_device_nor_read_as_nothing_configured(tmp_path):
    got = evidence.run("show running-config crypto ikev2 | include enable", folder(tmp_path), CONFIG)
    assert got["status"] == "not supported" and "ASA" in got["note"]


def test_output_kept_as_device_state_is_evidence_too(tmp_path):
    f, state = tmp_path / "hq" / "r1", tmp_path / ".snapshot" / "state" / "hq" / "r1"
    f.mkdir(parents=True), state.mkdir(parents=True)
    (state / "show-udp.txt").write_text(" 17       --listen--          192.0.2.10      500   0   0 2001011   0\n", encoding="utf-8")
    got = evidence.run("show udp | include 500", f, CONFIG)
    assert (got["status"], got["matched"], got["file"]) == ("ran", 1, "show-udp.txt")
    assert "500" in evidence.line_at(f, "show-udp.txt", 1)


CFG = """hostname r1
interface GigabitEthernet1
 description uplink
 ip address 10.0.0.1 255.255.255.0
!
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
 address-family ipv4
  neighbor 10.0.0.2 activate
!
ip http server
snmp-server community s3cret RO
"""


def folder(tmp_path, **files):
    for name, text in {CONFIG: CFG, **files}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


def shown(res):
    return [(x["line"], x["text"]) for x in res["lines"]]


def test_show_running_config_filters_give_the_exact_lines_with_file_and_line(tmp_path):
    f = folder(tmp_path)
    inc = evidence.run("show running-config | include ip http server|secure|active", f, CONFIG)
    assert (inc["status"], inc["file"], shown(inc)) == ("ran", CONFIG, [(11, "ip http server")])
    sec = evidence.run("show running-config | section router bgp", f, CONFIG)
    assert shown(sec) == [(6, "router bgp 65001"), (7, " neighbor 10.0.0.2 remote-as 65002"),
                          (8, " address-family ipv4"), (9, "  neighbor 10.0.0.2 activate")]
    assert shown(evidence.run("show running-configuration | section router bgp", f, CONFIG)) == shown(sec)
    beg = evidence.run("show run | begin ^ip http", f, CONFIG)
    assert shown(beg) == [(11, "ip http server"), (12, "snmp-server community <hidden> RO")]     # secret hidden
    exc = evidence.run("show running-config | exclude ^ |^!|snmp", f, CONFIG)
    assert [t for _, t in shown(exc)] == ["hostname r1", "interface GigabitEthernet1", "router bgp 65001",
                                          "ip http server"]
    none = evidence.run("show running-config | include ip dhcp snooping", f, CONFIG)
    assert (none["status"], none["matched"], none["lines"]) == ("ran", 0, [])


def test_other_show_commands_are_answered_from_their_saved_output_only(tmp_path):
    f = folder(tmp_path, **{"show-snmp-user.txt": "User name: monitor\nEngine ID: 8000\nGroup-name: v3group\n"})
    got = evidence.run("show snmp user", f, CONFIG)
    assert (got["file"], shown(got)[0]) == ("show-snmp-user.txt", (1, "User name: monitor"))
    assert shown(evidence.run("show snmp user | include Group", f, CONFIG)) == [(3, "Group-name: v3group")]
    missing = evidence.run("show vstack config", f, CONFIG)
    assert missing["status"] == "no saved output" and missing["file"] == "show-vstack-config.txt"
    assert missing["lines"] == []
    # never answered from the plain config: these print what the saved config does not hold
    assert evidence.run("show running-config all | include http", f, CONFIG)["status"] == "no saved output"
    assert evidence.run("show running-config | count http", f, CONFIG)["status"] == "not supported"
    assert evidence.run("show running-config | include (a+)+b", f, CONFIG)["status"] == "not supported"
    assert evidence.run("copy running-config tftp:", f, CONFIG)["status"] == "not supported"


def test_a_command_that_printed_nothing_has_no_lines(tmp_path):
    f = folder(tmp_path, **{"show-snmp-user.txt": "(no output)\n"})     # what network-snapshot saves then
    for cmd in ("show snmp user", "show snmp user | exclude Group"):
        got = evidence.run(cmd, f, CONFIG)
        assert (got["status"], got["matched"], got["lines"]) == ("ran", 0, [])


def test_output_from_before_the_device_refused_the_command_is_no_evidence(tmp_path):
    f = folder(tmp_path, **{"show-snmp-user.txt": "User name: monitor\n"})
    got = evidence.run("show snmp user", f, CONFIG, refused={"show-snmp-user.txt"})
    assert (got["status"], got["matched"], got["lines"]) == ("no saved output", 0, [])
    assert "refused 'show snmp user' in the last snapshot" in got["note"]
    assert evidence.run("show snmp user", f, CONFIG, refused={"show-udp.txt"})["status"] == "ran"


def test_refused_commands_are_read_from_the_last_snapshot_unless_run_since(tmp_path):
    snap = tmp_path / ".snapshot"
    snap.mkdir()
    assert coverage.refused_commands(tmp_path) == {}
    (snap / "last-report.json").write_text(json.dumps(
        {"taken": "2026-12-01T10:00:00", "unsupported_commands": {"rtr-01": ["show snmp user", "show vtp status"]}}),
        encoding="utf-8")
    both = {"rtr-01": ["show snmp user", "show vtp status"]}
    assert coverage.refused_commands(tmp_path) == both
    asked = {"taken": "2026-12-01T09:00:00", "saved": {"rtr-01": [{"command": "show snmp user", "file": "x"}]}}
    (snap / "last-asked-report.json").write_text(json.dumps(asked), encoding="utf-8")
    assert coverage.refused_commands(tmp_path) == both      # run before the snapshot, not since
    asked["taken"] = "2026-12-01T11:00:00"
    (snap / "last-asked-report.json").write_text(json.dumps(asked), encoding="utf-8")
    assert coverage.refused_commands(tmp_path) == {"rtr-01": ["show vtp status"]}


def test_a_scan_does_not_judge_on_a_refused_commands_old_file(tmp_path):
    repo, out = lab.network(tmp_path)
    old = next(repo.glob("*/rtr-01")) / "show-snmp-user.txt"
    old.write_text("User name: monitor\n", encoding="utf-8")
    s = modelcalls.Session(repo, out, {"rtr-01": ["show snmp user"]})
    hit = {"record": {"id": SNMP, "advisory": {"id": "a", "revision": "1", "condition": {"text": "x"}, "check_commands": [
        {"command": "show snmp user"}]}}, "matched_by": "version"}
    dev = {"name": "rtr-01", "site": old.parent.parent.name, "version": "17.16"}
    seen = [x.request(hit, dev, {"config": {"file": CONFIG, "parser": "ios"}})[0]["evidence"][0]["status"]
            for x in (s, modelcalls.Session(repo, out))]
    assert seen == ["no saved output", "ran"]


def test_a_filter_pattern_is_read_as_ios_reads_it(tmp_path):
    f = folder(tmp_path)
    # the spaces inside a pattern are part of it: two spaces reach only the nested neighbor line
    assert shown(evidence.run("show running-config | include ^  neighbor", f, CONFIG)) == [
        (9, "  neighbor 10.0.0.2 activate")]
    assert shown(evidence.run("show running-config | include ^ neighbor", f, CONFIG)) == [
        (7, " neighbor 10.0.0.2 remote-as 65002")]
    # '_' is a delimiter (here the end of the line), but a plain character inside [...]
    assert shown(evidence.run("show running-config | include bgp 65001_", f, CONFIG)) == [(6, "router bgp 65001")]
    assert evidence.run("show running-config | include bgp[_]65001", f, CONFIG)["lines"] == []


def test_an_empty_or_cut_short_config_is_never_read_as_nothing_configured(tmp_path):
    f = folder(tmp_path, **{CONFIG: "Building configuration...\n"})
    got = evidence.run("show running-config | include snmp-server community", f, CONFIG)
    assert got["status"] == "no saved output" and "nearly empty" in got["note"]


# ---------- seam 1: the first pass gathers the evidence and waits for the model ----------
def test_first_pass_lists_each_match_with_the_vendor_text_and_the_evidence(tmp_path):
    repo, out = lab.network(tmp_path)
    rep, doc = lab.build(repo, out)
    assert rep["model_calls"]["waiting"] == rep["model_calls"]["to_judge"] == 10
    assert rep["model_calls"]["accepted"] == 0
    adv = doc["advisories"]["cisco-sa-iosxe-webui-privesc-j22SaA4z"]
    assert adv["condition"]["text"].startswith("These vulnerabilities affect Cisco IOS XE Software if the web UI")
    assert len(adv["condition"]["text"]) > 1300
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (WEBUI, "rtr-01"))
    assert req["version"]["text"] == "show-version.txt: Cisco IOS XE Software, Version 17.09.04"
    assert req["evidence"] == [{"command": WEBUI_CMD, "status": "ran", "file": CONFIG, "matched": 2,
                                "lines": [{"line": 8, "text": "ip http server"},
                                          {"line": 9, "text": "ip http secure-server"}],
                                "truncated": False, "note": None}]
    snmp = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (SNMP, "rtr-01"))
    assert snmp["evidence"][0]["lines"] == [{"line": 12, "text": "snmp-server community <hidden> RO 99"}]
    assert [e["status"] for e in snmp["evidence"]] == ["ran", "ran", "no saved output"]
    # until the model has judged it, a match is unconfirmed (not judged yet) and says it is waiting
    sec, x = lab.entry(rep, WEBUI, "rtr-01")
    assert sec == "unconfirmed" and x["model_call"] == {"state": "waiting"}
    assert x["reason"]["code"] == "not judged" and rep["findings"] == []


# ---------- seam 1: recorded model calls, checked and shown with their proof ----------
def test_recorded_affected_call_is_accepted_with_its_proof_and_sources(tmp_path):
    rep, doc = judged(tmp_path)
    assert rep["model_calls"]["accepted"] == 10 and doc["to_judge"] == []
    sec, x = lab.entry(rep, WEBUI, "rtr-01")
    assert sec == "findings" and x["status"] == "affected" and x["model_call"] == {"state": "accepted"}
    p = x["proof"]
    assert p["basis"].startswith("model call")
    assert p["version"] == "show-version.txt: Cisco IOS XE Software, Version 17.09.04"
    assert p["vendor_quote"] == {
        "text": "These vulnerabilities affect Cisco IOS XE Software if the web UI feature is enabled.",
        "field": "condition", "source": WEBUI_SOURCE,
        "url": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"
               "cisco-sa-iosxe-webui-privesc-j22SaA4z"}
    assert p["evidence"] == [{"file": CONFIG, "line": 8, "text": "ip http server"},
                             {"file": CONFIG, "line": 9, "text": "ip http secure-server"}]
    assert p["lines"] == ["ip http server", "ip http secure-server"]
    assert p["reasoning"].startswith("Both ip http server and ip http secure-server")
    assert p["advisory"]["id"] == "cisco-sa-iosxe-webui-privesc-j22SaA4z" and p["advisory"]["revision"] == "2.6.0"
    assert p["sources"]["status"] == "the model running the skill"
    assert p["sources"]["vendor_quote"] == WEBUI_SOURCE
    assert p["sources"]["version_match"] == "Cisco CSAF cisco-sa-iosxe-webui-privesc-j22SaA4z"
    assert set(p["sources"]) >= {"status", "reasoning", "version", "version_match", "vendor_quote", "evidence",
                                 "checks"}
    # in CISA KEV with the web UI on a device that faces the internet: P1, as before
    assert x["priority"] == "P1" and x["inputs"]["publicly_exposed"]
    f = next(f for f in rep["findings"] if f["id"] == WEBUI)
    assert f["links"]["advisory"].endswith("cisco-sa-iosxe-webui-privesc-j22SaA4z")
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert "These vulnerabilities affect Cisco IOS XE Software if the web UI feature is enabled." in md


def test_recorded_not_affected_calls_rest_on_quoted_lines_or_on_empty_check_output(tmp_path):
    rep, _ = judged(tmp_path)
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert sec == "not_affected" and x["status"] == "not affected" and x["priority"] == "P4"
    assert x["proof"]["vendor_quote"]["text"] == ("If either command is present, the HTTP Server feature is "
                                                  "enabled for the system.")
    assert x["proof"]["evidence"] == [{"file": CONFIG, "line": 8, "text": "no ip http server"},
                                      {"file": CONFIG, "line": 9, "text": "no ip http secure-server"}]
    assert x["proof"]["checks"][0]["command"] == WEBUI_CMD and x["proof"]["checks"][0]["source"] == WEBUI_SOURCE
    # nothing configured: the proof is the vendor's own check commands printing nothing
    sec, x = lab.entry(rep, SNMP, "rtr-02")
    assert sec == "not_affected" and x["proof"]["lines"] == []
    assert [(c["command"], c["file"], c["matched"]) for c in x["proof"]["checks"]] == [
        ("show running-config | include snmp-server community", CONFIG, 0),
        ("show running-config | include snmp-server group", CONFIG, 0)]
    assert "prints nothing" in x["proof"]["condition"]
    # the affected and the not-affected device of one CVE sit in their own sections
    assert lab.entry(rep, SNMP, "rtr-01")[0] == "findings"
    assert WEBUI not in {f["id"] for f in rep["findings"] for d in f["devices"] if d["device"] == "rtr-02"}


def test_an_advisory_that_names_no_condition_is_affected_on_version_with_the_vendor_sentence(tmp_path):
    rep, _ = judged(tmp_path)
    for dev in ("rtr-01", "rtr-02"):
        sec, x = lab.entry(rep, NO_COND, dev)
        assert sec == "findings" and x["status"] == "affected"
        p = x["proof"]
        assert p["no_condition"] is True and p["evidence"] == [] and p["checks"] == []
        assert p["vendor_quote"]["text"].endswith("No specific configuration is required.")
        assert p["vendor_quote"]["source"].endswith("section Vulnerable Products")
        assert "17.09.04 is listed as affected" in p["version_match"]
        assert "names no configuration condition" in p["condition"]


def test_a_recorded_unconfirmed_call_stays_unconfirmed_with_the_models_reasoning(tmp_path):
    rep, _ = judged(tmp_path)
    sec, x = lab.entry(rep, SDWAN, "rtr-01")
    assert sec == "unconfirmed" and x["status"] == "unconfirmed"
    assert "Controller mode" in x["proof"]["reasoning"]
    assert x["reason"]["code"] == "output missing" and "Controller mode" in x["lead_reasoning"]
    assert x["check_commands"][0] == "show running-config | include snmp-server community"
    assert x["conditions"].startswith("Cisco IOS XE Software\nAt the time of publication")
    assert lab.entry(rep, SDWAN, "rtr-02")[0] == "not_affected"


# ---------- the quote check ----------
def rejected(tmp_path, cid, device, **change):
    calls = [c for c in lab.recorded_calls() if (c["cve"], c["device"]) != (cid, device)]
    rep, doc = judged(tmp_path, calls + [{**recorded(cid, device), **change}])
    bad = [r for r in rep["model_calls"]["rejected_calls"]]
    assert [(r["cve"], r["device"]) for r in bad] == [(cid, device)], rep["model_calls"]
    again = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (cid, device))
    assert again["state"] == "rejected" and again["problems"] == bad[0]["problems"]
    return rep, " ".join(bad[0]["problems"])


def test_a_vendor_sentence_that_is_not_in_the_advisory_is_never_accepted(tmp_path):
    rep, why = rejected(tmp_path, WEBUI, "rtr-02",
                        vendor_quote="These vulnerabilities do not affect devices that have the web UI disabled.")
    assert "not in the advisory's condition or workaround text word for word" in why
    # the call the model wanted is not counted and not dropped: unconfirmed, its call only a lead
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert sec == "unconfirmed" and x["status"] == "unconfirmed"
    assert x["model_call"]["state"] == "rejected" and x["model_call"]["status"] == "not affected"
    assert not x["proof"]["basis"].startswith("model call") and "vendor_quote" not in x["proof"]
    assert rep["model_calls"]["accepted"] == 9
    assert WEBUI not in {f["id"] for f in rep["not_affected"] for d in f["devices"] if d["device"] == "rtr-02"}


def test_a_vendor_quote_must_be_whole_sentences(tmp_path):
    # Cisco: "If SNMP is not enabled, the device is not affected by this vulnerability." A quote
    # that drops the condition, or stops before the sentence ends, is not the vendor's sentence.
    _, why = rejected(tmp_path / "a", SDWAN, "rtr-02", vendor_quote="the device is not affected by this vulnerability.")
    assert "as a whole sentence" in why
    _, why = rejected(tmp_path / "b", WEBUI, "rtr-01", vendor_quote="These vulnerabilities affect Cisco IOS XE Software")
    assert "as a whole sentence" in why


def test_a_not_affected_call_cannot_leave_out_what_a_check_command_printed(tmp_path):
    # rtr-01 has an SNMP community. Naming only the command that printed nothing is not enough.
    change = {"status": "not affected", "evidence": [], "commands": ["show running-config | include snmp-server group"]}
    rep, why = rejected(tmp_path / "a", SNMP, "rtr-01", **change)
    assert "'show running-config | include snmp-server community' printed lines this not-affected call does not " \
           "account for" in why
    assert lab.entry(rep, SNMP, "rtr-01")[0] == "unconfirmed"       # never ruled out on that call
    # nor can it rest on a saved line alone, with none of the vendor's check commands
    line = {"file": CONFIG, "line": 1, "text": "hostname rtr-02"}
    _, why = rejected(tmp_path / "b", WEBUI, "rtr-02", evidence=[line], commands=[])
    assert "must name at least one of the vendor's check commands" in why


def test_a_rejected_affected_call_is_unconfirmed_with_the_models_call_as_its_lead(tmp_path):
    # the web UI is off on rtr-02; the model says affected, with a line that is not there
    line = {"file": CONFIG, "line": 8, "text": "ip http server"}
    rep, _ = rejected(tmp_path, WEBUI, "rtr-02", status="affected", evidence=[line], commands=[])
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert sec == "unconfirmed" and x["status"] == "unconfirmed" and x["lead"] == "affected"
    assert x["proof"]["condition"].startswith("unconfirmed: the proof could not be verified")
    assert x["check_commands"] == [WEBUI_CMD] and x["priority"] != "P4"


def test_a_config_line_that_is_not_in_the_saved_file_is_never_accepted(tmp_path):
    # the device has 'ip http server' on line 8: a not-affected call quoting 'no ip http server'
    line = {"file": CONFIG, "line": 8, "text": "no ip http server"}
    rep, why = rejected(tmp_path, WEBUI, "rtr-01", status="not affected", evidence=[line], commands=[])
    assert f"{CONFIG} line 8 does not read \"no ip http server\"" in why
    sec, x = lab.entry(rep, WEBUI, "rtr-01")
    assert sec == "unconfirmed" and x["lead"] == "not affected"   # still on the list, at its worst case
    assert x["priority"] == "P1"
    # the right text at the wrong line number, and a file outside the device's folder
    _, why = rejected(tmp_path / "b", WEBUI, "rtr-01", evidence=[{"file": CONFIG, "line": 3, "text": "ip http server"}])
    assert "line 3 does not read" in why
    _, why = rejected(tmp_path / "c", WEBUI, "rtr-01",
                      evidence=[{"file": "../rtr-02/" + CONFIG, "line": 8, "text": "no ip http server"}])
    assert "no line 8 in a saved file named" in why


def test_a_call_must_rest_on_what_its_status_needs(tmp_path):
    _, why = rejected(tmp_path / "a", SNMP, "rtr-02", commands=[])
    assert "a not-affected call must name at least one of the vendor's check commands the script ran" in why
    _, why = rejected(tmp_path / "b", SNMP, "rtr-02", commands=["show snmp user"])
    assert "gives no evidence" in why and "no saved output" in why
    _, why = rejected(tmp_path / "c", SNMP, "rtr-02", commands=["show running-config | include snmp"])
    assert "is not a check command the script ran" in why
    _, why = rejected(tmp_path / "d", WEBUI, "rtr-01", evidence=[])
    assert "an affected call on a condition must quote at least one saved line" in why
    _, why = rejected(tmp_path / "e", SNMP, "rtr-02", status="clean")
    assert "is not one of" in why
    _, why = rejected(tmp_path / "f", SDWAN, "rtr-01", reasoning="")
    assert "must say in reasoning what is missing" in why


def test_a_call_made_on_other_evidence_is_not_used(tmp_path):
    # the web UI was off when the model judged rtr-02; it has been turned on since
    devices = {**lab.DEVICES, "rtr-02": {**lab.DEVICES["rtr-02"],
                                         CONFIG: lab.WEB_OFF.replace("no ip http server", "ip http server")}}
    rep, doc = judged(tmp_path, devices=devices)
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert x["model_call"]["state"] == "stale" and sec == "unconfirmed"
    assert x["reason"]["code"] == "not judged" and "changed since the model's call" in x["reason"]["text"]
    assert "lead" not in x                                  # a call on other evidence is not even a lead
    again = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (WEBUI, "rtr-02"))
    assert again["state"] == "stale" and again["evidence"][0]["lines"][0] == {"line": 8, "text": "ip http server"}
    assert lab.entry(rep, SNMP, "rtr-02")[1]["model_call"] == {"state": "accepted"}     # its evidence is unchanged


def test_records_cached_before_the_vendor_text_are_a_source_not_fetched(tmp_path):
    """Issue #61: no table decides a record cached before the scan kept the vendor's text. It waits
    for the model's web fetch (a lead only) and an online run, unconfirmed at its worst case."""
    old = [{k: v for k, v in r.items() if k != "advisory"} for r in lab.records()]      # a cache from before
    rep, doc = judged(tmp_path / "old", recs=old)       # until the next fetch reads them again (test_cisco_sources)
    assert rep["model_calls"]["accepted"] == 0 and not rep["findings"] and not rep["not_affected"]
    sec, x = lab.entry(rep, WEBUI, "rtr-01")
    assert sec == "unconfirmed" and x["reason"]["code"] == "source not fetched"
    assert "written before the scan kept the vendor's text" in x["reason"]["text"]
    assert x["priority"] == "P1"                        # KEV, web UI on the internet: the worst case
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (WEBUI, "rtr-01"))
    assert req["fetch"]["url"].startswith("https://sec.cloudapps.cisco.com/")


def test_an_unreadable_calls_file_is_said_and_uses_no_call(tmp_path):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, []).write_text("{not json", encoding="utf-8")
    rep, _ = lab.build(repo, out)
    assert rep["model_calls"]["accepted"] == 0 and rep["model_calls"]["waiting"] == 10
    assert any("calls file" in n and "could not be read" in n for n in rep["notes"])


# ---------- the run command: first pass, the model's calls, second pass ----------
def run(repo, out, monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--out", str(out),
                                      "--keep-snapshot", *argv,
                                      # #66's missing-output question is not the subject here: answered no
                                      *([] if "--unattended" in argv else ["--skip-missing"])])
    monkeypatch.setattr(sys, "stdin", None)
    assert vulnscan.main() == 0
    return json.loads(capsys.readouterr().out)


@pytest.fixture
def fetched(monkeypatch):
    """The advisory refresh stands in for the internet and counts how often it ran."""
    n = {"fetch": 0}

    def fetch(*a, **k):
        n["fetch"] += 1
        return {}
    monkeypatch.setattr(vulnscan.advisories, "fetch", fetch)
    return n


def test_run_waits_for_the_models_calls_then_judged_checks_them(tmp_path, monkeypatch, capsys, fetched):
    repo, out = lab.network(tmp_path)
    first = run(repo, out, monkeypatch, capsys)
    assert list(first)[0] == "status" and first["status"] == "judge"
    assert first["model_calls"]["to_judge"] == 10 and "--judged" in first["model_calls"]["how"]
    doc = lab.load(first["model_calls"]["to_judge_file"])
    assert len(doc["to_judge"]) == 10 and "cisco-sa-snmp-x4LPhte" in doc["advisories"]
    assert first["model_calls"]["calls_file"] == str(out / "calls" / "calls.json")
    # the first pass writes its report but is not yet "the last run" the next one compares with
    assert lab.load(out / "reports" / "last-report.json")["model_calls"]["pass"] == "waiting for the model's calls"
    assert not (out / "history").exists()

    lab.write_calls(out, lab.recorded_calls())          # what the model does between the passes
    assert first["model_calls"]["trade_offs_to_write"] == len(doc["fix_options"]["trade_offs"]["to_write"]) > 0
    fake_model.fix_options(doc, out, vulnscan._today())  # and the fix options' trade-offs (issue #63)
    second = run(repo, out, monkeypatch, capsys, "--judged")
    assert "status" not in second
    assert second["model_calls"]["accepted"] == 10 and second["model_calls"]["rejected_calls"] == []
    assert fetched["fetch"] == 1                         # the advisories were not refreshed again
    assert second["changes"] == ["First run: nothing to compare with yet."]
    rep = lab.load(out / "reports" / "last-report.json")
    assert rep["model_calls"]["pass"] == "final" and rep["advisory_cache"]["refreshed"] is True
    assert lab.entry(rep, WEBUI, "rtr-02")[0] == "not_affected"
    assert lab.entry(rep, NO_COND, "rtr-01")[1]["proof"]["no_condition"] is True
    assert (out / "history" / "last-calls.json").exists()
    assert lab.load(out / "calls" / "to-judge.json")["to_judge"] == []

    third = run(repo, out, monkeypatch, capsys)          # a later run reuses the calls: nothing to judge
    assert "status" not in third and third["model_calls"]["accepted"] == 10
    assert third["changes"][0].startswith("Nothing changed since the last run")


def test_a_judged_pass_with_a_rejected_call_waits_once_for_its_correction(tmp_path, monkeypatch, capsys, fetched):
    repo, out = lab.network(tmp_path)
    run(repo, out, monkeypatch, capsys)
    good = recorded(WEBUI, "rtr-02")
    others = [c for c in lab.recorded_calls() if (c["cve"], c["device"]) != (WEBUI, "rtr-02")]
    lab.write_calls(out, others + [{**good, "vendor_quote": "The web UI feature is disabled on this device."}])
    second = run(repo, out, monkeypatch, capsys, "--judged")
    assert second["status"] == "judge" and "Correct each once" in second["model_calls"]["how"]
    assert [(r["cve"], r["device"]) for r in second["model_calls"]["rejected_calls"]] == [(WEBUI, "rtr-02")]
    assert "word for word" in second["model_calls"]["rejected_calls"][0]["problems"][0]
    assert not (out / "history").exists()               # still the same run
    # corrected: the run ends with every call accepted
    lab.write_calls(out, others + [good])
    third = run(repo, out, monkeypatch, capsys, "--judged")
    assert "status" not in third and third["model_calls"]["accepted"] == 10
    assert third["changes"] == ["First run: nothing to compare with yet."] and fetched["fetch"] == 1
    # not corrected: the second judged pass ends the run anyway and reports the call as it is
    repo, out = lab.network(tmp_path / "again")
    run(repo, out, monkeypatch, capsys)
    lab.write_calls(out, others + [{**good, "vendor_quote": "The web UI feature is disabled on this device."}])
    run(repo, out, monkeypatch, capsys, "--judged")
    last = run(repo, out, monkeypatch, capsys, "--judged")
    assert "status" not in last and last["model_calls"]["rejected"] == 1
    assert (out / "history" / "last-calls.json").exists()
    # asked once to re-cite, then kept: unconfirmed, the model's reasoning a lead with no verified source
    sec, x = lab.entry(lab.load(out / "reports" / "last-report.json"), WEBUI, "rtr-02")
    assert sec == "unconfirmed" and x["reason"]["code"] == "proof not verified"
    assert x["lead"] == "not affected" and x["lead_basis"] == "the model's reasoning, with no verified source"


def test_an_unattended_run_never_waits_and_lists_new_matches_as_not_judged_yet(tmp_path, monkeypatch, capsys, fetched):
    repo, out = lab.network(tmp_path)
    got = run(repo, out, monkeypatch, capsys, "--unattended")
    assert "status" not in got and got["model_calls"]["waiting"] == 10
    assert (out / "history" / "last-calls.json").exists()
    rep = lab.load(out / "reports" / "last-report.json")
    assert rep["model_calls"]["pass"] == "final"
    sec, x = lab.entry(rep, WEBUI, "rtr-01")
    assert sec == "unconfirmed" and x["reason"]["code"] == "not judged" and x["priority"] == "P1"


# ---------- issue #58: every unconfirmed call has one reason, what closes it, and a lead ----------
REASONS = {"not judged": "not judged by the model yet",
           "output missing": "the saved output lacks what the condition needs",
           "source not fetched": "the advisory source could not be fetched",
           "proof not verified": "the proof could not be verified"}
NO_SOURCE = "the model's reasoning, with no verified source"
FABRICATED = "Devices that have the web UI disabled are not affected by these vulnerabilities."
CSAF_DOWN = ("cisco_csaf CVE-2023-20198: https://sec.cloudapps.cisco.com/security/center/contentjson/"
             "CiscoSecurityAdvisory/x/csaf/x.json: URLError (after 4 tries)")
WEBUI_PAGE = ("https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"
              "cisco-sa-iosxe-webui-privesc-j22SaA4z")


def unread(cid=WEBUI):
    """The cache as a fetch leaves it when Cisco's CSAF could not be read for one CVE: CVE.org's
    record alone, marked (advisories.fetch, test_cisco_sources)."""
    rec = advisories.trim(lab.load(lab.REC / "cveorg" / f"{cid}.json"))
    return [r for r in lab.records() if r["id"] != cid] + [{**rec, "vendor_retry": True, "advisory_unread": CSAF_DOWN}]


def reason_of(rep, cid, device):
    sec, x = lab.entry(rep, cid, device)
    assert sec == "unconfirmed" and x["status"] == "unconfirmed", (cid, device, sec)
    assert set(x["reason"]) >= {"code", "text", "closes"} and x["reason"]["closes"]
    assert x["reason"]["text"].startswith(REASONS[x["reason"]["code"]])
    return x


def test_not_judged_yet_says_so_and_that_a_model_run_closes_it(tmp_path):
    repo, out = lab.network(tmp_path)
    rep, _ = lab.build(repo, out)
    for cid in (WEBUI, WEBUI_2, SNMP, SDWAN, NO_COND):
        for dev in ("rtr-01", "rtr-02"):
            x = reason_of(rep, cid, dev)
            assert x["reason"]["code"] == "not judged" and "lead" not in x
            assert "run the scan in an AI harness without --unattended" in x["reason"]["closes"]
    x = reason_of(rep, WEBUI, "rtr-02")
    assert f"check rtr-02 by hand with '{WEBUI_CMD}'" in x["reason"]["closes"]
    assert x["proof"]["condition"] == "unconfirmed: not judged by the model yet"
    assert x["conditions"].startswith("These vulnerabilities affect Cisco IOS XE Software if the web UI")
    # not a coverage gap: the run had the data, only the model has not read it
    assert not [g for g in rep["coverage"]["gaps"] if WEBUI in g["cves"]]


def test_output_the_condition_needs_but_the_snapshot_lacks_names_the_commands_to_add(tmp_path, monkeypatch):
    lab.profile_without(monkeypatch, tmp_path, "show snmp user")
    # Cisco's third SNMP check command is 'show snmp user': the snapshot has no saved output of it
    call = {**recorded(SNMP, "rtr-02"), "status": "unconfirmed", "commands": [], "lead": "not affected",
            "reasoning": "No community or group is configured, but SNMPv3 users are shown only by show snmp user."}
    rep, _ = judged(tmp_path, [c for c in lab.recorded_calls() if (c["cve"], c["device"]) != (SNMP, "rtr-02")] + [call])
    x = reason_of(rep, SNMP, "rtr-02")
    assert x["model_call"] == {"state": "accepted"}
    assert x["reason"]["code"] == "output missing" and x["reason"]["commands"] == ["show snmp user"]
    assert "add 'show snmp user' to the snapshot" in x["reason"]["closes"]
    assert x["lead"] == "not affected" and x["lead_reasoning"].endswith("only by show snmp user.")
    assert x["lead_basis"].startswith("the model's reasoning")
    gap = next(g for g in rep["coverage"]["gaps"] if g["key"] == "condition:rtr-02:show-snmp-user.txt")
    assert gap["kind"] == "condition" and gap["cves"] == [SNMP]
    assert gap["proposal"] == {"platform": "cisco_ios", "command": "show snmp user"}
    assert rep["coverage"]["proposals"][0]["command"] == "show snmp user"
    # a lead on a call that is not unconfirmed is not a call the script takes
    _, why = rejected(tmp_path / "b", SNMP, "rtr-01", lead="affected")
    assert "lead is only for an unconfirmed call" in why


def test_a_fabricated_quote_is_never_accepted_and_never_removes_the_cve(tmp_path):
    # rtr-02 really has the web UI off: the call is right, but its vendor sentence is made up
    rep, why = rejected(tmp_path, WEBUI, "rtr-02", vendor_quote=FABRICATED)
    assert "word for word" in why
    x = reason_of(rep, WEBUI, "rtr-02")
    assert x["reason"]["code"] == "proof not verified" and "word for word" in x["reason"]["text"]
    assert "the model judges it again" in x["reason"]["closes"]
    assert x["lead"] == "not affected" and x["lead_basis"] == NO_SOURCE
    assert x["lead_reasoning"] == recorded(WEBUI, "rtr-02")["reasoning"]
    assert "vendor_quote" not in x["proof"] and x["proof"]["lines"] == []     # the made-up sentence is no proof
    for sec in ("findings", "not_affected"):
        assert not [f for f in rep[sec] if f["id"] == WEBUI and any(d["device"] == "rtr-02" for d in f["devices"])]
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert "why unconfirmed: the proof could not be verified" in md and f"lead ({NO_SOURCE}): looks not affected" in md
    html = vulnscan.report.html_report(rep, vulnscan.load_checks())
    assert "Closes it: run the scan again in an AI harness" in html and "looks not affected" in html


def test_unconfirmed_calls_rank_by_worst_case_priority(tmp_path):
    # the web UI is off on rtr-02, which faces the internet: unverified, the CVE (in CISA KEV) is
    # ranked as if the condition held, not ruled down by what the config suggests
    rep, _ = rejected(tmp_path, WEBUI, "rtr-02", vendor_quote=FABRICATED)
    x = reason_of(rep, WEBUI, "rtr-02")
    assert x["priority"] == "P1" and x["inputs"]["publicly_exposed"] and x["features_named"] == []
    assert rep["unconfirmed"][0]["id"] == WEBUI
    order = [f["priority"] for f in rep["unconfirmed"]]
    assert order == sorted(order) and len(order) == 2           # worst first: P1, then the SD-WAN one
    assert rep["counts"]["P1"] == rep["counts_unique"]["P1"]       # unconfirmed is never counted
    # the same with no call at all
    repo, out = lab.network(tmp_path / "unjudged")
    first, _ = lab.build(repo, out)
    assert [f["priority"] for f in first["unconfirmed"]] == sorted(f["priority"] for f in first["unconfirmed"])
    assert reason_of(first, WEBUI, "rtr-02")["priority"] == "P1"
    assert all(v == 0 for v in first["counts"].values())


def test_a_source_the_script_could_not_fetch_is_handed_to_the_models_web_fetch(tmp_path):
    repo, out = lab.network(tmp_path, recs=unread())
    rep, doc = lab.build(repo, out)
    assert rep["model_calls"]["unfetched"] == 2 and rep["model_calls"]["to_judge"] == 10
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (WEBUI, "rtr-01"))
    assert req["state"] == "source not fetched" and req["advisory"] is None and req["evidence"] == []
    assert req["fetch"]["url"] == WEBUI_PAGE and req["fetch"]["why"] == CSAF_DOWN
    assert "web fetch" in req["fetch"]["how"] and "web fetch" in doc["how"]
    # nobody read the source: unconfirmed, and a coverage gap
    x = reason_of(rep, WEBUI, "rtr-01")
    assert x["reason"]["code"] == "source not fetched" and "URLError" in x["reason"]["text"]
    assert WEBUI_PAGE in x["reason"]["closes"] and "lead" not in x and x["priority"] == "P1"
    gap = next(g for g in rep["coverage"]["gaps"] if g["key"] == "advisories:unread:rtr-01")
    assert gap["kind"] == "advisories" and gap["cves"] == [WEBUI] and "web fetch" in gap["what"]
    assert lab.entry(rep, SNMP, "rtr-01")[1]["reason"]["code"] == "not judged"     # its advisory was fetched


def test_the_models_web_fetch_gives_a_lead_only_and_never_a_call(tmp_path):
    repo, out = lab.network(tmp_path, recs=unread())
    _, doc = lab.build(repo, out)
    calls = [{"cve": WEBUI, "device": r["device"], "evidence_id": r["evidence_id"], "status": status,
              "source_url": WEBUI_PAGE, "vendor_quote": "These vulnerabilities affect Cisco IOS XE Software if the "
              "web UI feature is enabled.", "reasoning": why}
             for r in doc["to_judge"] if r["cve"] == WEBUI
             for status, why in [("affected", "ip http server is configured.") if r["device"] == "rtr-01" else
                                 ("not affected", "Both HTTP server commands are negated.")]]
    lab.write_calls(out, calls)
    rep, doc = lab.build(repo, out)
    assert rep["model_calls"]["leads_only"] == 2 and rep["model_calls"]["unfetched"] == 0
    assert not [r for r in doc["to_judge"] if r["cve"] == WEBUI]          # not asked again
    for dev, lead in (("rtr-01", "affected"), ("rtr-02", "not affected")):
        x = reason_of(rep, WEBUI, dev)                                    # an unverified not affected stays listed
        assert x["reason"]["code"] == "source not fetched" and x["lead"] == lead and x["lead_basis"] == NO_SOURCE
        assert x["model_call"] == {"state": "lead only", "status": lead, "source_url": WEBUI_PAGE}
        assert x["priority"] == "P1" and "vendor_quote" not in x["proof"]
    assert not [g for g in rep["coverage"]["gaps"] if g["key"].startswith("advisories:unread")]
    # a call that names no page it read is not a lead: the source is still a gap
    lab.write_calls(out, [{k: v for k, v in c.items() if k != "source_url"} for c in calls])
    rep, doc = lab.build(repo, out)
    assert rep["model_calls"]["leads_only"] == 0 and "lead" not in reason_of(rep, WEBUI, "rtr-02")
    again = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (WEBUI, "rtr-02"))
    assert "source_url" in again["problems"][0]
    assert [g["key"] for g in rep["coverage"]["gaps"] if g["key"].startswith("advisories:unread")] == [
        "advisories:unread:rtr-01", "advisories:unread:rtr-02"]


def test_each_of_the_four_reasons_is_in_one_report_with_its_closing_action(tmp_path):
    repo, out = lab.network(tmp_path, recs=unread(WEBUI_2))
    calls = [c for c in lab.recorded_calls() if c["cve"] not in (SNMP, WEBUI_2)
             and (c["cve"], c["device"]) != (WEBUI, "rtr-02")]
    lab.write_calls(out, calls + [{**recorded(WEBUI, "rtr-02"), "vendor_quote": FABRICATED}])
    rep, _ = lab.build(repo, out)
    got = {x["reason"]["code"]: x["reason"] for f in rep["unconfirmed"] for x in f["devices"]}
    assert set(got) == set(REASONS)
    assert len({r["closes"] for r in got.values()}) == 4 and all(len(r["closes"]) > 40 for r in got.values())
    assert all(x.get("reason") for f in rep["unconfirmed"] for x in f["devices"])
    assert json.loads(json.dumps(vulnscan.report.ordered(rep), default=str))["unconfirmed"]


def test_run_hands_an_unfetched_source_to_the_model_then_ends_on_the_judged_pass(tmp_path, monkeypatch, capsys, fetched):
    repo, out = lab.network(tmp_path, recs=unread())
    first = run(repo, out, monkeypatch, capsys)
    assert first["status"] == "judge" and "web fetch" in first["model_calls"]["how"]
    todo = lab.load(first["model_calls"]["to_judge_file"])["to_judge"]
    by = {(c["cve"], c["device"]): c for c in lab.recorded_calls()}
    lab.write_calls(out, [by[(r["cve"], r["device"])] for r in todo if "fetch" not in r])
    fake_model.fix_options(lab.load(first["model_calls"]["to_judge_file"]), out, vulnscan._today())
    last = run(repo, out, monkeypatch, capsys, "--judged")      # the model could not open the page either
    assert "status" not in last and last["model_calls"]["unfetched"] == 2 and last["model_calls"]["accepted"] == 8
    rep = lab.load(out / "reports" / "last-report.json")
    assert [g["key"] for g in rep["coverage"]["gaps"] if g["kind"] == "advisories"] == [
        "advisories:unread:rtr-01", "advisories:unread:rtr-02"]
