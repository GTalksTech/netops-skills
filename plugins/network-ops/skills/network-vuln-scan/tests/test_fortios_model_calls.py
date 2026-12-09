# Tests for the run-time path of ADR 0004 on FortiOS (issue #59): Fortinet's CSAF carries the
# versions only, so the condition and workaround text is read from the FortiGuard advisory page,
# each field with its source; FortiOS show and grep checks run on the saved 'show' and record the
# exact lines; and a FortiGate's version match is judged by the model like an IOS XE one.
# Seam 2 (advisory fetch): recorded Fortinet responses in (the CSAF files and the advisory pages
# in fixtures/vendor-advisories/fortinet, the pages recorded 2026-12-08), the cache record out.
# Seam 1 (the scan run): a snapshot folder, a recorded advisory cache and recorded model calls in
# (fixtures/model-calls/fortios-fgfm-sslvpn.json), the report JSON out. Offline; the clock is pinned.
import json

import pytest

import modelcalls_lab as lab
from test_vendor_sources import FORTIOS, FakeNet, cve_org, csaf, fetch

import advisories  # noqa: E402  (on the path through modelcalls_lab)
import evidence  # noqa: E402
import vulnscan  # noqa: E402

FGFM, SSLVPN = "CVE-2024-26010", "CVE-2024-21762"       # FG-IR-24-036 (fgfmd), FG-IR-24-015 (sslvpnd)
PAGES = lab.REC / "fortinet"
CONFIG = "show.txt"
FGFM_CMD = "show system interface | grep -f allowaccess"
FGFM_PAGE = "https://fortiguard.fortinet.com/psirt/FG-IR-24-036"
FGFM_WORKAROUND = "FortiGuard advisory page FG-IR-24-036, workaround"
STATUS = "Version: FortiGate-60F v7.4.2,build2571,231219 (GA.F)\nHostname: {name}\n"
SHOW = """#config-version=FGT60F-7.4.2-FW-build2571-231219:opmode=0:vdom=0:user=snapshot-ro
config system global
    set hostname "{name}"
    set timezone "America/New_York"
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip 203.0.113.{ip} 255.255.255.252
        set allowaccess {wan}
        set type physical
        set role wan
    next
    edit "internal"
        set vdom "root"
        set ip 10.0.{ip}.1 255.255.255.0
        set allowaccess ping https ssh
        set type physical
        set role lan
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu22hpa0JX0sBuKIo7z2g0Kz/+0KyH4E=
    next
end
{vpn}config firewall policy
    edit 1
        set name "out"
        set srcintf "internal"
        set dstintf "wan1"
        set action accept
    next
end
"""
VPN = 'config vpn ssl settings\n    set servercert "Fortinet_Factory"\n    set port 10443\n    set source-interface "wan1"\nend\n'
# fw-01: FortiManager access (fgfm) on the internet port and SSL VPN on. fw-02: neither.
DEVICES = {"fw-01": {"get-system-status.txt": STATUS.format(name="fw-01"),
                     CONFIG: SHOW.format(name="fw-01", ip=10, wan="ping fgfm", vpn=VPN)},
           "fw-02": {"get-system-status.txt": STATUS.format(name="fw-02"),
                     CONFIG: SHOW.format(name="fw-02", ip=20, wan="ping", vpn="")}}


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    lab.pin_clock(monkeypatch)


def page(aid):
    """A recorded FortiGuard advisory page, decoded as the fetch decodes it."""
    return (PAGES / f"{aid}.html").read_bytes().decode("utf-8", "replace")


def records():
    """The cache records of the two FortiOS advisories, as a fetch writes them: CVE.org's record
    with Fortinet's CSAF and advisory page laid over it by the real adapter."""
    rx = vulnscan.load_platforms()["fortinet"]["cna_product"]
    return [advisories.trim(cve_org(cid), vendor=advisories.from_fortinet_csaf(csaf(FORTIOS[cid]), cid, rx,
                                                                                page(FORTIOS[cid])))
            for cid in (FGFM, SSLVPN)]


def network(tmp_path, devices=None, recs=None):
    return lab.network(tmp_path, DEVICES if devices is None else devices, "fortinet",
                       records() if recs is None else recs)


def recorded_calls():
    return lab.load(lab.CALLS / "fortios-fgfm-sslvpn.json")["calls"]


def judged(tmp_path, calls=None, **kw):
    repo, out = network(tmp_path, **kw)
    lab.write_calls(out, recorded_calls() if calls is None else calls)
    return lab.build(repo, out)


# ---------- seam 2: the advisory page gives the condition and the workaround, each with its source ----------
def test_fortiguard_page_gives_the_condition_and_workaround_text_with_their_sources():
    adv = next(r for r in records() if r["id"] == FGFM)["advisory"]
    assert adv["id"] == "FG-IR-24-036" and adv["url"] == FGFM_PAGE and adv["revision"] == "2025-06-23"
    assert adv["condition"] == {
        "text": "A stack-based overflow vulnerability [CWE-124] in FortiOS, FortiProxy, FortiPAM and "
                "FortiSwitchManager may allow a remote attacker to execute arbitrary code or command via crafted "
                "packets reaching the fgfmd daemon, under certain conditions which are outside the control of the "
                "attacker.",
        "url": FGFM_PAGE, "source": "FortiGuard advisory page FG-IR-24-036, section Summary"}
    work = adv["workaround"]
    assert work["source"] == FGFM_WORKAROUND and work["url"] == FGFM_PAGE
    lines = work["text"].split("\n")
    assert lines[:2] == ["Workaround :", "For each interface, remove the fgfm access, for example change :"]
    # the config example keeps its lines and its indent, nothing cut
    assert lines[2:7] == ["config system interface", 'edit "portX"', "     set allowaccess ping https ssh **fgfm**",
                          "next", "end"]
    assert lines[-1].endswith("this should be used as a mitigation and not as a complete workaround.")
    # the version table, the acknowledgement and the timeline are not advisory text
    whole = adv["condition"]["text"] + work["text"]
    assert not any(x in whole for x in ("Upgrade to 7.4.4", "Internally discovered", "Initial publication"))


def test_a_workaround_inside_the_summary_and_a_note_under_the_table_are_each_filed(tmp_path):
    # FG-IR-24-015 writes its workaround as a paragraph of the summary and a note after the table
    adv = next(r for r in records() if r["id"] == SSLVPN)["advisory"]
    assert adv["condition"]["source"] == "FortiGuard advisory page FG-IR-24-015, sections Summary, notes"
    assert adv["condition"]["text"].split("\n") == [
        "A out-of-bounds write vulnerability [CWE-787] in FortiOS and FortiProxy may allow a remote unauthenticated "
        "attacker to execute arbitrary code or command via specially crafted HTTP requests.",
        'Virtual Patch named "HTTP.Chunk.Length.Invalid." is available in FMWP db update 24.020']
    assert adv["workaround"]["text"].split("\n") == [
        "Workaround : disable SSL VPN (disable webmode is NOT a valid workaround)",
        "Note: This is potentially being exploited in the wild."]
    assert adv["check_commands"] == []      # Fortinet names no config here: nothing to run


def test_check_commands_are_built_from_the_config_fortinet_shows_and_say_so():
    adv = next(r for r in records() if r["id"] == FGFM)["advisory"]
    assert adv["check_commands"] == [{
        "command": FGFM_CMD, "url": FGFM_PAGE, "built": True,
        "source": FGFM_WORKAROUND + ": built by the script from its 'config system interface' example"}]
    cmds = advisories.fortinet_check_commands
    # a command Fortinet gives is kept as written; a block with no setting is shown whole; a
    # nested table's settings are not the block's; prose is never a command
    assert cmds("Check the admins:\n# show system admin\nedit fortigate-tech-support\nset accprofile super_admin\n"
                "Then run\nget system status\nShow the config to support.") == [
        ("show system admin", None), ("get system status", None)]
    assert cmds("config vpn ssl settings\nend\nconfig system api-user\nedit x\nset accprofile y\nconfig trusthost\n"
                "edit 1\nset ipv4-trusthost 10.0.0.1 255.255.255.255\nnext\nend\nnext\nend") == [
        ("show vpn ssl settings", "config vpn ssl settings"),
        ("show system api-user | grep -f accprofile", "config system api-user")]
    assert cmds("This vulnerability affects every configuration.") == []
    assert cmds("get in touch with support\nshow me") == []
    # an example written inside its VDOM is still that section's
    assert cmds("config vdom\nedit root\nconfig vpn ssl settings\nset status disable\nend\nend") == [
        ("show vpn ssl settings | grep -f status", "config vpn ssl settings")]


def test_a_page_that_is_not_the_advisory_is_never_read_as_one():
    doc = csaf("FG-IR-24-036")
    assert advisories.fortinet_advisory("<html><body>Access denied</body></html>", "FG-IR-24-036", doc) is None
    assert advisories.fortinet_advisory(page("FG-IR-24-015"), "FG-IR-24-036", doc) is None      # another advisory
    # the excerpt recorded for FG-IR-24-535 has the CSAF link but no summary
    assert advisories.fortinet_advisory(page("FG-IR-24-535"), "FG-IR-24-535", csaf("FG-IR-24-535")) is None


def feed_net(down=()):
    """The recorded responses, with a feed (built: Fortinet's own lists recent advisories only)
    that gives FG-IR-24-036's CSAF link, so the CSAF is found without the advisory page."""
    net = FakeNet(down)
    recorded = net.get

    def get(url, headers=None, tries=4):
        if url == advisories.FORTINET_RSS:
            net.seen.append(url)
            return ('<rss xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf"><channel><item>'
                    f"<link>{FGFM_PAGE}</link><csaf:link>https://filestore.fortinet.com/fortiguard/psirt/"
                    "csaf_buffer-overflow-in-fgfmd_fg-ir-24-036.json</csaf:link></item></channel></rss>").encode()
        return recorded(url, headers, tries)
    net.get = get
    return net


def test_fetch_reads_the_feed_the_csaf_and_the_page_into_one_record(tmp_path, monkeypatch):
    net = FakeNet()         # the recorded feed (it lists recent advisories only), CSAF files and pages
    idx, recs = fetch(tmp_path, monkeypatch, net, [FGFM, SSLVPN, "CVE-2024-55591"])
    assert idx["sources"]["vendor"]["fortinet_csaf"] == 3
    for rec, built in zip(sorted(records(), key=lambda r: r["id"]), (recs[SSLVPN], recs[FGFM])):
        assert built["advisory"] == rec["advisory"] and "advisory_unread" not in built
        assert built["source"] == rec["source"]                 # the versions are still the CSAF's
    # the feed is read once, and each advisory page once for both the CSAF link and the text
    assert net.seen.count(advisories.FORTINET_RSS) == 1
    assert [net.seen.count(advisories.FORTINET_ADVISORY + a) for a in ("FG-IR-24-036", "FG-IR-24-015")] == [1, 1]
    assert "vendor_retry" not in recs["CVE-2024-55591"]      # the page was read: not asked again every run
    # a page with no advisory text: the versions are kept, the text is said to be unread
    assert recs["CVE-2024-55591"]["source"] == "Fortinet PSIRT CSAF FG-IR-24-535"
    assert recs["CVE-2024-55591"]["advisory_unread"] == "fortinet_csaf gave no advisory text for CVE-2024-55591"
    assert "advisory" not in recs["CVE-2024-55591"]


def test_a_page_that_cannot_be_fetched_keeps_the_versions_and_is_asked_again(tmp_path, monkeypatch):
    idx, recs = fetch(tmp_path, monkeypatch, feed_net(down=(advisories.FORTINET_ADVISORY,)), [FGFM])
    rec = recs[FGFM]
    assert rec["source"] == "Fortinet PSIRT CSAF FG-IR-24-036" and "advisory" not in rec
    assert rec["advisory_unread"].startswith(f"fortinet_csaf {FGFM}: {FGFM_PAGE}: URLError")
    assert rec["vendor_retry"] is True
    idx, recs = fetch(tmp_path, monkeypatch, feed_net(), [FGFM])        # the page is back: read on the next fetch
    assert recs[FGFM]["advisory"]["condition"]["text"] and "vendor_retry" not in recs[FGFM]
    assert "advisory_unread" not in recs[FGFM]


def test_a_page_that_is_gone_is_not_asked_for_on_every_fetch(tmp_path, monkeypatch):
    net = feed_net()
    served = net.get
    net.get = lambda url, headers=None, tries=4: None if url == FGFM_PAGE else served(url, headers, tries)   # a 404
    _, recs = fetch(tmp_path, monkeypatch, net, [FGFM])
    assert recs[FGFM]["source"] == "Fortinet PSIRT CSAF FG-IR-24-036"
    assert recs[FGFM]["advisory_unread"] == f"fortinet_csaf gave no advisory text for {FGFM}"
    assert "vendor_retry" not in recs[FGFM]


def test_a_record_cached_before_the_page_was_read_is_fetched_once_more(tmp_path, monkeypatch):
    old = {k: v for k, v in records()[0].items() if k != "advisory"}
    (tmp_path / "adv" / "cve").mkdir(parents=True)
    (tmp_path / "adv" / "cve" / f"{FGFM}.json").write_text(json.dumps(old), encoding="utf-8")
    net = FakeNet()
    _, recs = fetch(tmp_path, monkeypatch, net, [FGFM])
    assert recs[FGFM]["advisory"]["id"] == "FG-IR-24-036"
    _, recs = fetch(tmp_path, monkeypatch, net, [FGFM])                 # now fresh: not asked again
    assert net.seen.count(advisories.FORTINET_ADVISORY + "FG-IR-24-036") == 1


# ---------- FortiOS show and grep, run on the saved config ----------
CFG = """config system global
    set hostname "fw"
    set admin-sport 8443
end
config system interface
    edit "port1"
        set allowaccess ping https ssh
        set alias "mgmt"
    next
    edit "port2"
        set allowaccess ping fgfm
        config ipv6
            set ip6-allowaccess ping
        end
    next
end
config system admin
    edit "admin"
        set password ENC c2VjcmV0c2VjcmV0
    next
end
config vpn certificate local
    edit "site"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
end
config system interface
-----END ENCRYPTED PRIVATE KEY-----"
    next
end
"""


def folder(tmp_path, text=CFG, **files):
    for name, body in {CONFIG: text, **files}.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    return tmp_path


def fgt(command, f):
    return evidence.run(command, f, CONFIG, syntax=evidence.FORTIOS)


def shown(res):
    return [(x["line"], x["text"]) for x in res["lines"]]


def test_show_of_a_config_path_prints_that_block_with_file_and_line(tmp_path):
    f = folder(tmp_path)
    got = fgt("show system interface", f)
    assert (got["status"], got["file"], got["matched"]) == ("ran", CONFIG, 12)
    assert shown(got)[0] == (5, "config system interface") and shown(got)[-1] == (16, "end")
    assert shown(fgt("show system admin", f)) == [(17, "config system admin"), (18, '    edit "admin"'),
                                                  (19, "        set password ENC <hidden>"),      # secret hidden
                                                  (20, "    next"), (21, "end")]
    # an 'end' and a 'config' line inside a quoted value that runs over lines open and close nothing
    assert [n for n, _ in shown(fgt("show vpn certificate local", f))] == list(range(22, 30))
    assert fgt("show", f)["matched"] == 29


def test_grep_prints_the_matching_lines_and_with_f_where_they_sit(tmp_path):
    f = folder(tmp_path)
    assert shown(fgt("show system interface | grep allowaccess", f)) == [
        (7, "        set allowaccess ping https ssh"), (11, "        set allowaccess ping fgfm"),
        (13, "            set ip6-allowaccess ping")]
    # -f: the config and edit line above each match and the line that closes it, as the device prints
    assert shown(fgt("show system interface | grep -f fgfm", f)) == [
        (5, "config system interface"), (10, '    edit "port2"'), (11, "        set allowaccess ping fgfm"),
        (15, "    next"), (16, "end")]
    assert [n for n, _ in shown(fgt("show system interface | grep -f ip6", f))] == [5, 10, 12, 13, 14, 15, 16]
    none = fgt("show system interface | grep -f fabric", f)
    assert (none["status"], none["matched"], none["lines"]) == ("ran", 0, [])
    assert shown(fgt("show system interface | grep -i ALIAS", f)) == [(8, '        set alias "mgmt"')]
    assert [n for n, _ in shown(fgt("show system interface | grep -v set", f))] == [5, 6, 9, 10, 12, 14, 15, 16]
    assert shown(fgt("show system interface | grep -A 1 alias", f)) == [(8, '        set alias "mgmt"'), (9, "    next")]
    assert shown(fgt("show system global | grep 'admin-sport 8443'", f)) == [(3, "    set admin-sport 8443")]
    assert shown(fgt("show system global | grep admin_sport", f)) == []     # '_' is a plain character here


def test_a_grep_on_a_config_section_says_where_the_setting_is_not_set(tmp_path):
    f = folder(tmp_path)
    got = fgt("show system interface | grep -f alias", f)
    assert got["defaults_hidden"] is True
    assert (got["unset_count"], got["unset"]) == (1, [{"line": 10, "text": '    edit "port2"'}])   # port2 sets no alias
    assert fgt("show system interface | grep -f allowaccess", f)["unset"] == []
    # a section with no table: the block itself
    assert fgt("show system global | grep timezone", f)["unset"] == [{"line": 1, "text": "config system global"}]
    assert "unset" not in fgt("show system interface", f) and "unset" not in fgt("show | grep alias", f)


def test_a_backslash_before_a_closing_quote_does_not_swallow_the_config(tmp_path):
    text = ('config system global\n    set alias "C:\\\\"\n    set hostname "fw"\nend\n'
            'config system interface\n    edit "port1"\n        set allowaccess ping fgfm\n    next\nend\n')
    f = folder(tmp_path, text)
    assert shown(fgt("show system interface | grep fgfm", f)) == [(7, "        set allowaccess ping fgfm")]


def test_a_cut_short_show_is_never_read_as_nothing_configured(tmp_path):
    f = folder(tmp_path, "config system global\n    set hostname \"fw\"\nend\n")
    assert fgt("show | grep fgfm", f)["status"] == "no saved output"


def test_a_section_the_saved_config_lacks_is_no_evidence_either_way(tmp_path):
    f = folder(tmp_path)
    got = fgt("show router ospf | grep -f area", f)
    assert got["status"] == "no saved output" and got["file"] == "show-router-ospf.txt" and got["lines"] == []
    assert "has no 'config router ospf' section" in got["note"] and "cannot see it" in got["note"]
    # its own saved output settles it, and wins over the saved config
    f = folder(tmp_path, **{"show-router-ospf.txt": "config router ospf\n    set router-id 10.0.0.1\nend\n"})
    assert shown(fgt("show router ospf | grep router-id", f)) == [(2, "    set router-id 10.0.0.1")]


def test_other_fortios_commands_are_answered_from_their_saved_output_only(tmp_path):
    f = folder(tmp_path, **{"get-system-status.txt": "Version: FortiGate-60F v7.4.2,build2571\nHostname: fw\n"})
    got = fgt("get system status | grep Version", f)
    assert (got["file"], shown(got)) == ("get-system-status.txt", [(1, "Version: FortiGate-60F v7.4.2,build2571")])
    assert fgt("get router info ospf neighbor", f)["status"] == "no saved output"
    # prints the defaults too: never answered from the saved 'show'
    assert fgt("show full-configuration system interface", f)["status"] == "no saved output"
    for cmd in ("diagnose sys top", "execute reboot", "show system interface | grep -c allowaccess",
                "show system interface | include allowaccess", "show system interface | grep set allowaccess",
                "show system interface | grep (a+)+b", "show system interface | grep -A x alias"):
        assert fgt(cmd, f)["status"] == "not supported", cmd
    assert fgt("show system interface", folder(tmp_path, "config system interface\n"))["status"] == "no saved output"


def test_a_multi_vdom_show_gives_every_vdoms_block(tmp_path):
    text = ("config global\nconfig system interface\n    edit \"port1\"\n        set allowaccess ping\n    next\nend\nend\n"
            "config vdom\nedit root\nconfig router ospf\n    set router-id 1.1.1.1\nend\nnext\n"
            "edit dmz\nconfig router ospf\n    set router-id 2.2.2.2\nend\nnext\nend\n")
    f = folder(tmp_path, text)
    assert [t.strip() for _, t in shown(fgt("show router ospf | grep router-id", f))] == [
        "set router-id 1.1.1.1", "set router-id 2.2.2.2"]
    assert shown(fgt("show system interface | grep allowaccess", f)) == [(4, "        set allowaccess ping")]
    # a VDOM without the section is unset or hidden there: the other VDOM's lines do not speak for it
    one = text.replace("edit dmz\nconfig router ospf\n    set router-id 2.2.2.2\nend\n",
                       "edit dmz\nconfig router bgp\n    set as 65001\nend\n")
    got = fgt("show router ospf | grep router-id", folder(tmp_path, one))
    assert got["status"] == "no saved output" and "in 1 of its VDOMs" in got["note"] and got["lines"] == []


# ---------- seam 1: a FortiGate's version match is judged like an IOS XE one ----------
def test_first_pass_lists_each_fortios_match_with_fortinets_text_and_the_evidence(tmp_path):
    repo, out = network(tmp_path)
    rep, doc = lab.build(repo, out)
    assert rep["model_calls"]["waiting"] == rep["model_calls"]["to_judge"] == 4
    adv = doc["advisories"]["FG-IR-24-036"]
    assert "packets reaching the fgfmd daemon" in adv["condition"]["text"]
    assert adv["workaround"]["text"].startswith("Workaround :\nFor each interface, remove the fgfm access")
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (FGFM, "fw-01"))
    assert req["version"]["text"] == "get-system-status.txt: Version: FortiGate-60F v7.4.2,build2571,231219 (GA.F)"
    assert req["version"]["matched_by"] == "Fortinet PSIRT CSAF FG-IR-24-036"
    assert [(e["command"], e["status"], e["file"]) for e in req["evidence"]] == [(FGFM_CMD, "ran", CONFIG)]
    assert req["evidence"][0]["lines"] == [
        {"line": 6, "text": "config system interface"}, {"line": 7, "text": '    edit "wan1"'},
        {"line": 10, "text": "        set allowaccess ping fgfm"}, {"line": 13, "text": "    next"},
        {"line": 14, "text": '    edit "internal"'}, {"line": 17, "text": "        set allowaccess ping https ssh"},
        {"line": 20, "text": "    next"}, {"line": 21, "text": "end"}]
    # Fortinet names no config for the SSL VPN flaw: no check command, the model reads the saved files
    assert next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (SSLVPN, "fw-02"))["evidence"] == []
    sec, x = lab.entry(rep, FGFM, "fw-02")
    assert sec == "unconfirmed" and x["reason"]["code"] == "not judged"
    assert f"check fw-02 by hand with '{FGFM_CMD}'" in x["reason"]["closes"]


def test_recorded_affected_fortios_call_is_accepted_with_its_proof_and_sources(tmp_path):
    rep, doc = judged(tmp_path)
    assert rep["model_calls"]["accepted"] == 4 and doc["to_judge"] == []
    sec, x = lab.entry(rep, FGFM, "fw-01")
    assert sec == "findings" and x["status"] == "affected" and x["model_call"] == {"state": "accepted"}
    p = x["proof"]
    assert p["basis"].startswith("model call")
    assert p["vendor_quote"]["text"].endswith("via crafted packets reaching the fgfmd daemon, under certain "
                                              "conditions which are outside the control of the attacker.")
    assert {k: p["vendor_quote"][k] for k in ("field", "source", "url")} == {
        "field": "condition", "source": "FortiGuard advisory page FG-IR-24-036, section Summary", "url": FGFM_PAGE}
    assert p["evidence"] == [{"file": CONFIG, "line": 7, "text": '    edit "wan1"'},
                             {"file": CONFIG, "line": 10, "text": "        set allowaccess ping fgfm"}]
    check = p["checks"][0]
    assert (check["command"], check["file"], check["matched"]) == (FGFM_CMD, CONFIG, 8)
    assert check["source"].startswith(FGFM_WORKAROUND + ": built by the script")
    assert p["advisory"] == {"id": "FG-IR-24-036", "revision": "2025-06-23", "updated": "2025-06-23", "url": FGFM_PAGE}
    assert p["sources"]["version_match"] == "Fortinet PSIRT CSAF FG-IR-24-036"
    assert p["sources"]["vendor_quote"] == "FortiGuard advisory page FG-IR-24-036, section Summary"
    # fgfm is no general feature (issue #61): the exposure is the device's own, internet-facing
    assert x["inputs"]["publicly_exposed"] and x["features_named"] == []
    # affected on lines the model quoted from the saved 'show' itself, with no check command
    sec, x = lab.entry(rep, SSLVPN, "fw-01")
    assert sec == "findings" and x["priority"] == "P1" and x["proof"]["checks"] == []
    assert x["proof"]["vendor_quote"]["source"] == "FortiGuard advisory page FG-IR-24-015, workaround"
    assert x["proof"]["evidence"] == [{"file": CONFIG, "line": 28, "text": "config vpn ssl settings"},
                                      {"file": CONFIG, "line": 31, "text": '    set source-interface "wan1"'}]
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert "via crafted packets reaching the fgfmd daemon" in md


def test_recorded_not_affected_fortios_call_rests_on_the_check_and_its_exact_lines(tmp_path):
    rep, _ = judged(tmp_path)
    sec, x = lab.entry(rep, FGFM, "fw-02")
    assert sec == "not_affected" and x["status"] == "not affected" and x["priority"] == "P4"
    p = x["proof"]
    assert p["vendor_quote"] == {"text": "For each interface, remove the fgfm access, for example change :",
                                 "field": "workaround", "source": FGFM_WORKAROUND, "url": FGFM_PAGE}
    assert p["evidence"] == [{"file": CONFIG, "line": 10, "text": "        set allowaccess ping"},
                             {"file": CONFIG, "line": 17, "text": "        set allowaccess ping https ssh"}]
    assert [(c["command"], c["file"], c["truncated"]) for c in p["checks"]] == [(FGFM_CMD, CONFIG, False)]
    assert {"line": 10, "text": "        set allowaccess ping"} in p["checks"][0]["lines"]
    assert p["checks"][0]["unset"] == [] and p["checks"][0]["unset_count"] == 0    # every interface sets it
    assert not any("fgfm" in ln["text"] for ln in p["checks"][0]["lines"])
    # the affected and the not-affected FortiGate of one CVE sit in their own sections
    assert lab.entry(rep, FGFM, "fw-01")[0] == "findings"
    assert FGFM not in {f["id"] for f in rep["findings"] for d in f["devices"] if d["device"] == "fw-02"}


def test_with_no_check_command_a_fortios_match_is_never_ruled_out(tmp_path):
    # fw-02 has no 'config vpn ssl settings' at all: the model's unconfirmed call stands, its
    # 'not affected' only a lead
    rep, _ = judged(tmp_path / "a")
    sec, x = lab.entry(rep, SSLVPN, "fw-02")
    assert sec == "unconfirmed" and x["model_call"] == {"state": "accepted"} and x["priority"] == "P1"
    assert x["reason"]["code"] == "output missing" and x["lead"] == "not affected"
    assert "show vpn ssl settings" in x["lead_reasoning"]
    assert x["workaround"].startswith("Workaround : disable SSL VPN")
    # and a not-affected call with nothing the script ran behind it is refused
    mine = next(c for c in recorded_calls() if (c["cve"], c["device"]) == (SSLVPN, "fw-02"))
    bad = {k: v for k, v in mine.items() if k != "lead"} | {"status": "not affected"}
    rep, _ = judged(tmp_path / "b", [c for c in recorded_calls() if c != mine] + [bad])
    sec, x = lab.entry(rep, SSLVPN, "fw-02")
    assert sec == "unconfirmed" and x["reason"]["code"] == "proof not verified" and x["lead"] == "not affected"
    assert "must name at least one of the vendor's check commands" in x["reason"]["text"]


def test_a_fortios_line_that_is_not_in_the_saved_config_is_never_accepted(tmp_path):
    # fw-01 allows fgfm on wan1: a not-affected call that quotes the line without it
    good = next(c for c in recorded_calls() if (c["cve"], c["device"]) == (FGFM, "fw-01"))
    bad = {**good, "status": "not affected",
           "vendor_quote": "For each interface, remove the fgfm access, for example change :",
           "evidence": [{"file": CONFIG, "line": 10, "text": "set allowaccess ping"}]}
    rep, _ = judged(tmp_path, [c for c in recorded_calls() if c != good] + [bad])
    refused = rep["model_calls"]["rejected_calls"]
    assert [(r["cve"], r["device"]) for r in refused] == [(FGFM, "fw-01")]
    assert f'{CONFIG} line 10 does not read "set allowaccess ping"' in " ".join(refused[0]["problems"])
    sec, x = lab.entry(rep, FGFM, "fw-01")
    assert sec == "unconfirmed" and x["lead"] == "not affected" and x["check_commands"] == [FGFM_CMD]


def test_a_changed_fortios_config_makes_the_saved_call_stale(tmp_path):
    # fgfm was off on fw-02 when the model judged it; it has been allowed on wan1 since
    devices = {**DEVICES, "fw-02": {**DEVICES["fw-02"],
                                    CONFIG: SHOW.format(name="fw-02", ip=20, wan="ping fgfm", vpn="")}}
    rep, doc = judged(tmp_path, devices=devices)
    sec, x = lab.entry(rep, FGFM, "fw-02")
    assert sec == "unconfirmed" and x["model_call"]["state"] == "stale" and "lead" not in x
    again = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (FGFM, "fw-02"))
    assert {"line": 10, "text": "        set allowaccess ping fgfm"} in again["evidence"][0]["lines"]


SSL_CMD = "show vpn ssl settings | grep -f status"


def with_ssl_config_example():
    """The SSL VPN record from a built page: the recorded FG-IR-24-015 page, its one-line
    workaround followed by the config that turns SSL VPN off, as Fortinet writes such examples."""
    one_line = "<p>Workaround : disable SSL VPN (disable webmode is NOT a valid workaround)</p>"
    built = page("FG-IR-24-015").replace(one_line, one_line + "<pre><code>config vpn ssl settings<br />"
                                         "    set status disable<br />end</code></pre>")
    assert built != page("FG-IR-24-015")
    rx = vulnscan.load_platforms()["fortinet"]["cna_product"]
    return advisories.trim(cve_org(SSLVPN),
                           vendor=advisories.from_fortinet_csaf(csaf("FG-IR-24-015"), SSLVPN, rx, built))


def test_a_section_the_saved_config_lacks_names_the_command_that_settles_it(tmp_path):
    # fw-02's saved 'show' has no 'config vpn ssl settings': nothing set there, or the snapshot
    # account cannot see it. The check gives no evidence either way.
    rec = with_ssl_config_example()
    assert [c["command"] for c in rec["advisory"]["check_commands"]] == [SSL_CMD]
    repo, out = network(tmp_path, recs=[rec])
    _, doc = lab.build(repo, out)
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (SSLVPN, "fw-02"))
    assert [(e["status"], e["file"]) for e in req["evidence"]] == [("no saved output", "show-vpn-ssl-settings.txt")]
    assert "has no 'config vpn ssl settings' section" in req["evidence"][0]["note"]
    on = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (SSLVPN, "fw-01"))
    assert (on["evidence"][0]["status"], on["evidence"][0]["lines"]) == ("ran", [])     # the section is there
    call = {"cve": SSLVPN, "device": "fw-02", "evidence_id": req["evidence_id"]}
    lab.write_calls(out, [{**call, "status": "unconfirmed", "lead": "not affected",
                           "reasoning": "The saved show has no SSL VPN section, so its status is not shown."}])
    rep, _ = lab.build(repo, out)
    sec, x = lab.entry(rep, SSLVPN, "fw-02")
    assert sec == "unconfirmed" and x["reason"]["code"] == "output missing" and x["reason"]["commands"] == [SSL_CMD]
    gap = {g["key"]: g for g in rep["coverage"]["gaps"]}["condition:fw-02:show-vpn-ssl-settings.txt"]
    # the command's own saved output settles it, though the profile already saves the whole 'show'
    assert gap["cves"] == [SSLVPN] and gap["proposal"] == {"platform": "fortinet", "command": "show vpn ssl settings"}
    # a not-affected call cannot rest on a check that gave no evidence
    lab.write_calls(out, [{**call, "status": "not affected", "commands": [SSL_CMD],
                           "vendor_quote": "Workaround : disable SSL VPN (disable webmode is NOT a valid workaround)",
                           "reasoning": "No SSL VPN section is configured."}])
    rep, _ = lab.build(repo, out)
    assert lab.entry(rep, SSLVPN, "fw-02")[0] == "unconfirmed"
    assert "gives no evidence" in " ".join(rep["model_calls"]["rejected_calls"][0]["problems"])


def test_a_built_check_that_prints_nothing_never_rules_a_fortigate_out(tmp_path):
    # fw-01 has SSL VPN set up and no 'set status' line: 'show' prints only what is set, so the
    # built check printing nothing means the default (on), not off
    repo, out = network(tmp_path, recs=[with_ssl_config_example()])
    _, doc = lab.build(repo, out)
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (SSLVPN, "fw-01"))
    lab.write_calls(out, [{"cve": SSLVPN, "device": "fw-01", "evidence_id": req["evidence_id"],
                           "status": "not affected", "commands": [SSL_CMD], "reasoning": "No status line is printed.",
                           "vendor_quote": "Workaround : disable SSL VPN (disable webmode is NOT a valid workaround)"}])
    rep, _ = lab.build(repo, out)
    sec, x = lab.entry(rep, SSLVPN, "fw-01")
    assert sec == "unconfirmed" and x["reason"]["code"] == "proof not verified" and x["priority"] == "P1"
    assert "prints nothing: that shows the setting is at its default" in x["reason"]["text"]
    # and the evidence says where: the settings block sets no status
    assert req["evidence"][0]["unset"] == [{"line": 28, "text": "config vpn ssl settings"}]


def test_a_fortiguard_page_the_script_could_not_fetch_is_handed_to_the_models_web_fetch(tmp_path):
    down = f"fortinet_csaf {FGFM}: {FGFM_PAGE}: URLError (after 4 tries)"
    recs = [r if r["id"] != FGFM else {**{k: v for k, v in r.items() if k != "advisory"}, "vendor_retry": True,
                                       "advisory_unread": down} for r in records()]
    repo, out = network(tmp_path, recs=recs)
    rep, doc = lab.build(repo, out)
    req = next(r for r in doc["to_judge"] if (r["cve"], r["device"]) == (FGFM, "fw-01"))
    assert req["state"] == "source not fetched" and (req["fetch"]["url"], req["fetch"]["why"]) == (FGFM_PAGE, down)
    sec, x = lab.entry(rep, FGFM, "fw-02")
    assert sec == "unconfirmed" and x["reason"]["code"] == "source not fetched" and FGFM_PAGE in x["reason"]["closes"]
    assert x["matched_by"] == "Fortinet PSIRT CSAF FG-IR-24-036"       # the version match is still the CSAF's
    assert "advisories:unread:fw-02" in [g["key"] for g in rep["coverage"]["gaps"]]


def test_fortios_records_cached_before_the_page_was_read_wait_for_the_page(tmp_path):
    """Issue #61: no hand-mapped table decides them: unconfirmed until the page is read."""
    old = [{k: v for k, v in r.items() if k != "advisory"} for r in records()]
    rep, doc = judged(tmp_path, recs=old)
    assert rep["model_calls"]["accepted"] == 0 and not rep["findings"]
    sec, x = lab.entry(rep, FGFM, "fw-01")
    assert sec == "unconfirmed" and x["reason"]["code"] == "source not fetched"
    assert {r["state"] for r in doc["to_judge"]} == {"source not fetched"}
