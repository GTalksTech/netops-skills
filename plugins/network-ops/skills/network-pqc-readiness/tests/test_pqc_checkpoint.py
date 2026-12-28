# Tests for the audit of a Check Point gateway. Seam: the skill's own command (pqc_lab.command). The gateway's files are from
# the lab's R82.10 (fixtures/check-point): the VPN settings are what network-snapshot saves from its recorded management
# server, the config is the lab's own, shortened. A test that changes a line says so. The VPN log lines follow the lab's log
# of 2026-12-24, and fw-log.txt is that of 2026-12-28 as it was printed, with addresses, names and cookies replaced; the ones for a session that fell back are HAND-WRITTEN from a shortened note of it. Offline, clock pinned.
import html
import os
import re
import shutil
import subprocess
import sys

import pytest

import pqc_lab as lab
import catalog  # noqa: E402  (pqc_lab puts the scripts on the path)
import releases
import test_pqc_vpn as v
from test_pqc_change_plan import FILTERED, ask, plan, submit  # noqa: F401
from test_pqc_vpn import audit, first, make  # noqa: F401

CP, FW, MGMT, CONFIG = "cp-r8210", "fw-01", "management-server-vpn-communities.txt", "show-configuration.txt"
OWN, FAR = "198.51.100.1", "198.51.100.2"
PAGE = "https://sc1.checkpoint.com/example/made-up-quantum-safe-page.html"
PLANS = "https://blog.checkpoint.com/example/made-up-plans.html"
ADDED = "R82.10 added support for the ML-KEM algorithms in a site to site VPN."
KEM1, KEM2 = (f"ike-phase-{n} additional-key-exchange-1-methods ml-kem-768" for n in (1, 2))
FXS, CHANGED = lab.FX / "check-point", "last-changed 2026-12-24T20:47"


def gateway(*changes, more="", saved=True, config=""):
    """The lab gateway's saved files. changes: (old text, new text) in the management server's file."""
    text = (FXS / MGMT).read_text(encoding="utf-8").replace(CHANGED, "last-changed 2026-12-21T08:00")       # before the tests' clock
    for old, new in changes:
        assert old in text
        text = text.replace(old, new)
    files = {"show-version-all.txt": "Product version Check Point Gaia R82.10\nOS build 467\n",
             "show-asset-all.txt": "Platform: VMware Virtual Platform\n",
             CONFIG: (FXS / CONFIG).read_text(encoding="utf-8") + config}
    return {**files, **({MGMT: text + more} if saved else {})}


def fortigate(**kw):
    return v.forti(FAR, {"to-cp": (OWN, "10.9.0.1", "10.9.0.2")}, **kw)


@pytest.fixture(autouse=True)
def pages(monkeypatch):
    for page in (PAGE, PLANS):
        monkeypatch.setitem(lab.PAGES, page, "made-up-check-point-notes.html")


def of(got, device=CP):
    """{tunnel: (first exchange, data tunnel)} as the script read them."""
    return {x["tunnel"]: x for x in got[device]["vpns"]}


def states(got, tunnel="PQC-fw-01"):
    return tuple(of(got)[tunnel][p]["state"] for p in ("first_exchange", "data_tunnel"))


# ---------- reading the settings ----------
def test_the_labs_vpn_has_ml_kem_in_both_key_exchanges_and_is_paired_with_the_fortigate(make, first):
    got = first(make(cp_r8210=gateway(), fw_01=fortigate()))
    end = of(got)["PQC-fw-01"]
    assert states(got) == ("on", "on") and [x["text"] for x in end["first_exchange"]["lines"]] == [KEM1]
    assert "fallback" not in end["first_exchange"] or not end["first_exchange"]["fallback"]
    assert end["far_ends"][0]["device"] == FW and of(got, FW)["to-cp"]["far_ends"][0]["device"] == CP


@pytest.mark.parametrize("change", [
    (" changed-since-policy-install false\n", ""), (" policy-installed true\n", ""), (" policy-installed true", " policy-installed false"),
    (" site-to-site-vpn true", " site-to-site-vpn false")])
def test_a_setting_nobody_says_is_installed_is_not_called_on(make, first, change):
    assert states(first(make(cp_r8210=gateway(change), fw_01=fortigate()))) == ("unknown", "unknown")


def exception(state):
    return (' exception for "fw-01"\n  encryption-method "ikev2 only"\n  encryption-suite custom\n'
            + "".join(f"  ike-phase-{n} use-multiple-key-exchanges {state}\n  ike-phase-{n} additional-key-exchange-1-methods ml-kem-768\n"
                      f"  ike-phase-{n} ike-p2-use-pfs true\n" for n in (1, 2)))


@pytest.mark.parametrize("two, state", [(("false", "true"), "unknown"), (("true", "false"), "unknown"), (("true", "true"), "on")])
def test_two_exceptions_that_differ_are_not_settled(make, first, two, state):
    repo = make(cp_r8210=gateway(more=exception(two[0]) + exception(two[1])), fw_01=fortigate())
    assert states(first(repo)) == (state, state)


def test_both_members_of_a_cluster_pair_with_the_far_end(make, first):
    files = gateway(("type simple-gateway", "type simple-cluster"), ("192.0.2.10", "192.0.2.10"))
    got = first(make(cp_r8210=files, cp_two=files, fw_01=fortigate()))
    assert [of(got, d)["PQC-fw-01"]["far_ends"][0]["device"] for d in (CP, "cp-two")] == [FW, FW]


IKEV1 = ('encryption-method "ikev2 only"', 'encryption-method "ikev1 for ipv4 and ikev2 for ipv6 only"')


@pytest.mark.parametrize("change, state", [
    (IKEV1, ("off", "off")),
    (("encryption-suite custom", "encryption-suite suite-b-gcm-256"), ("off", "off")),
    (("ike-phase-1 use-multiple-key-exchanges true", "ike-phase-1 use-multiple-key-exchanges false"), ("off", "on")),
    ((" ike-phase-2 use-multiple-key-exchanges true\n", ""), ("on", "off")),        # an older server leaves the setting out
    (("ike-p2-use-pfs true", "ike-p2-use-pfs false"), ("on", "off")),
    ((" ike-phase-2 ike-p2-use-pfs true\n", ""), ("on", "unknown")),
    (("ml-kem-768", "kyber-768"), ("off", "off")),
    ((f" {KEM1}\n", ""), ("unknown", "on")),                                        # the object's name alone proves nothing
    (("changed-since-policy-install false", "changed-since-policy-install true"), ("unknown", "unknown")),
    (("policy-installed true", "policy-installed false"), ("unknown", "unknown")),
    ((' encryption-method "ikev2 only"\n', ""), ("unknown", "unknown"))])
def test_every_setting_ml_kem_needs_is_looked_at(make, first, change, state):
    assert states(first(make(cp_r8210=gateway(change)))) == state


@pytest.mark.parametrize("change, falls_back", [
    (("use-standard-proposal false", "use-standard-proposal true"), True),
    ((" ike-phase-1 use-standard-proposal false\n", ""), True),                     # on by default
    (("ikev2 only", "prefer ikev2 but support ikev1"), True),
    ((KEM1, KEM1 + " kyber-768"), True),
    ((KEM1, KEM1 + "\n ike-phase-1 additional-key-exchange-2-methods kyber-768"), False)])
def test_a_vpn_that_can_fall_back_is_said_so(make, audit, change, falls_back):
    first = change[1].strip() if change[1].endswith("768 kyber-768") else KEM1
    got = run(audit, make(cp_r8210=gateway(change), fw_01=fortigate()), cp_end(lines=(first, KEM2)), v.fw_end("to-cp"))
    vpn, = v.vpns(got)
    assert ("allow" in v.page_of(got) and "fall" in v.page_of(got)) is falls_back and vpn["status"] == "Configured, not confirmed"


def test_an_exception_for_the_peer_replaces_the_communitys_settings(make, first):
    exception = (' exception for "{}"\n  encryption-method "ikev2 only"\n  encryption-suite custom\n'
                 "  ike-phase-1 use-multiple-key-exchanges false\n  ike-phase-2 use-multiple-key-exchanges false\n")
    assert states(first(make(cp_r8210=gateway(more=exception.format("fw-01"))))) == ("off", "off")


def test_an_exception_for_another_peer_changes_nothing(make, first):
    more = ' exception for "elsewhere"\n  encryption-method "ikev2 only"\n  encryption-suite vpn-a\n'
    assert states(first(make(cp_r8210=gateway(more=more)))) == ("on", "on")


def test_a_community_with_several_peers_is_one_vpn_for_each(make, first):
    two = (' peer "fw-01" type interoperable-device ipv4-address 198.51.100.2\n',
           ' peer "fw-01" type interoperable-device ipv4-address 198.51.100.2\n peer "dyn-01" type simple-gateway\n')
    got = of(first(make(cp_r8210=gateway(two), fw_01=fortigate())))
    assert set(got) == {"PQC-fw-01 (fw-01)", "PQC-fw-01 (dyn-01)"}
    assert got["PQC-fw-01 (fw-01)"]["far_ends"][0]["device"] == FW


def test_a_remote_access_community_is_no_site_to_site_vpn(make, first):
    more = 'remote access vpn community "RemoteAccess"\n type "remote access"\n'
    assert set(of(first(make(cp_r8210=gateway(more=more))))) == {"PQC-fw-01"}


# ---------- the audit ----------
def nothing(page=PLANS):
    return {"answer": "nothing found", "pages_checked": [page]}


def support(answer="yes"):
    said = {"answer": answer, "sources": [lab.source(ADDED, PAGE)]}
    return {"release": "R82.10", "running": said, "first_release": {**said, "answer": "R82.10"}, "planned": nothing()}


def cp_end(pq=("configured", "configured"), lines=(KEM1, KEM2), files=(MGMT, MGMT), **more):
    return {"device": CP, "use": "vpn", "name": "PQC-fw-01", "answer": "found", "reasoning": "Read from the management server.",
            "first_exchange": {"post_quantum": pq[0], "evidence": [{"file": files[0], "text": lines[0]}]},
            "data_tunnel": {"post_quantum": pq[1], "evidence": [{"file": files[1], "text": lines[1]}]},
            "support": support(), "settings_match": {"answer": "yes"}, **more}


def run(audit, repo, *findings, **kw):
    pair = [{"device": FW, "first_release": "nothing found", "pages_checked": [v.PAGE]}] if (repo / "hq" / FW).is_dir() else []
    return audit(repo, *(findings or (cp_end(), v.fw_end("to-cp"))), releases=pair, **kw)[1]


def test_both_ends_with_ml_kem_are_one_configured_vpn(make, audit):
    vpn, = v.vpns(run(audit, make(cp_r8210=gateway(), fw_01=fortigate())))
    assert vpn["status"] == "Configured, not confirmed" and {e["device"] for e in vpn["vpn"]["ends"]} == {CP, FW}


def test_kyber_never_counts(make, audit):
    got = run(audit, make(cp_r8210=gateway(("ml-kem-768", "kyber-768")), fw_01=fortigate()),
              cp_end(lines=[x.replace("ml-kem", "kyber") for x in (KEM1, KEM2)]), v.fw_end("to-cp"))
    assert got["status"] == "rejected" and "name only Kyber" in lab.reasons(got, CP, "vpn")


def test_a_setting_that_waits_for_a_policy_install_is_never_called_configured(make, audit):
    got = run(audit, make(cp_r8210=gateway(("policy-install false", "policy-install true")), fw_01=fortigate()))
    assert got["status"] == "rejected" and "install the policy" in lab.reasons(got, CP, "vpn")


def simple(use, answer, text, file=CONFIG, **more):
    return {"device": CP, "use": use, "answer": answer, "reasoning": "Read from the saved output.",
            "evidence": [{"file": file, "text": text}], **more}


def test_ssh_without_ml_kem_and_ntrup_that_is_off(make, audit):
    got = run(audit, make(cp_r8210=gateway()), simple(
        "ssh", "found", "set ssh server kex curve25519-sha256 on", post_quantum="not configured",
        support={**support(), "running": nothing(PAGE), "first_release": nothing(PAGE)}))
    assert got["status"] == "done", got
    ssh, = [f for f in got["findings"] if f["use"] == "ssh"]
    assert ssh["status"] == "Unconfirmed"        # no Check Point page says yes or no


def test_the_report_says_in_plain_words_what_the_script_cannot_read(make, audit):
    got = run(audit, make(cp_r8210=gateway(), fw_01=fortigate()), cp_end(), v.fw_end("to-cp"), simple(
        "ssh", "found", "set ssh server kex curve25519-sha256 on", post_quantum="not configured", how="Turn it on.",
        support=support()))
    ssh, = [f for f in got["findings"] if f["use"] == "ssh" and f["device"] == CP]
    assert "What it crosses is not known (the script does not read this platform's interfaces), so it ranks" in ssh["rank_reason"]
    note, = [n for n in got["notes"] if "interfaces" in n and CP in n]
    assert "taken as facing the internet" in note and "exposure: internal" in note
    assert "no config parser" not in str(got["notes"]) + v.page_of(got)


def test_a_change_the_running_release_supports_needs_the_setting(make, audit):
    answer = simple("ssh", "found", "set ssh server kex curve25519-sha256 on", post_quantum="not configured", support=support())
    got = run(audit, make(cp_r8210=gateway()), answer)
    assert got["status"] == "rejected" and "say how to fix it (how)" in lab.reasons(got, CP, "ssh")


def test_syslog_and_snmp_in_the_clear_are_named(make, audit):
    config = "add syslog log-remote-address 192.0.2.50 level info\n"
    got = run(audit, make(cp_r8210=gateway(config=config)), simple(
        "server_connections", "not in use", "set aaa order tacacs state off"),
        simple("snmpv3", "not in use", "set snmp agent off"), simple("ntp_auth", "not in use", "set ntp active off"))
    said = {f["use"]: f["unprotected"] for f in got["findings"]}
    assert said["server_connections"]["name"] == "Syslog" and not said["snmpv3"] and not said["ntp_auth"]


@pytest.mark.parametrize("line, right, wrong", [("https-inspection true", None, "not in use"),
                                                ("https-inspection false", "not in use", "found"), (None, None, "not in use")])
def test_an_answer_on_https_inspection_has_to_agree_with_the_management_server(make, audit, line, right, wrong):
    says = (" policy-installed true", f" {line}\n policy-installed true") if line else ("policy-installed true",) * 2
    repo, quote = make(cp_r8210=gateway(says)), line or "policy-installed true"
    more = {"post_quantum": "not configured", "support": support()}
    got = run(audit, repo, simple("tls_inspection", wrong, quote, MGMT, **(more if wrong == "found" else {})))
    assert got["status"] == "rejected" and "HTTPS Inspection" in lab.reasons(got, CP, "tls_inspection")
    if right:
        got = run(audit, repo, simple("tls_inspection", right, quote, MGMT))
        assert "tls_inspection" not in str(got.get("rejected")), got["rejected"]


def test_without_the_management_server_the_report_says_what_is_missing(make, audit, first, monkeypatch, capsys):
    repo = make(cp_r8210=gateway(saved=False))
    assert first(repo)[CP]["vpns"] == []
    got = run(audit, repo, {"device": CP, "use": "vpn", "answer": "not in use", "reasoning": "None seen.",
                            "absent": [{"file": CONFIG, "text": "vpn community"}]})
    assert "is not saved for this device" in lab.reasons(got, CP, "vpn")
    _, got, _ = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "network-pqc-readiness")
    assert "network-setup to add the management server" in str(got["notes"])


# ---------- live proof ----------
GROUP = "KE: Group 20 (384-bit random ECP group)."
INIT, DONE = "Initial exchange: IKE SA Creation initial exchange completed successfully", "Auth exchange: Completed successfully"
KE, AKE, NONE_ID = GROUP + "(+)", GROUP + "(+)AKE1: ML-KEM 768.(+)", GROUP + "(+)AKE1: NONE ID.(+)"
AUTH = "Auth exchange: Peer Authenticated (Phase 1)"
FOLLOW = "Follow Up Exchange [1/1] (for Child SA rekey) completed successfully"
PLAIN = "Child SA exchange: ikeChildSAExchange_i::doComplete: Child SA Creation  completed successfully"


def entry(event, methods, when="22Dec2026 20:49:11", far=FAR, origin="192.0.2.10", community="PQC-fw-01"):
    return f"{when} | {origin} | {far} | {community} | {event} | {methods}\n"


GOOD = entry(FOLLOW, AKE) + entry(AUTH, AKE)


@pytest.fixture
def supply(make):
    def write(text, *changes, days=0, far=None):
        repo = make(cp_r8210=gateway(*changes), fw_01=far or fortigate())
        folder = repo.parent / "network-pqc-readiness" / "supplied"
        folder.mkdir(parents=True)
        path = folder / f"{CP}-vpn-status.txt"
        path.write_text(text, encoding="utf-8")
        at = lab.NOW.timestamp() - 3600 - days * 86400
        os.utime(path, (at, at))
        return repo
    return write


LOG = f"{CP}-vpn-status.txt"


def proven(which=(FOLLOW, AUTH)):
    return cp_end(("in use", "in use"), (entry(AUTH, AKE).strip(), entry(FOLLOW, AKE).strip()), (LOG, LOG))


def test_the_vpn_log_proves_both_key_exchanges(supply, audit):
    got = run(audit, supply(GOOD), proven(), v.fw_end("to-cp"))
    vpn, = v.vpns(got)
    assert vpn["status"] == "Confirmed in use"


def test_a_proven_vpn_is_named_by_its_two_devices(supply, audit):
    got = run(audit, supply(GOOD), proven(), v.fw_end("to-cp"))
    assert f"VPN ({CP} and {FW})" in v.page_of(got)


def live(first, repo):
    end = of(first(repo))["PQC-fw-01"]
    return end["live"]


@pytest.mark.parametrize("text, one, two", [
    (GOOD, "ML-KEM-768", "ML-KEM-768"),
    (entry(AUTH, KE) + entry(PLAIN, KE), "no ML-KEM", "no ML-KEM"),
    (entry(AUTH, NONE_ID), "no ML-KEM", None),
    (GOOD + entry(PLAIN, KE, "22Dec2026 21:49:11"), "ML-KEM-768", "no ML-KEM"),             # it fell back at the last rekey
    (entry(PLAIN, KE, "22Dec2026 19:49:11") + GOOD, "ML-KEM-768", "ML-KEM-768"),            # before ML-KEM was turned on
    (entry(PLAIN, KE) + GOOD, "ML-KEM-768", "no ML-KEM"),                                    # the same second: the weaker one
    (entry(INIT, AKE), None, None),                                                          # never came up
    (entry(INIT, AKE) + entry(DONE, "-"), "ML-KEM-768", None),                               # not every session repeats the methods
    (entry(INIT, AKE) + entry(DONE, "-", "22Dec2026 20:40:00"), None, None),                 # the last try failed
    (entry(AUTH, AKE, "22Dec2026 19:49:11") + entry(INIT, KE) + entry(DONE, "-"), "no ML-KEM", None),
    (entry(DONE, "-"), None, None),
    (GOOD.replace("22Dec2026", "10Dec2026"), None, None),                                    # too old
    (GOOD.replace(FAR, "198.51.100.77"), None, None), (GOOD.replace("PQC-fw-01", "Other"), None, None),
    (GOOD.replace("192.0.2.10", "192.0.2.99"), None, None)])                                 # another gateway's entry
def test_the_newest_entry_of_this_vpn_decides(supply, first, text, one, two):
    got = live(first, supply(text))
    assert (got.get("first_exchange"), got.get("data_tunnel")) == (one, two)


def test_the_prompt_and_the_command_may_be_saved_with_the_output(supply, first):
    command = catalog.load_platforms()["checkpoint_gaia"]["uses"]["vpn"]["supplied"]
    text = f"[Expert@cp-r8210:0]# {command}\n{GOOD}[Expert@cp-r8210:0]# \n"
    assert live(first, supply(text))["first_exchange"] == "ML-KEM-768"


@pytest.mark.parametrize("line", ["SK_ei: 9f3c5a7e11d24b68a0c4e2f6b8d01357", " 24Dec2026 20:49:11 5 N/A 4 keyinst 192.0.2.10 > daemon LogId: 1;",
                                  entry(AUTH, "KE: 9f3c5a7e11d24b68a0c4e2f6b8d01357")])
def test_a_file_with_any_other_line_is_not_read(supply, first, line):
    got = first(supply(GOOD + line + "\n"))
    assert got[CP]["supply"]["problem"] and "9f3c5a7e" not in str(got)


def test_the_age_of_an_entry_counts_from_today_not_from_the_day_it_was_saved(supply, first):
    assert live(first, supply(GOOD.replace("22Dec2026", "11Dec2026"), days=6)) == {}


def test_an_entry_of_the_future_is_no_proof(supply, first):
    assert live(first, supply(GOOD.replace("22Dec2026", "22Dec2027"))) == {}


@pytest.mark.parametrize("off", [("cp",), ("fw",), ("cp", "fw")])
def test_an_entry_from_before_ml_kem_was_turned_off_is_no_proof(supply, first, off):
    fw = fortigate() if "fw" not in off else fortigate(one="kyber768", two="kyber768")
    repo = supply(GOOD, *(OFF_AT_CP if "cp" in off else ()), far=fw)
    assert live(first, repo) == {}


@pytest.mark.parametrize("changed, counts", [("2026-12-22T20:48", True), ("2026-12-22T20:50", False)])
def test_an_entry_from_before_the_last_change_of_the_settings_is_no_proof(supply, first, changed, counts):
    assert bool(live(first, supply(GOOD, ("last-changed 2026-12-21T08:00", f"last-changed {changed}")))) is counts


@pytest.mark.parametrize("log, said", [(GOOD, {}), (entry(AUTH, KE), {"first_exchange": "no ML-KEM"})])
def test_where_ikev1_is_allowed_no_entry_proves_ml_kem(supply, first, log, said):
    both = ('encryption-method "ikev2 only"', 'encryption-method "prefer ikev2 but support ikev1"')
    assert live(first, supply(log, both)) == said


# one far end with two addresses: the weaker one decides. Two far ends: nobody can tell whose session it is
TWO_UNKNOWN = (' peer "fw-01" type interoperable-device ipv4-address 198.51.100.2\n',
               ' peer "dyn-1" type interoperable-device\n peer "dyn-2" type interoperable-device\n')
ONE_UNKNOWN = (TWO_UNKNOWN[0], ' peer "dyn-1" type interoperable-device\n')


@pytest.mark.parametrize("change, said", [(TWO_UNKNOWN, [{}, {}]), (ONE_UNKNOWN, [{"first_exchange": "no ML-KEM"}])])
def test_a_session_of_one_unknown_far_end_never_proves_another(supply, first, change, said):
    log = entry(AUTH, KE, "22Dec2026 20:00:00", far="203.0.113.72") + entry(AUTH, AKE, far="203.0.113.71")
    assert [e["live"] for e in of(first(supply(log, change))).values()] == said


@pytest.mark.skipif(not (shutil.which("sed") and shutil.which("awk") and shutil.which("bash")), reason="needs a Linux shell")
def test_the_filtered_command_gives_what_the_script_reads_from_the_labs_own_log(supply, first):
    command = catalog.load_platforms()["checkpoint_gaia"]["uses"]["vpn"]["supplied"]
    assert command.startswith("fw log -n -p -l 2>/dev/null | ")
    shown = subprocess.run([shutil.which("bash"), "-c", "cat | " + command.split(" | ", 1)[1]], capture_output=True, check=True,
                           input=(FXS / "fw-log.txt").read_bytes()).stdout.decode()
    assert len(shown.splitlines()) == 6 and "hex" not in shown and "203.0.113" not in shown
    text = shown.replace("28Dec2026", "22Dec2026")                      # the tests' clock
    assert live(first, supply(text)) == {"first_exchange": "ML-KEM-768", "data_tunnel": "ML-KEM-768"}


@pytest.mark.parametrize("falls_back, said", [(False, "the VPN should not come up"), (True, "so they use the old method")])
def test_one_end_without_ml_kem_is_an_outage_or_a_fallback(make, audit, falls_back, said):
    cp = gateway(*([("use-standard-proposal false", "use-standard-proposal true")] if falls_back else []))
    far = fortigate(one="kyber768", two="kyber768")
    got = run(audit, make(cp_r8210=cp, fw_01=far), cp_end(), v.fw_end("to-cp", "kyber768", "kyber768", ("not configured",) * 2, how="Set ML-KEM."))
    assert got["status"] == "done", got["rejected"]
    assert said in " ".join(html.unescape(v.page_of(got)).split())


# ---------- the change plan ----------
OFF_AT_CP = [(f"ike-phase-{n} use-multiple-key-exchanges true", f"ike-phase-{n} use-multiple-key-exchanges false") for n in (1, 2)]
PING = "ping -c 3 -s 3000 198.51.100.2"
FW_FRAG = r"show full-configuration vpn ipsec phase1-interface | grep 'edit\|fragmentation'"


def set_vpn(on, *phases):
    return [f'mgmt_cli set vpn-community-meshed name "PQC-fw-01" ike-phase-{n}.use-multiple-key-exchanges {on}' for n in phases or (1, 2)]


def good_plan():
    """A plan that turns ML-KEM on at the Check Point. The FortiGate has it already."""
    log = catalog.load_platforms()["checkpoint_gaia"]["uses"]["vpn"]["supplied"]
    look = {CP: log, FW: FILTERED}

    def each(check, do, **more):
        return [{"device": d, "check": check, "do": do, **{k: v(d) for k, v in more.items()}} for d in (CP, FW)]
    return {
        "method": "post-quantum", "outage": "The VPN drops for about a minute when the tunnels are made again.",
        "pre_check": each("out_of_band", "Log in through the console and stay in.")
        + each("today", "Save the VPN's state today.", commands=lambda d: [look[d], PING.replace(" -s 3000", "") if d == CP
                                                                           else "execute ping 10.9.0.1"],
               expect=lambda d: "The VPN is up without ML-KEM.")
        + [{"device": CP, "check": "fragmentation", "do": "In expert mode, send a packet too big for one frame to the far end.",
            "commands": [PING], "expect": "Three answers. None: something on the path drops fragments, so stop here."},
           {"device": FW, "check": "fragmentation", "do": "Look at the IKEv2 fragmentation setting.", "commands": [FW_FRAG],
            "expect": "set fragmentation enable"}]
        + each("backup", "Save today's config on your own computer."),
        "action": [{"device": CP, "do": "On the management server, turn the extra key exchange on in both phases. Then publish and "
                                        "install the policy.", "commands": set_vpn("true")}],
        "post_check": each("negotiated", "Read what the new session negotiated.", commands=lambda d: [look[d]],
                           expect=lambda d: "ML-KEM-768")
        + each("after_rekey", "Look again after the data tunnel has rekeyed.", commands=lambda d: [look[d]],
               expect=lambda d: "ML-KEM-768"),
        "rollback": [{"device": CP, "check": "not_back", "do": "If the VPN is not up after five minutes, undo the change."},
                     {"device": CP, "undoes": [1], "do": "Turn it off again, publish and install the policy.",
                      "commands": set_vpn("false")}]}


@pytest.fixture
def off_at_cp(make, audit):
    repo = make(cp_r8210=gateway(*OFF_AT_CP), fw_01=fortigate())
    off = [x[1] for x in OFF_AT_CP]
    got = run(audit, repo, cp_end(("not configured",) * 2, off, how="Turn the extra key exchange on in the community PQC-fw-01."),
              v.fw_end("to-cp"))
    assert got["status"] == "done", got["rejected"]
    return repo


def test_the_first_pass_of_a_plan_says_there_is_no_setting_for_fragmentation(off_at_cp, ask):
    got = ask(off_at_cp)
    frag, = [e["ikev2_fragmentation"] for m in got["methods"] if m["method"] == "post-quantum" for e in m["ends"] if e["device"] == CP]
    assert frag["state"] == "not known" and frag["check_with"] == "ping -c 3 -s 3000 <PEER-ADDRESS>" and "no setting" in frag["why"]


def test_a_plan_for_a_check_point_end_is_accepted_with_the_log_as_proof(off_at_cp, submit):
    code, got = submit(off_at_cp, good_plan())
    assert code == 0, got
    page = open(got["plan"], encoding="utf-8").read()
    assert "keyinst" in page and "publish and install" in page.lower()


def small_ping(doc):
    next(s for s in doc["pre_check"] if s["device"] == CP and s["check"] == "fragmentation")["commands"] = ["ping -c 3 198.51.100.2"]


def whole_log(doc):
    next(s for s in doc["post_check"] if s["device"] == CP)["commands"] = ["fw log -n -p -l"]


def one_phase(doc):
    doc["action"][0]["commands"] = set_vpn("true", 1)


def kyber(doc):
    doc["action"][0]["commands"].insert(0, 'mgmt_cli add multiple-key-exchanges name "K" additional-key-exchange-1-methods "kyber-768"')


@pytest.mark.parametrize("change, reason", [(small_ping, "it needs a command that shows the setting: ping -c 3 -s 3000"), (whole_log, "word for word"),
                                            (one_phase, "only the first key exchange"), (kyber, "Kyber is not standardized")])
def test_a_plan_for_a_check_point_end_that_would_not_work_is_rejected(off_at_cp, submit, change, reason):
    code, got = submit(off_at_cp, good_plan(), change)
    assert code == 1 and reason in " | ".join(got["rejected"]), got


def off(*lines, methods="ml-kem-768"):
    """The lab's gateway with ML-KEM switched off, and more settings changed."""
    return [*OFF_AT_CP, *lines, *([("ml-kem-768", methods)] if methods != "ml-kem-768" else [])]


OBJECT = ('mgmt_cli add multiple-key-exchanges name "K" additional-key-exchange-1-methods "ml-kem-768"',
          *(f'mgmt_cli set vpn-community-meshed name "PQC-fw-01" ike-phase-{n}.multiple-key-exchanges "K"' for n in (1, 2)))
PFS = 'mgmt_cli set vpn-community-meshed name "PQC-fw-01" ike-phase-2.ike-p2-use-pfs true'


@pytest.mark.parametrize("changes, more, missing", [
    (off(methods="kyber-768"), OBJECT, "additional key exchange is ML-KEM"),
    (off(("ike-p2-use-pfs true", "ike-p2-use-pfs false")), (PFS,), "perfect forward secrecy")])
def test_a_plan_has_to_hold_every_setting_ml_kem_needs(make, audit, ask, submit, changes, more, missing):
    repo = make(cp_r8210=gateway(*changes), fw_01=fortigate())
    got = run(audit, repo, cp_end(("not configured",) * 2, [x[1] for x in OFF_AT_CP], how="Turn it on."), v.fw_end("to-cp"))
    assert got["status"] == "done", got["rejected"]
    assert missing in " ".join(ask(repo)["must_have"])
    code, got = submit(repo, good_plan())
    assert code == 1 and missing in " | ".join(got["rejected"])
    code, got = submit(repo, good_plan(), lambda d: d["action"][0]["commands"].extend(more))
    assert code == 0, got


def test_a_login_never_gets_into_a_plan(off_at_cp, submit):
    login = "mgmt_cli -u admin -p Vpn4Life9 set vpn-community-meshed name X"
    code, got = submit(off_at_cp, good_plan(), lambda d: d["action"][0]["commands"].append(login))
    assert code == 1 and "leave the login out" in " | ".join(got["rejected"]) and "Vpn4Life9" not in str(got)


# ---------- releases ----------
@pytest.mark.parametrize("a, b, answer", [("R82", "R82.10", True), ("R81.20", "R82", True), ("R82.10", "R82", False),
                                          ("82", "R82", None), ("17.9.4a", "17.12.1", True)])
def test_check_point_releases_are_compared(a, b, answer):
    assert releases.older(a, b) is answer


def test_a_page_about_another_release_does_not_name_this_one():
    assert releases.named_in("R82", "supported from R82 and higher") and not releases.named_in("R82", "only in R82.10")
    assert releases.is_release("R82") and not releases.is_release("82")


# ---------- one format, two skills ----------
def test_the_fixture_is_what_network_snapshot_writes_today():
    tests = lab.HERE.parents[1] / "network-snapshot" / "tests"
    code = f"import sys; sys.path.insert(0, {str(tests)!r}); import test_checkpoint_collector as t; sys.stdout.write(t.saved_text())"
    import subprocess
    got = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert got.stdout.replace("\r\n", "\n") == (FXS / MGMT).read_text(encoding="utf-8"), re.sub(r"\s+", " ", got.stderr)[-500:]
