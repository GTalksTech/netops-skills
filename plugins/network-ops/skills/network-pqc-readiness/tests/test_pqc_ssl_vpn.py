# Tests for SSL VPN before a FortiGate upgrade (issue #135): the report and the change plan say to check first what the
# upgrade does to it. Seam: the skill's own command, on HAND-WRITTEN output of test_pqc_vpn.py's firewall and router. The
# vendor page is made up. Offline, clock pinned.
import copy
import json
from pathlib import Path

import pytest

import pqc_lab as lab
from test_pqc_change_plan import clients, fortigate, one_end, plan, turn_on, why, words  # noqa: F401
from test_pqc_vpn import A, B, FW, HQ, OFF, PAGE, SSL, audit, cisco, end, forti, fw_end, make, page_of, sup, vpns  # noqa: F401

FORTINET = "https://community.fortinet.com/fortigate-3/technical-tip-ssl-vpn-support-on-fortigate-models-189872"
SSH_CONFIG, GLOBAL = "show-full-configuration-system-ssh-config.txt", "show-full-configuration-system-global.txt"
PORTAL = "show-full-configuration-vpn-ssl-web-portal.txt"
OLD_KEX = "set ssh-kex-algo diffie-hellman-group14-sha256 curve25519-sha256@libssh.org"
SSH_SINCE = "SSH access to the FortiGate supports ML-KEM key exchange starting with FortiOS 8.0.0."
VPN_SINCE = "IPsec VPN supports ML-KEM key exchange starting with FortiOS 7.6.1."
WEB_SINCE = "HTTPS access to the FortiGate supports ML-KEM key exchange starting with FortiOS 7.6.5."
OFF_BOTH = ("not configured", "not configured")
ON = 'config vpn ssl settings\n    set status enable\n    set source-interface "wan1"\n    set port 10443\nend\n'
DISABLED = "config vpn ssl settings\n    set status disable\n    set source-interface \"wan1\"\nend\n"
NOWHERE = "config vpn ssl settings\n    set status enable\n    set source-interface ''\n    set port 10443\nend\n"
IN_USE, UNSURE = f"SSL VPN is in use on {FW}", f"whether SSL VPN is in use on {FW}"
CANNOT_TELL = "The saved output does not show whether it uses tunnel mode"


def portal(mode):
    return f'config vpn ssl web portal\n    edit "staff"\n        set tunnel-mode {mode}\n        set web-mode enable\n    next\nend\n'


def firewall(ssl=ON, tunnels=None, show="", release="7.4.8", **files):
    """A FortiGate on a release without ML-KEM. ssl: its full SSL VPN section, None when that is not saved."""
    out = forti(B, tunnels or {}, one="none", two="none")
    out["get-system-status.txt"] = f"Version: FortiGate-VM64 v{release},build2795,250523 (GA.M)\n"
    out["show.txt"] += show
    out[SSH_CONFIG] = f"config system ssh-config\n    {OLD_KEX}\nend\n"
    out[GLOBAL] = "config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend\n"
    out[SSL] = ssl
    return {k: v for k, v in {**out, **files}.items() if v is not None}


def support(quote, since, running="no", release="7.4.8"):
    said = [lab.source(quote, PAGE)]
    return {"release": release, "running": {"answer": running, "sources": said}, "first_release": {"answer": since, "sources": said},
            "planned": {"answer": "nothing found", "pages_checked": [lab.FORTI_NEWS]}}


def ssh(device=FW, **kw):
    return lab.ssh(device, evidence=[{"file": SSH_CONFIG, "text": OLD_KEX}], support=support(SSH_SINCE, "8.0.0", **kw))


def web(device=FW):
    return {**lab.ssh(device, support=support(WEB_SINCE, "7.6.5")), "use": "web_admin",
            "evidence": [{"file": GLOBAL, "text": "set admin-https-ssl-versions tlsv1-2 tlsv1-3"}]}


def items(got):
    assert got["status"] == "done", got
    return got["top_five"] + got["after_those"]


def of_use(got, use):
    key, = [f["key"] for f in got["findings"] if f["use"] == use]
    return next(i for i in items(got) if key in i["keys"])


# ---------- the report ----------
def test_ssl_vpn_in_use_is_checked_before_an_upgrade_with_fortinets_page(make, audit):  # noqa: F811
    code, got = audit(make(fw_01=firewall()), ssh())
    assert code == 0, got
    item = of_use(got, "ssh")
    assert item["next_step"].startswith("Upgrade to release 8.0.0") and IN_USE in item["check_first"]
    assert FORTINET in item["check_first"] and "release notes of the release you upgrade to" in item["check_first"]
    page = page_of(got)
    assert page.index(IN_USE) < page.index("Upgrade to release 8.0.0") and f'href="{FORTINET}"' in page


@pytest.mark.parametrize("files, said, not_said", [
    ({}, CANNOT_TELL, "allow tunnel mode"),
    ({"show": portal("enable")}, "its saved settings allow tunnel mode", CANNOT_TELL),
    ({"show": portal("disable")}, CANNOT_TELL, "allow tunnel mode"),            # show leaves defaults out: it settles nothing
    ({PORTAL: portal("disable")}, "with tunnel mode off", CANNOT_TELL),
    ({PORTAL: portal("disable").removesuffix("end\n")}, CANNOT_TELL, "with tunnel mode off")])
def test_the_warning_says_what_is_known_of_tunnel_mode(make, audit, files, said, not_said):  # noqa: F811
    _, got = audit(make(fw_01=firewall(**files)), ssh())
    text = of_use(got, "ssh")["check_first"]
    assert IN_USE in text and said in text and not_said not in text


RULE = '    config authentication-rule\n        edit 1\n            set source-interface "wan1"\n        next\n    end\n'


@pytest.mark.parametrize("files", [
    {"ssl": DISABLED}, {"ssl": NOWHERE}, {"ssl": NOWHERE.replace("end\n", RULE + "end\n")}, {"ssl": DISABLED, "show": ON},
    {"ssl": None, "show": "config vpn ssl settings\n    set banned-cipher SHA1\n    set servercert ''\n    set port 443\nend\n"}])
def test_no_warning_when_ssl_vpn_is_off(make, audit, files):  # noqa: F811
    _, got = audit(make(fw_01=firewall(**files)), ssh())
    assert "Upgrade to release" in of_use(got, "ssh")["next_step"] and not [i for i in items(got) if i["check_first"]]
    assert "Check first" not in page_of(got) and "tunnel mode" not in page_of(got)


@pytest.mark.parametrize("files", [{"ssl": None}, {"ssl": "(no output)\n"}, {"ssl": NOWHERE.removesuffix("end\n")}])
def test_settings_that_were_not_saved_whole_get_a_short_check(make, audit, files):  # noqa: F811
    _, got = audit(make(fw_01=firewall(**files)), ssh())
    text = of_use(got, "ssh")["check_first"]
    assert f"Check {UNSURE}" in text and FORTINET in text and not text.startswith(IN_USE)
    assert "tunnel mode" not in text and len(text.split()) < 50


def test_ssl_vpn_is_read_from_show_when_the_full_section_is_not_saved(make, audit):  # noqa: F811
    _, got = audit(make(fw_01=firewall(ssl=None, show=ON.replace("    set status enable\n", ""))), ssh())
    assert IN_USE in of_use(got, "ssh")["check_first"]


def test_no_warning_when_the_step_is_not_an_upgrade(make, audit):  # noqa: F811
    _, got = audit(make(fw_01=firewall(release="8.0.1")), ssh(running="yes", release="8.0.1"))
    assert of_use(got, "ssh")["next_step"].startswith("Turn on post-quantum key exchange") and not [i for i in items(got) if i["check_first"]]


def test_the_warning_names_no_release(make, audit):  # noqa: F811
    _, got = audit(make(fw_01=firewall()), ssh())
    text = of_use(got, "ssh")["check_first"].replace(FORTINET, "")
    assert "7.6" not in text and "8.0" not in text
    facts = (Path(lab.HERE).parent / "platforms" / "fortinet.yaml").read_text(encoding="utf-8").split("\nbefore_upgrade:")[1]
    assert "7.6" not in facts.split("\nuses:")[0]


def test_several_items_on_one_fortigate_say_it_once(make, audit):  # noqa: F811
    _, got = audit(make(fw_01=firewall()), ssh(), web())
    first, second = [i["check_first"] for i in items(got) if "Upgrade" in i["next_step"]]
    assert FORTINET in first and FORTINET not in second and FW in second and len(second.split()) < 20
    assert page_of(got).count(IN_USE) == 1


def test_an_item_for_several_fortigates_names_each_that_needs_it(make, audit):  # noqa: F811
    repo = make(fw_01=firewall(), fw_02=firewall(ssl=DISABLED), fw_03=firewall(), fw_04=firewall(ssl=None))
    _, got = audit(repo, *[ssh(f"fw-0{n}") for n in (1, 2, 3, 4)])
    text, = [i["check_first"] for i in items(got) if i["check_first"]]
    assert "SSL VPN is in use on fw-01 and fw-03." in text and "whether SSL VPN is in use on fw-04" in text and "fw-02" not in text
    assert text.count(FORTINET) == 1


def vpn_pair(make, audit, **match):  # noqa: F811
    """A VPN between a router that has ML-KEM and a FortiGate that needs an upgrade for it."""
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]), fw_01=firewall(tunnels={"to-hq": (A, "10.9.0.2", "10.9.0.1")}))
    far = fw_end(f"to-hq to {A}", "none", "none", OFF_BOTH, support=support(VPN_SINCE, "7.6.1", release="7.4.8"), **match)
    far["stopgap"] = {**sup(FW, "no"), "release": "7.4.8"}
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", stopgap=sup(HQ), **match), far)
    assert code == 0, got
    return repo, got


def test_a_fortigate_at_one_end_of_a_vpn_gets_the_warning(make, audit):  # noqa: F811
    _, got = vpn_pair(make, audit)
    item = of_use(got, "vpn")
    assert f"Upgrade {FW} to release 7.6.1" in item["next_step"] and item["check_first"].startswith(IN_USE)


def test_settings_that_do_not_match_and_ssl_vpn_are_both_said(make, audit):  # noqa: F811
    _, got = vpn_pair(make, audit, settings_match={"answer": "no", "why": "one end offers group 14 only"})
    text = of_use(got, "vpn")["check_first"]
    assert text.index("one end offers group 14 only. ") < text.index(IN_USE)


def test_the_workbook_has_it_beside_the_next_step(make, audit):  # noqa: F811
    _, got = audit(make(fw_01=firewall()), ssh())
    row = next(r for r in lab.sheet(got) if r["Use of encryption"] == "SSH")
    assert IN_USE in row["Check first"] and FORTINET in row["Check first"]


def test_an_item_after_the_top_five_has_it_on_the_page(make, audit):  # noqa: F811
    """Five SSH items with five different releases come before web admin on the FortiGate with SSL VPN."""
    since = {"7.6.1": VPN_SINCE, "7.6.5": WEB_SINCE, "8.0.0": SSH_SINCE, "8.0.1": "FortiOS 8.0.1 supports the following models.",
             "8.0.2": "The FG-9999 is supported starting with FortiOS 8.0.2."}
    others = {f"fw-0{n}": support(quote, release) for n, (release, quote) in enumerate(since.items(), 2)}
    repo = make(fw_01=firewall(), **{n.replace("-", "_"): firewall(ssl=DISABLED) for n in others})
    code, got = audit(repo, *[{**ssh(n), "support": s} for n, s in others.items()], web())
    assert code == 0, got
    late, = [i for i in got["after_those"] if i["check_first"]]
    tail = page_of(got).split("<h2>After those</h2>")[1]
    assert IN_USE in late["check_first"] and IN_USE in tail and f'href="{FORTINET}"' in tail


# ---------- the change plan ----------
@pytest.fixture
def ssh_change(make, one_end, monkeypatch):  # noqa: F811
    """Audit one FortiGate whose SSH needs an upgrade. Returns submit(doc, change); submit.first is the first pass."""
    def start(**files):
        monkeypatch.setitem(lab.PAGES, PAGE, "made-up-fortios-notes.html")
        return one_end(make(fw_01=firewall(**files)), "SSH", ssh(), {"device": FW, "first_release": "nothing found", "pages_checked": [PAGE]})
    return start


REMOTE = {"device": FW, "check": "remote_users", "do": "Read the release notes of 8.0.0 for SSL VPN, and list who uses it today.",
          "commands": ["show full-configuration vpn ssl settings", "show full-configuration vpn ssl web portal"],
          "expect": "Nobody needs tunnel mode after the upgrade. Otherwise move them to IPsec VPN first, as its own change."}


def upgrade_plan(*checks, to="8.0.0"):
    """A good plan that upgrades the FortiGate and then adds ML-KEM to its SSH list."""
    return {"outage": "The FortiGate restarts, so everything behind it is down for some minutes.", "upgrades": {FW: {"release": to}},
            "pre_check": [{"device": FW, "check": "out_of_band", "do": "Log in on the console and stay in."}, clients(FW), *checks,
                          {"device": FW, "check": "backup", "do": "Save today's config on your own computer."}],
            "action": [{"device": FW, "check": "upgrade", "do": f"Upgrade to {to} by your usual steps."},
                       {"device": FW, "do": "Offer ML-KEM beside the older methods.", "commands": [
                           "config system ssh-config", "append ssh-kex-algo mlkem768x25519-sha256", "end"]}],
            "post_check": [{"device": FW, "check": "negotiated", "do": "From your computer, open a new session.",
                            "commands": ["ssh -v fw-01"], "expect": "kex: algorithm: mlkem768x25519-sha256"}],
            "rollback": [{"device": FW, "check": "not_back", "undoes": [2], "do": "On the console, take the new method out.",
                          "commands": ["config system ssh-config", "unselect ssh-kex-algo mlkem768x25519-sha256", "end"]},
                         {"device": FW, "undoes": [1], "do": "Boot the old image again and restore the saved config."}]}


def test_a_plan_with_an_upgrade_is_rejected_without_a_check_of_ssl_vpn(ssh_change):
    submit = ssh_change()
    rule, = [r for r in submit.first["must_have"] if "remote_users" in r]
    assert FW in rule and "SSL VPN" in rule and "show full-configuration vpn ssl settings" in rule and FORTINET in rule
    end_, = submit.first["methods"][0]["ends"]
    assert IN_USE in end_["before_upgrade"] and CANNOT_TELL in end_["before_upgrade"]
    code, got = submit(upgrade_plan())
    assert code == 1 and f"no step for {FW} with check \"remote_users\"" in why(got) and "SSL VPN" in why(got)
    code, got = submit(upgrade_plan(REMOTE))
    assert code == 0, got
    page = words(page := Path(got["plan"]).read_text(encoding="utf-8")) + page
    assert "Remote users." in page and page.index(IN_USE) < page.index("Pre-check") and f'href="{FORTINET}"' in page


@pytest.mark.parametrize("change, reason", [
    ({"commands": []}, "show full-configuration vpn ssl settings"), ({"commands": ["get system status"]}, "a command that shows"),
    ({"expect": ""}, "expect")])
def test_the_ssl_vpn_check_needs_a_command_and_what_to_expect(ssh_change, change, reason):
    code, got = ssh_change()(upgrade_plan({**copy.deepcopy(REMOTE), **change}))
    assert code == 1 and reason in why(got)


def test_a_plan_asks_for_the_check_when_ssl_vpn_is_not_known(ssh_change):
    submit = ssh_change(ssl=None)
    code, got = submit(upgrade_plan())
    assert code == 1 and "remote_users" in why(got) and f"Check {UNSURE}" in submit.first["methods"][0]["ends"][0]["before_upgrade"]


def test_a_plan_asks_for_no_check_when_ssl_vpn_is_off(ssh_change):
    submit = ssh_change(ssl=DISABLED)
    assert "remote_users" not in json.dumps(submit.first) and submit.first["methods"][0]["ends"][0]["before_upgrade"] is None
    code, got = submit(upgrade_plan())
    assert code == 0 and "SSL VPN" not in Path(got["plan"]).read_text(encoding="utf-8"), got


def test_the_fortigate_end_of_a_vpn_plan_needs_the_check(make, audit, plan):  # noqa: F811
    repo, _ = vpn_pair(make, audit)
    item, = [i["key"] for i in plan(repo)[1]["items"] if i["item"].startswith("VPN ")]
    first = plan(repo, "--item", item)[1]
    assert [r for r in first["must_have"] if "remote_users" in r]
    doc = {"item": item, **turn_on()}
    fortigate(doc)
    doc["upgrades"] = {FW: {"release": "7.6.1"}}
    doc["action"].insert(0, {"device": FW, "check": "upgrade", "do": "Upgrade to 7.6.1 by your usual steps."})
    for s in doc["rollback"][1:]:
        s["undoes"] = [s["undoes"][0] + 1]
    doc["rollback"].append({"device": FW, "undoes": [1], "do": "Boot the old image again."})

    def submit():
        Path(first["plan_file"]).write_text(json.dumps(doc), encoding="utf-8")
        return plan(repo, "--item", item, "--written")[:2]
    code, got = submit()
    assert code == 1 and [r for r in got["rejected"] if "remote_users" in r] == got["rejected"], got
    doc["pre_check"].append(REMOTE)
    code, got = submit()
    assert code == 0, got


def test_a_later_upgrade_at_the_end_that_can_get_it_is_warned_about_too(make, audit):  # noqa: F811
    """The router has to wait for a release, and the FortiGate needs an upgrade: the next step still says so."""
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False), fw_01=firewall(tunnels={"to-hq": (A, "10.9.0.2", "10.9.0.1")}))
    far = fw_end(f"to-hq to {A}", "none", "none", OFF_BOTH, support=support(VPN_SINCE, "7.6.1"))
    far["stopgap"] = {**sup(FW), "release": "7.4.8"}
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", can="no", stopgap=sup(HQ), **OFF), far)
    assert code == 0, got
    item = of_use(got, "vpn")
    assert item["next_step"].startswith("Add a post-quantum") and f"Upgrade {FW} to release" in item["next_step"]
    assert IN_USE in item["check_first"]
