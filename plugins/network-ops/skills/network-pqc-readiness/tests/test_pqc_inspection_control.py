# Tests for two uses of encryption (issue #137): TLS inspection, and the connections to what manages or steers a device
# (control connections). Seam: the skill's own command (pqc_lab.command). The saved output is HAND-WRITTEN from
# Fortinet's CLI reference and Cisco's guides, not read from a device. Offline, clock pinned.
import json
from pathlib import Path

import pytest
import yaml

import pqc_lab as lab
from pqc_lab import BLOG, HW
from test_pqc_cisco_uses import CFG, REL, made_up
from test_pqc_fortigate import ADDED, FW, GLOBAL, SSL, audit, found, network, off, saved, status  # noqa: F401

POLICY, PROFILES, GROUPS = (f"show-full-configuration-firewall-{s}.txt" for s in ("policy", "ssl-ssh-profile", "profile-group"))
MANAGED, FABRIC, HA = (f"show-full-configuration-system-{s}.txt" for s in ("central-management", "csf", "ha"))
TLS, CONTROL = "tls_inspection", "control_connections"
ADDED.update({TLS: ("SSL deep inspection supports ML-KEM key exchange starting with FortiOS 7.6.5.", "7.6.5"),
                 CONTROL: ("Connections to FortiManager support ML-KEM key exchange starting with FortiOS 8.0.0.", "8.0.0")})
OPENS = 'set ssl-ssh-profile "open-all"'
PROFILE = 'config firewall ssl-ssh-profile\n    edit "open-all"\n        config https\n            set ports 443\n' \
          "            set status deep-inspection\n        end\n    next\nend\n"
BUILT_IN = 'config firewall ssl-ssh-profile\n    edit "deep-inspection"\n        config https\n            set status deep-inspection\n' \
           "        end\n    next\nend\n"


def policies(*entries, section="firewall policy"):
    """One table entry for each list of its lines."""
    return f"config {section}\n" + "".join(
        f"    edit {n}\n" + "".join(f"        {ln}\n" for ln in lines) + "    next\n" for n, lines in enumerate(entries, 1)) + "end\n"


def page_of(got):
    return Path(got["report"]["html"]).read_text(encoding="utf-8")


def row(got, use, name=None):
    return next(f for f in got["findings"] if (f["use"], f["name"]) == (use, name))


# ---------- TLS inspection on a FortiGate ----------
def inspected(*evidence, running="no", post_quantum="not configured", **more):
    return {**found(TLS, post_quantum, *(evidence or [(POLICY, OPENS)]), running=running), **more}


def quiet(*evidence):
    return off(TLS, evidence=[{"file": f, "text": t} for f, t in evidence])


@pytest.mark.parametrize("files, line", [
    ({POLICY: policies(['set name "web"', OPENS]), PROFILES: PROFILE}, OPENS),
    ({POLICY: policies([OPENS]), "show.txt": PROFILE}, OPENS),
    ({POLICY: policies(['set ssl-ssh-profile "deep-inspection"'])}, 'set ssl-ssh-profile "deep-inspection"'),
    ({POLICY: policies(["set profile-type group", 'set profile-group "staff"']),
      GROUPS: 'config firewall profile-group\n    edit "staff"\n        set ssl-ssh-profile "open-all"\n    next\nend\n', PROFILES: PROFILE},
     'set profile-group "staff"'),
    ({POLICY: policies([OPENS]), PROFILES: PROFILE.replace("config https", "config ssl").replace("set status", "set inspect-all")}, OPENS),
    ({"show.txt": "config vdom\nedit root\n" + PROFILE + policies([OPENS]) + "end\n"}, OPENS)])
def test_a_policy_that_opens_tls_is_found(network, audit, files, line):  # noqa: F811
    repo, file = network(saved(**files)), POLICY if POLICY in files else "show.txt"
    code, got = audit(repo, inspected((file, line)))
    assert code == 0, got
    assert status(got, TLS) == "Not supported here"
    code, got = audit(repo, quiet((file, line)))
    assert code == 1 and "opens TLS traffic" in lab.reasons(got, FW, TLS)


NO_OPENING = 'set ssl-ssh-profile "certificate-inspection"'


@pytest.mark.parametrize("lines", [[NO_OPENING], ['set ssl-ssh-profile "no-inspection"'], ["set status disable", OPENS]])
def test_a_profile_that_no_policy_uses_is_not_in_use(network, audit, lines):  # noqa: F811
    repo = network(saved(**{POLICY: policies(lines), PROFILES: PROFILE + BUILT_IN}))
    code, got = audit(repo, inspected((PROFILES, "set status deep-inspection")))
    assert code == 1 and "no enabled policy uses a profile that opens TLS" in lab.reasons(got, FW, TLS)
    code, got = audit(repo, quiet((POLICY, lines[0])))
    assert code == 0, got
    assert row(got, TLS)["answer"] == "not in use" and "TLS inspection" not in json.dumps(got["top_five"] + got["after_those"])


@pytest.mark.parametrize("files, why", [
    ({}, "is not saved"),
    ({"show.txt": policies([])}, "is not saved"),
    ({POLICY: policies([NO_OPENING])[:-4]}, "cut short"),
    ({POLICY: policies([OPENS])}, "open-all"),
    ({POLICY: policies([OPENS]), "show.txt": PROFILE.replace("            set status deep-inspection\n", "")}, "open-all"),
    ({POLICY: policies([NO_OPENING]), "show.txt": policies([NO_OPENING], [NO_OPENING])}, "more policies"),
    ({POLICY: policies([NO_OPENING]), "show.txt": policies([NO_OPENING]) + policies(["set proxy explicit-web"], section="firewall proxy-policy")},
     "show full-configuration firewall proxy-policy")])
def test_without_the_policies_in_full_nothing_is_called_off(network, audit, files, why):  # noqa: F811
    repo = network(saved(**files))
    code, got = audit(repo, quiet((GLOBAL, "set admin-https-ssl-versions tlsv1-2 tlsv1-3")))
    assert code == 1 and why in lab.reasons(got, FW, TLS)


def test_inspection_the_release_supports_is_unconfirmed_because_no_saved_line_shows_it(network, audit):  # noqa: F811
    repo = network(saved(**{POLICY: policies([OPENS]), PROFILES: PROFILE}))
    code, got = audit(repo, inspected(running="yes"))
    assert code == 1 and "without a setting" in lab.reasons(got, FW, TLS)
    code, got = audit(repo, inspected(running="yes", post_quantum="configured"))
    assert code == 1 and "answer unconfirmed" in lab.reasons(got, FW, TLS)


def test_tls_inspection_ranks_as_crossing_the_internet_until_a_line_shows_it_does_not(network, audit):  # noqa: F811
    repo = network(saved(**{POLICY: policies([OPENS, 'set dstintf "lab-net"']), PROFILES: PROFILE}))
    code, got = audit(repo, inspected())
    f = row(got, TLS)
    assert code == 0 and f["rank_step"] == 2 and "ranks as crossing the internet" in f["rank_reason"], got
    inside = {"answer": "no", "evidence": [{"file": POLICY, "text": 'set dstintf "lab-net"'}]}
    code, got = audit(repo, inspected(crosses=inside))
    assert code == 0 and row(got, TLS)["rank_step"] == 4
    code, got = audit(repo, inspected(crosses={"answer": "no"}))
    assert code == 1 and "needs a saved line" in lab.reasons(got, FW, TLS)


def by_script(network, monkeypatch, capsys, **files):  # noqa: F811
    lab.serve(monkeypatch)
    repo = network(saved(**files))
    _, got, _ = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "pqc")
    return got["devices"][0]["by_script"][TLS]


OTHER = PROFILE.replace("deep-inspection", "certificate-inspection")
TWO_VDOMS = f"config vdom\nedit root\n{OTHER}{policies([OPENS])}end\nconfig vdom\nedit guest\n%s{policies([OPENS])}end\n"


@pytest.mark.parametrize("files, state, lines", [
    # each VDOM has its own profile of that name
    ({"show.txt": TWO_VDOMS % PROFILE}, "on", 1),
    # opening SSH is not opening TLS
    ({POLICY: policies([OPENS]), PROFILES: PROFILE.replace("config https", "config ssh")}, "off", 0),
    # the web proxy has its own policies
    ({"show.txt": PROFILE + policies([OPENS], section="firewall proxy-policy")}, "on", 1),
    # a comment that runs over several lines is no config
    ({POLICY: policies(['set comments "first', "end", 'last"', OPENS]), PROFILES: PROFILE}, "on", 1),
    # a policy that uses a group ignores the profile line beside it
    ({POLICY: policies(["set profile-type group", 'set profile-group "staff"']),
      GROUPS: f'config firewall profile-group\n    edit "staff"\n        {NO_OPENING}\n    next\nend\n'}, "off", 0),
    ({POLICY: policies(["set profile-type group", 'set profile-group "staff"'])}, "unknown", 0)])
def test_the_first_pass_says_what_the_policies_do(network, monkeypatch, capsys, files, state, lines):  # noqa: F811
    got = by_script(network, monkeypatch, capsys, **files)
    assert (got["state"], len(got["lines"])) == (state, lines), got


def test_the_answer_quotes_the_policy_and_not_only_the_profile(network, audit):  # noqa: F811
    code, got = audit(network(saved(**{POLICY: policies([OPENS]), PROFILES: PROFILE})), inspected((PROFILES, "set status deep-inspection")))
    assert code == 1 and "quote the line of the policy" in lab.reasons(got, FW, TLS)


# ---------- control connections on a FortiGate ----------
def central(kind):
    return f'config system central-management\n    set type {kind}\n    set fmg "192.0.2.40"\nend\n'


def fabric(status_):
    return f"config system csf\n    set status {status_}\nend\n"


def cluster(mode, *lines):
    return f"config system ha\n    set mode {mode}\n" + "".join(f"    {ln}\n" for ln in lines) + "end\n"


ALONE = {MANAGED: central("none"), FABRIC: fabric("disable"), HA: cluster("standalone")}
ALL_OFF = [{"file": MANAGED, "text": "set type none"}, {"file": FABRIC, "text": "set status disable"}, {"file": HA, "text": "set mode standalone"}]


def test_a_fortigate_that_nothing_manages_has_no_control_connections(network, audit):  # noqa: F811
    code, got = audit(network(saved(**ALONE)), off(CONTROL, evidence=ALL_OFF))
    assert code == 0 and row(got, CONTROL)["answer"] == "not in use", got


@pytest.mark.parametrize("change, why", [
    ({MANAGED: central("fortimanager")}, "set type fortimanager"), ({MANAGED: central("fortiguard")}, "set type fortiguard"),
    ({FABRIC: fabric("enable")}, "set status enable"), ({HA: cluster("a-p")}, "set mode a-p"), ({HA: None}, f"{HA} is not saved")])
def test_one_connection_that_is_on_or_not_saved_is_never_not_in_use(network, audit, change, why):  # noqa: F811
    files = {k: v for k, v in {**ALONE, **change}.items() if v}
    code, got = audit(network(saved(**files)), off(CONTROL, evidence=[e for e in ALL_OFF if e["file"] not in change]))
    assert code == 1 and why in lab.reasons(got, FW, CONTROL)


def test_each_control_connection_is_its_own_finding_and_a_shared_key_needs_no_change(network, audit):  # noqa: F811
    repo = network(saved(**{**ALONE, MANAGED: central("fortimanager"), HA: cluster("a-p", "set password <hidden>", "set authentication enable")}))
    manager = {**found(CONTROL, "not configured", (MANAGED, "set type fortimanager"), running="no"), "name": "FortiManager"}
    ha = {**found(CONTROL, "not needed", (HA, "set mode a-p"), (HA, "set password <hidden>")), "name": "High availability"}
    del ha["support"]
    code, got = audit(repo, manager, ha)
    assert code == 0, got
    assert status(got, CONTROL, "High availability") == "No change needed" and row(got, CONTROL, "High availability")["rank"] is None
    assert status(got, CONTROL, "FortiManager") == "Not supported here" and row(got, CONTROL, "FortiManager")["rank_step"] == 4
    code, got = audit(repo, {**manager, **found(CONTROL, "not configured", (MANAGED, "set type fortimanager"))}, ha)
    assert code == 1 and "no saved line names the key exchange" in lab.reasons(got, FW, CONTROL)


def test_what_is_not_saved_for_both_uses_is_one_thing_to_collect(network, audit):  # noqa: F811
    """The rest of the report as before: one item for all missing output, and no row for either use."""
    ask = {"answer": "unconfirmed", "reasoning": "The snapshot has no output for it."}
    code, got = audit(network(saved()), *[{"device": FW, "use": u, **ask, "settled_by": s} for u, s in (
        (TLS, "show full-configuration firewall policy"), (CONTROL, "show full-configuration system ha"))])
    assert code == 0, got
    titles = [i["what"] for i in got["top_five"] + got["after_those"]]
    assert page_of(got).count("<td>TLS inspection</td>") == page_of(got).count("<td>Control connections (SD-WAN, central management)</td>") == 0
    assert titles.count(f"Collect missing output from {FW}") == 1 and not [t for t in titles if "inspection" in t or "Control" in t]


# ---------- Cisco IOS XE ----------
SD_WAN = "interface Tunnel1\n ip unnumbered GigabitEthernet1\n tunnel source GigabitEthernet1\n tunnel mode sdwan\n"
MODE = "Router operating mode: Controller-Managed\n"
WHOLE = "show-sdwan-running-config.txt"
WORDS = {"vpn": ("crypto map", "tunnel protection"), TLS: ("sslproxy", "tls-decryption"),
         CONTROL: ("sdwan", "vbond", "grpc-tls", "gnxi secure-server")}


@pytest.fixture
def router(tmp_path, monkeypatch, capsys):
    """router(config, answers, managed) audits one router. managed: show version says that it is in controller mode."""
    lab.serve(monkeypatch)
    n = iter(range(99))

    def run(config, *answers, managed=False, **files):
        version = lab.hardware("17.12.1")["show-version.txt"] + (MODE if managed else "")
        folder = tmp_path / f"run{next(n)}"
        folder.mkdir()
        repo = made_up(folder, config="hostname r1\n" + config, **{"show-version.txt": version, **files})
        return lab.audit(monkeypatch, capsys, repo, *answers, releases=REL)
    return run


def absent(use):
    return {"device": HW, "use": use, "answer": "not in use", "reasoning": "None of the words is there.",
            "absent": [{"file": CFG, "text": w} for w in WORDS[use]]}


def on(use, line, name=None, **fields):
    nothing = {"answer": "nothing found", "pages_checked": [BLOG]}
    return {"device": HW, "use": use, "name": name, "answer": "found", "post_quantum": "not configured", "reasoning": "This line shows it.",
            "evidence": [{"file": CFG, "text": line}],
            "support": lab.support("17.12.1", running=nothing, first_release=nothing, planned=nothing), **fields}


def test_a_normal_router_has_neither_and_the_page_says_so_in_one_line(router):
    code, got = router("interface Tunnel0\n tunnel destination 192.0.2.1\n", absent(TLS), absent(CONTROL))
    assert code == 0, got
    page = page_of(got)
    assert page.count("Not configured on these devices:") == 1 and f"{HW}:</strong> TLS inspection, Control connections (SD-WAN, central management)." in page
    assert page.count("TLS inspection") == page.count("Control connections (SD-WAN, central management)") == 1


def test_a_router_in_sd_wan_mode_is_found_from_its_config(router):
    code, got = router(SD_WAN, on(CONTROL, "tunnel mode sdwan", name="SD-WAN"), managed=True)
    assert code == 0, got
    f = row(got, CONTROL, "SD-WAN")
    assert f["answer"] == "found" and f["rank_step"] == 2 and "SD-WAN" in f["crosses"]["why"]
    assert any("controller mode" in n for n in got["notes"])


def test_controller_mode_shows_in_show_version_alone(router):
    line = [{"file": "show-version.txt", "text": MODE.strip()}]
    code, got = router("", on(CONTROL, "", name="SD-WAN", evidence=line), managed=True)
    assert code == 0 and row(got, CONTROL, "SD-WAN")["answer"] == "found", got


@pytest.mark.parametrize("use", list(WORDS))
@pytest.mark.parametrize("config, managed", [("interface GigabitEthernet1\n ip address dhcp\n", True), (SD_WAN, False)])
def test_in_controller_mode_a_missing_line_never_means_off(router, use, config, managed):
    code, got = router(config, absent(use), managed=managed)
    assert code == 1 and "show sdwan running-config" in lab.reasons(got, HW, use)


def test_in_controller_mode_the_whole_config_can_show_that_a_use_is_off(router):
    whole = {WHOLE: "system\n system-ip 192.0.2.9\nsdwan\n interface GigabitEthernet1\n  tunnel-interface\n"}
    code, got = router(SD_WAN, absent("vpn"), absent(TLS), on(CONTROL, "tunnel mode sdwan", name="SD-WAN"), managed=True, **whole)
    assert code == 0, got
    code, got = router(SD_WAN, {**absent(TLS), "absent": [], "evidence": [{"file": CFG, "text": "hostname r1"}]}, managed=True, **whole)
    assert code == 1 and f"search {CFG} and {WHOLE}" in lab.reasons(got, HW, TLS)
    code, got = router(SD_WAN, absent("vpn"), absent(TLS), managed=True, **{WHOLE: whole[WHOLE] + "sslproxy\n no enable\n"})
    assert code == 1 and f"\"sslproxy\" is in the saved {WHOLE}" in lab.reasons(got, HW, TLS) and not lab.reasons(got, HW, "vpn")


@pytest.mark.parametrize("line", ["gnxi secure-server", "telemetry receiver protocol COLLECTOR\n protocol grpc-tls profile TLS-1",
                                  "telemetry ietf subscription 101\n receiver ip address 192.0.2.8 57500 protocol grpc-tls profile TLS-1"])
def test_telemetry_and_gnmi_over_tls_are_control_connections(router, line):
    last = line.splitlines()[-1].strip()
    code, got = router(line + "\n", on(CONTROL, last, name="Telemetry"))
    assert code == 0 and status(got, CONTROL, "Telemetry") == "Unconfirmed" and row(got, CONTROL, "Telemetry")["rank_step"] == 4, got
    code, got = router(line + "\n", {**absent(CONTROL), "absent": [{"file": CFG, "text": "vbond"}]})
    assert code == 1 and last in lab.reasons(got, HW, CONTROL)


def test_telemetry_in_the_clear_does_not_count(router):
    code, got = router("telemetry ietf subscription 101\n receiver ip address 192.0.2.8 57500 protocol grpc-tcp\ngnxi server\n", absent(CONTROL))
    assert code == 0 and row(got, CONTROL)["answer"] == "not in use", got


def test_a_quote_about_another_use_gets_a_note(router):
    code, got = router(SD_WAN, on(CONTROL, "tunnel mode sdwan", support=lab.support("17.12.1")))
    f = row(got, CONTROL)
    assert code == 0 and "names Control connections (SD-WAN, central management)" in f["support"]["running"]["sources"][0]["note"], got
    assert f["support"]["planned"]["sources"][0]["note"] is None        # it names SD-WAN


# ---------- a small fix beside it ----------
@pytest.mark.parametrize("nowhere", ["''", '""'])
def test_an_ssl_vpn_that_listens_nowhere_is_not_in_use(network, audit, nowhere):  # noqa: F811
    lines = f"config vpn ssl settings\n    set status enable\n    set source-interface {nowhere}\nend\n"
    code, got = audit(network(saved(**{SSL: lines})), off("vpn", evidence=[{"file": SSL, "text": f"set source-interface {nowhere}"}]))
    assert code == 0, got


def test_the_header_of_the_skill_is_plain_yaml():
    """A strict reader drops a skill whose description holds an unquoted colon and space."""
    text = (Path(__file__).resolve().parent.parent / "SKILL.md").read_text(encoding="utf-8")
    head = yaml.safe_load(text.split("---")[1])
    assert head["name"] == "network-pqc-readiness" and len(head["description"]) <= 1024
