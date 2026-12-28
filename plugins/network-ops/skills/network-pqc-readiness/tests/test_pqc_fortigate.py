# Tests for the FortiGate in the post-quantum readiness audit (issue #111). Seam: the skill's own command
# (pqc_lab.command). The saved output below is HAND-WRITTEN from Fortinet's CLI reference (8.0.0, and 7.6.4
# for the numbered groups), not read from a device. Offline: the vendor page is made up, the clock is pinned.
import json
import re
from pathlib import Path

import pytest
import yaml

import pqc_lab as lab
import tlsinspection  # noqa: E402  (on the path through pqc_lab)
from snapshotfiles import slug

FW = "fw-01"
NOTES = "https://docs.fortinet.com/example/made-up-fortios-notes.html"
P1, P2 = "show-full-configuration-vpn-ipsec-phase1-interface.txt", "show-full-configuration-vpn-ipsec-phase2-interface.txt"
POLICY = "show-full-configuration-vpn-ipsec-phase1.txt"
SSH, GLOBAL = "show-full-configuration-system-ssh-config.txt", "show-full-configuration-system-global.txt"
SSL = "show-full-configuration-vpn-ssl-settings.txt"
OLD_KEX = "set ssh-kex-algo diffie-hellman-group14-sha256 curve25519-sha256@libssh.org"
NEW_KEX = OLD_KEX + " mlkem768x25519-sha256"


def phase1(**tunnels):
    """The full phase 1 section. tunnels: {name: its addke1 value}."""
    body = "".join(f'    edit "{n}"\n        set ike-version 2\n        set dhgrp 20\n        set addke1 {kem}\n'
                   f"        set psksecret ENC <hidden>\n    next\n" for n, kem in tunnels.items())
    return f"config vpn ipsec phase1-interface\n{body}end\n"


def tunnels(**kems):
    """Both full tables for tunnels that use the same key exchange in phase 1 and phase 2."""
    two = "".join(f'    edit "{n}-p2"\n        set phase1name "{n}"\n        set pfs enable\n        set addke1 {kem}\n    next\n'
                  for n, kem in kems.items())
    return {P1: phase1(**kems), P2: f"config vpn ipsec phase2-interface\n{two}end\n"}


def saved(kex=NEW_KEX, **change):
    files = {
        "get-system-status.txt": "Version: FortiGate-VM64 v8.0.1,build0245,251117 (GA.F)\nHostname: fw-01\n",
        "show.txt": "config system global\n    set hostname \"fw-01\"\nend\nconfig system interface\n    edit \"port1\"\n"
                    "        set allowaccess ping https ssh\n    next\nend\n",
        SSH: f"config system ssh-config\n    {kex}\n    set ssh-mac-algo hmac-sha2-256\nend\n",
        GLOBAL: "config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend\n",
        P1: phase1(), P2: phase1().replace("phase1", "phase2"),
        POLICY: "config vpn ipsec phase1\nend\n",
        SSL: "config vpn ssl settings\n    set status disable\nend\n"}
    files.update(change)
    return files


@pytest.fixture
def network(tmp_path):
    def make(files):
        folder = tmp_path / "network-snapshots" / "hq" / FW
        folder.mkdir(parents=True)
        (folder.parents[1] / "inventory.yaml").write_text(
            f"devices:\n  - {{name: {FW}, site: hq, device_type: fortinet}}\n", encoding="utf-8")
        for name, text in files.items():
            (folder / name).write_text(text, encoding="utf-8")
        make.repo = folder.parents[1]
        return make.repo
    return make


@pytest.fixture
def audit(monkeypatch, capsys):
    monkeypatch.setitem(lab.PAGES, NOTES, "made-up-fortios-notes.html")
    lab.serve(monkeypatch)
    pair = {"device": FW, "first_release": "8.0.1", "sources": [
        lab.source("FortiOS 8.0.1 supports the following models.", NOTES),
        lab.source("FG-VM64, FG-VM64-AWS, FG-VM64-KVM, FG-VM64-XEN", NOTES)]}

    def run(repo, *findings, releases=(pair,), **kw):
        return lab.audit(monkeypatch, capsys, repo, *findings, releases=releases, **kw)
    return run


ADDED = {"ssh": ("SSH access to the FortiGate supports ML-KEM key exchange starting with FortiOS 8.0.0.", "8.0.0"),
         "vpn": ("IPsec VPN supports ML-KEM key exchange starting with FortiOS 7.6.1.", "7.6.1"),
         "web_admin": ("HTTPS access to the FortiGate supports ML-KEM key exchange starting with FortiOS 7.6.5.", "7.6.5")}


def found(use, post_quantum, *evidence, name=None, running="yes"):
    quote, release = ADDED.get(use, ADDED["ssh"])
    s = [lab.source(quote, NOTES)]
    return {"device": FW, "use": use, "name": name, "answer": "found", "post_quantum": post_quantum,
            "evidence": [{"file": f, "text": t} for f, t in evidence], "reasoning": "Read from the saved output.",
            "how": "Turn ML-KEM on.",
            "support": {"release": "8.0.1", "running": {"answer": running, "sources": s},
                        "first_release": {"answer": release, "sources": s},
                        "planned": {"answer": "nothing found", "pages_checked": [NOTES, lab.FORTI_NEWS]}}}


def vpn(post_quantum, one, two, name=None, **kw):
    """The answer for one VPN end: one and two are the lines for phase 1 and phase 2."""
    f = {**found("vpn", None, name=name, **kw), "first_exchange": {"post_quantum": post_quantum, "evidence": [
        {"file": P1, "text": t} for t in one]}, "data_tunnel": {"post_quantum": post_quantum, "evidence": [
            {"file": P2, "text": t} for t in two]}}
    del f["post_quantum"]
    return {**f, "how": "Set addke1 ml-kem-768 in phase 1 and phase 2."} if post_quantum == "not configured" else f


def end_of(got, tunnel="branch"):
    """This end's own answer. The far end is unknown here, so the VPN itself is only unconfirmed when this end has ML-KEM:
    without it at one end, no session can have it."""
    row, = [f for f in got["findings"] if f["use"] == "vpn" and f["vpn"]["ends"][0]["tunnel"] == tunnel]
    own = row["vpn"]["ends"][0]
    assert row["status"] == (own["status"] if own["status"] in ("Supported, not configured", "Not supported here") else "Unconfirmed")
    return own


def off(use, **proof):
    return {"device": FW, "use": use, "answer": "not in use", "reasoning": "Nothing turns it on.", **proof}


def status(got, use, name=None):
    return next(f["status"] for f in got["findings"] if (f["use"], f["name"]) == (use, name))


# ---------- what a FortiGate answers for ----------
def test_a_fortigate_answers_for_every_use_from_its_own_notes(network, monkeypatch, capsys):
    repo = network(saved())
    _, got, _ = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "pqc")
    d, = got["devices"]
    assert (d["platform"], d["model"], d["release"]) == ("fortinet", "FortiGate-VM64", "8.0.1")
    uses = [a["use"] for a in d["answer_for"]]
    assert set(uses) >= {"vpn", "ssh", "web_admin", "macsec", "wifi_login", "wired_login", "snmpv3", "routing_auth",
                         "ntp_auth", "server_connections", "tls_inspection", "control_connections", "certificates"}
    assert got["uses_not_covered"]["FortiGate (FortiOS)"] == [] and got["not_covered"] == []
    look = {x["command"]: x["saved"] for a in d["answer_for"] if a["use"] == "vpn" for x in a["look_in"]}
    assert look["show full-configuration vpn ipsec phase1-interface"] is True
    notes = Path(got["platforms"]["fortinet"]["notes"])
    assert notes.name == "fortigate.md" and notes.is_file()


# ---------- what the snapshot saves for it ----------
def _files(value):
    """Every saved file that a value of the platform file names, itself or by the show or get command that makes it."""
    if isinstance(value, dict):
        return set().union(*[_files(v) for v in value.values()], *[_files(k) for k in value.get("proves_on") or {}])
    if isinstance(value, list):
        return set().union(*map(_files, value))
    text = str(value)
    if re.fullmatch(r"[a-z0-9-]+\.txt", text):
        return {text}
    return {slug(text.split("|")[0].strip())} if re.match(r"(show|get)( |$)", text) else set()


def test_the_snapshot_saves_every_section_the_audit_reads():
    skills = lab.readiness.catalog.SKILL.parent
    audit_reads = yaml.safe_load((skills / "network-pqc-readiness/platforms/fortinet.yaml").read_text(encoding="utf-8"))
    snapshot = yaml.safe_load((skills / "network-snapshot/platforms/fortinet.yaml").read_text(encoding="utf-8"))
    reads = _files(audit_reads) | {slug(f"show full-configuration {t}") for t in tlsinspection.TABLES}
    assert {"show.txt", "get-system-ntp.txt", P1, "show-full-configuration-vpn-ssl-web-portal.txt",
            "show-full-configuration-firewall-proxy-policy.txt"} <= reads      # each way a file is named is followed
    assert reads - {slug(c["cmd"]) for c in snapshot["commands"]} == set()


# One use per kind of proof. files: what the snapshot did save. gone: the section this model or account does not have.
ROUTERS = {f"show-full-configuration-router-{r}.txt": f"config router {r}\nend\n" for r in ("ospf", "ospf6", "bgp", "rip", "isis")}
SERVERS = {f"show-full-configuration-{slug(t)}": f"config {t}\nend\n" for t in (
    "log syslogd setting", "log fortianalyzer setting", "user radius", "user ldap", "user tacacs+")}
WIRED = {f"show-full-configuration-{slug(t)}": f"config {t}\nend\n" for t in (
    "system interface", "switch-controller security-policy 802-1X")}


@pytest.mark.parametrize("use, files", [("routing_auth", ROUTERS), ("server_connections", SERVERS), ("wired_login", WIRED)])
def test_a_use_is_off_only_when_every_section_that_can_hold_it_is_saved(network, audit, use, files):
    first, *_, gone = files
    nowhere = off(use, absent=[{"file": first, "text": "made-up words"}])
    code, got = audit(network(saved(**files)), nowhere)
    assert code == 0 and status(got, use) is None, got
    (network.repo / "hq" / FW / gone).unlink()
    code, got = audit(network.repo, nowhere)
    assert code == 1 and f"{gone} is not saved for this device" in lab.reasons(got, FW, use)


def test_the_built_in_policy_for_switch_ports_is_no_wired_login(network, audit):
    """The proof references/fortigate.md asks for."""
    nics, policies = WIRED
    built_in = ('config switch-controller security-policy 802-1X\n    edit "802-1X-policy-default"\n        set security-mode 802.1X\n'
                "    next\nend\n")
    code, got = audit(network(saved(**{**WIRED, policies: built_in})),
                      off("wired_login", absent=[{"file": nics, "text": "set security-mode 802.1X"}]))
    assert code == 0 and status(got, "wired_login") is None, got


@pytest.mark.parametrize("use, command", [
    ("macsec", "wireless-controller wtp-profile"), ("wifi_login", "wireless-controller vap"),
    ("snmpv3", "system snmp user"), ("ntp_auth", "system ntp")])
def test_a_section_the_model_lacks_never_shows_that_its_use_is_off(network, audit, use, command):
    file = slug(f"show full-configuration {command}")
    code, got = audit(network(saved()), off(use, absent=[{"file": file, "text": "edit"}]))
    assert code == 1 and f"{file} is not saved for this device" in lab.reasons(got, FW, use)


# ---------- defaults that show leaves out ----------
@pytest.mark.parametrize("use", ["vpn", "ssh", "web_admin", "snmpv3", "certificates"])
def test_a_setting_missing_from_show_is_never_read_as_off(network, audit, use):
    code, got = audit(network(saved()), off(use, absent=[{"file": "show.txt", "text": "phase1-interface"}]))
    assert code == 1 and "a missing line there never means off" in lab.reasons(got, FW, use)


def test_a_line_that_sets_nothing_does_not_turn_a_use_off(network, audit):
    repo = network(saved())
    code, got = audit(repo, off("vpn", evidence=[{"file": "show.txt", "text": "config system global"}]))
    assert code == 1 and "is not a setting" in lab.reasons(got, FW, "vpn")


def test_a_full_section_proves_that_a_use_is_off(network, audit):
    code, got = audit(network(saved()), off("vpn", absent=[{"file": P1, "text": "edit"}],
                                            evidence=[{"file": SSL, "text": "set status disable"}]))
    assert code == 0 and status(got, "vpn") is None


@pytest.mark.parametrize("text", ["(no output)\n", "", None])
def test_a_full_section_that_came_back_empty_or_was_never_saved_proves_nothing(network, audit, text):
    files = saved(**{P1: text})
    if text is None:
        del files[P1]
    code, got = audit(network(files), off("vpn", absent=[{"file": P1, "text": "edit"}]))
    assert code == 1 and "is not saved for this device" in lab.reasons(got, FW, "vpn")


def test_a_hidden_default_is_never_read_as_not_configured(network, audit):
    repo = network(saved())
    code, got = audit(repo, found("ssh", "not configured", ("show.txt", "set allowaccess ping https ssh")))
    why = lab.reasons(got, FW, "ssh")
    assert code == 1 and "show.txt leaves out every setting at its default" in why and SSH in why
    assert "mlkem768x25519-sha256" in why                       # the full file holds the real answer


def test_a_value_read_from_the_full_output_is_proof(network, audit):
    code, got = audit(network(saved()), found("ssh", "configured", (SSH, NEW_KEX)))
    assert code == 0 and status(got, "ssh") == "Configured, not confirmed"


def test_ml_kem_left_off_the_ssh_list_is_not_configured(network, audit):
    code, got = audit(network(saved(kex=OLD_KEX)), found("ssh", "not configured", (SSH, OLD_KEX)))
    assert code == 0 and status(got, "ssh") == "Supported, not configured"


def test_a_setting_that_show_does_print_is_proof_without_the_full_output(network, audit):
    files = saved()
    del files[SSH], files[GLOBAL]
    files["show.txt"] += f"config system ssh-config\n    {OLD_KEX}\nend\n"
    code, got = audit(network(files), found("ssh", "not configured", ("show.txt", OLD_KEX)))
    assert code == 0 and status(got, "ssh") == "Supported, not configured"


def test_an_ml_kem_line_beside_the_quoted_one_cannot_be_left_out(network, audit):
    code, got = audit(network(saved()), found("ssh", "not configured", (SSH, "set ssh-mac-algo hmac-sha2-256")))
    assert code == 1 and "the answer leaves it out" in lab.reasons(got, FW, "ssh")


# ---------- which groups count ----------
@pytest.mark.parametrize("kem", ["ml-kem-768", "36", "1081 37", "kyber768 ml-kem-1024"])
def test_a_standardized_ml_kem_group_counts(network, audit, kem):
    repo, line = network(saved(**tunnels(branch=kem))), f"set addke1 {kem}"
    code, got = audit(repo, vpn("configured", ['edit "branch"', line], [line], name="branch"))
    assert code == 0 and end_of(got)["status"] == "Configured, not confirmed"


@pytest.mark.parametrize("kem, method", [("kyber768", "Kyber"), ("1080", "Kyber"), ("1082 1081", "Kyber"),
                                         ("frodo-l3", "FrodoKEM"), ("1083", "FrodoKEM"), ("bike-l5", "BIKE"),
                                         ("1090", "BIKE"), ("hqc256", "HQC"), ("1094", "HQC")])
@pytest.mark.parametrize("answer", ["configured", "in use"])
def test_kyber_and_other_older_methods_do_not_count(network, audit, kem, method, answer):
    repo = network(saved(**tunnels(branch=kem)))
    line = f"set addke1 {kem}"
    code, got = audit(repo, vpn(answer, [line], [line]))
    why = lab.reasons(got, FW, "vpn")
    assert code == 1 and "only standardized ML-KEM groups count" in why and f"name only {method}" in why


def test_a_kyber_tunnel_is_reported_as_not_configured(network, audit):
    repo = network(saved(**tunnels(branch="kyber768")))
    code, got = audit(repo, vpn("not configured", ["set addke1 kyber768"], ["set addke1 kyber768"]))
    assert code == 0 and end_of(got)["status"] == "Supported, not configured"


def test_a_tunnel_with_no_key_exchange_line_quoted_is_not_configured_post_quantum(network, audit):
    repo = network(saved(**tunnels(branch="none")))
    code, got = audit(repo, vpn("configured", ["set dhgrp 20"], ["set addke1 none"]))
    assert code == 1 and "names no ML-KEM group" in lab.reasons(got, FW, "vpn")


def test_each_tunnel_is_judged_on_its_own_lines(network, audit):
    repo = network(saved(**tunnels(hq="ml-kem-768", branch="none")))
    kem = "set addke1 ml-kem-768"
    hq = vpn("configured", ['edit "hq"', kem], [kem], name="hq")
    branch = vpn("not configured", ['edit "branch"', "set dhgrp 20"], ['edit "branch-p2"', "set addke1 none"], name="branch")
    code, got = audit(repo, hq, branch)
    assert code == 0 and end_of(got)["status"] == "Supported, not configured"
    lines = {t: [e["line"] for e in end_of(got, t)["phases"]["first_exchange"]["evidence"]] for t in ("hq", "branch")}
    assert lines == {"hq": [2, 5], "branch": [8, 10]}           # the same line in two tunnels: the one asked about
    code, got = audit(repo, {**hq, "first_exchange": branch["first_exchange"]}, branch)
    assert code == 1 and "ml-kem-768" in lab.reasons(got, FW, "vpn")


# ---------- web admin and servers: nothing saved names the group ----------
def test_web_admin_that_may_be_post_quantum_by_itself_stays_unconfirmed(network, audit):
    repo = network(saved())
    tls = (GLOBAL, "set admin-https-ssl-versions tlsv1-2 tlsv1-3")
    code, got = audit(repo, found("web_admin", "not configured", tls))
    assert code == 1 and "no setting for the key exchange of admin HTTPS" in lab.reasons(got, FW, "web_admin")
    code, got = audit(repo, found("web_admin", "configured", tls))
    assert code == 1 and "answer unconfirmed" in lab.reasons(got, FW, "web_admin")
    code, got = audit(repo, found("web_admin", "not configured", tls, running="no"))
    assert code == 0 and status(got, "web_admin") == "Not supported here"


def test_a_server_connection_is_off_only_where_the_policy_line_says_so(network, audit):
    name = "show-full-configuration-user-ldap.txt"
    ldap = ('config user ldap\n    edit "a"\n        set secure ldaps\n        set pqc-policy disable\n    next\n'
            '    edit "b"\n        set secure ldaps\n        set pqc-policy enable\n    next\nend\n')
    repo = network(saved(**{name: ldap}))
    a = found("server_connections", "not configured", (name, 'edit "a"'), (name, "set pqc-policy disable"), name="a")
    b = found("server_connections", "not configured", (name, 'edit "b"'), (name, "set pqc-policy enable"), name="b")
    code, got = audit(repo, a)
    assert code == 0 and status(got, "server_connections", "a") == "Supported, not configured"
    code, got = audit(repo, a, b)
    assert code == 1 and "no saved line names the key exchange group" in lab.reasons(got, FW, "server_connections")


# ---------- model and release ----------
def test_a_fortigate_vm_is_checked_like_any_other_model(network, audit):
    repo = network(saved())
    ssh = found("ssh", "configured", (SSH, NEW_KEX))
    code, got = audit(repo, ssh)
    assert code == 0 and got["wrong_pairs"] == [] and got["virtual_images"] == []
    code, got = audit(repo, ssh, releases=())
    assert code == 1 and "no answer" in lab.reasons(got, FW, "model and release")


def test_a_fortigate_older_than_its_models_first_release_is_reported(network, audit):
    status_text = "Version: FortiGate-9999 v8.0.1,build0245,251117 (GA.F)\n"
    repo = network(saved(**{"get-system-status.txt": status_text}))
    rel = {"device": FW, "first_release": "8.0.2",
           "sources": [lab.source("The FG-9999 is supported starting with FortiOS 8.0.2.", NOTES)]}
    code, got = audit(repo, releases=[rel])
    assert code == 0 and got["wrong_pairs"][0]["model"] == "FortiGate-9999"


def test_a_secret_in_an_older_fortigate_snapshot_never_reaches_the_report(network, audit):
    line = 'set psksecret-remote "Planted99 with words"'
    repo = network(saved(**{**tunnels(a="none"), P1: (
        f'config vpn ipsec phase1-interface\n    edit "a"\n        {line}\n    next\nend\n')}))
    code, got = audit(repo, vpn("not configured", [line], ["set addke1 none"]))
    assert code == 0
    text = json.dumps(got) + lab.report_text(got)
    assert "Planted99" not in text and "with words" not in text


# ---------- output left over from an earlier snapshot ----------
def _refused(repo, *commands):
    (repo / ".snapshot").mkdir(exist_ok=True)
    (repo / ".snapshot" / "last-report.json").write_text(json.dumps(
        {"taken": "2026-12-23 08:00:00", "devices_ok": [FW], "unsupported_commands": {FW: list(commands)}}), encoding="utf-8")


def test_a_file_the_device_refused_last_time_is_no_longer_saved_output(network, audit, monkeypatch, capsys):
    """After an upgrade drops a section, network-snapshot leaves the old file in place."""
    repo = network(saved())
    proof = {"absent": [{"file": P1, "text": "edit"}], "evidence": [{"file": SSL, "text": "set status disable"}]}
    assert audit(repo, off("vpn", **proof))[0] == 0
    _refused(repo, "show full-configuration vpn ssl settings")
    _, got, _ = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "pqc")
    look = {x["file"]: x["saved"] for a in got["devices"][0]["answer_for"] if a["use"] == "vpn" for x in a["look_in"]}
    assert look[SSL] is False and look[P1] is True
    code, got = audit(repo, off("vpn", **proof))
    assert code == 1 and SSL in lab.reasons(got, FW, "vpn")


# ---------- a Wi-Fi network that is in the config and on no access point (lab run on FortiOS 8.0.1, 2026-12-26) ----------
VAP, PROFILES = slug("show full-configuration wireless-controller vap"), slug("show full-configuration wireless-controller wtp-profile")
MESH = 'config wireless-controller vap\n    edit "default-mesh"\n        set mesh-backhaul enable\n        set security wpa3-sae\n    next\nend\n'
NO_PROFILE = "config wireless-controller wtp-profile\nend\n"
ONE_PROFILE = 'config wireless-controller wtp-profile\n    edit "FAP231F-default"\n        set ap-country US\n    next\nend\n'


def wifi(network, audit, vap, profiles, **proof):
    files = {**saved(), VAP: vap, **({PROFILES: profiles} if profiles else {})}
    code, got = audit(network(files), off("wifi_login", **proof))
    return code, got


def test_a_wifi_network_no_access_point_can_send_out_is_not_in_use(network, audit):
    code, got = wifi(network, audit, MESH, NO_PROFILE, absent=[{"file": PROFILES, "text": "edit"}])
    assert code == 0 and status(got, "wifi_login") is None, got


@pytest.mark.parametrize("profiles", [ONE_PROFILE, None, "(no output)\n", NO_PROFILE.removesuffix("end\n")])
@pytest.mark.parametrize("proof", [
    {"evidence": [{"file": VAP, "text": "set mesh-backhaul enable"}]}, {"absent": [{"file": VAP, "text": "made-up words"}]}])
def test_a_wifi_network_that_may_be_on_air_is_never_not_in_use(network, audit, profiles, proof):
    code, got = wifi(network, audit, MESH, profiles, **proof)
    assert code == 1 and "default-mesh, and nothing saved shows that it is unused" in lab.reasons(got, FW, "wifi_login")


def test_the_line_that_names_an_entry_never_shows_that_it_is_off(network, audit):
    code, got = wifi(network, audit, MESH, NO_PROFILE, evidence=[{"file": VAP, "text": 'edit "default-mesh"'}])
    assert code == 1 and "is not a setting" in lab.reasons(got, FW, "wifi_login")


def test_the_missing_output_item_never_promises_commands_nobody_asked_for(network, audit):
    """Two uses that only a person can settle: the item says where the list is, not that the audit can collect it."""
    def ask(use, how):
        return {"device": FW, "use": use, "answer": "unconfirmed", "reasoning": "Nothing saved shows it.", "settled_by": how}
    _, got = audit(network(saved()), ask("web_admin", "A packet capture of a login."), ask("snmpv3", "A look at the managers."))
    item, = [i for i in got["top_five"] + got["after_those"] if i["what"].startswith("Collect missing output")]
    assert "is under Not settled yet" in item["next_step"] and "is yours to do" in item["next_step"]
