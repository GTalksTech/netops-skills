# Tests for every use of encryption on Cisco IOS XE (issue #110): an answer for each, the short lines,
# certificates decoded by the script, VPNs listed. Seam: the skill's own command (pqc_lab.command).
# Offline, pinned clock. fixtures/made-up is a device written by hand; its certificates were generated
# for it, and the types, sizes and dates expected here were read from them with openssl.
import base64
from pathlib import Path

import pytest

import pqc_lab as lab
from pqc_lab import BLOG, HW, LAB, NOTES, ONLY_26_1, SSH_PAGE, source

MADE_UP = lab.FX / "made-up"
CFG, SSH = "show-running-config-view-full.txt", "show-ip-ssh.txt"
USES = {"vpn", "ssh", "web_admin", "macsec", "wifi_login", "wired_login", "snmpv3", "routing_auth", "ntp_auth",
        "server_connections", "tls_inspection", "control_connections", "certificates"}
REL = [{"device": HW, "first_release": "nothing found", "pages_checked": [NOTES]}]
NOTHING = {"answer": "nothing found", "pages_checked": [BLOG]}
CONFIG = (MADE_UP / CFG).read_text(encoding="utf-8")


@pytest.fixture
def audit(monkeypatch, capsys):
    lab.serve(monkeypatch)
    return lambda repo, *f, **kw: lab.audit(monkeypatch, capsys, repo, *f, **kw)


@pytest.fixture
def first_pass(monkeypatch, capsys):
    def go(repo):
        code, got, err = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "pqc")
        assert code == 0, err
        return got
    return go


def made_up(tmp_path, config=CONFIG, **extra):
    files = {**lab.hardware("17.12.1"), CFG: config, SSH: (MADE_UP / SSH).read_text(encoding="utf-8"), **extra}
    return lab.network(tmp_path, {HW: files}, only=())


def found(use, line, post_quantum="not configured", file=CFG, device=HW, **fields):
    f = {"device": device, "use": use, "answer": "found", "post_quantum": post_quantum,
         "evidence": [{"file": file, "text": line}], "reasoning": f"This line shows {use}.",
         "how": "Turn ML-KEM on.", **fields}
    if post_quantum != "not needed":
        f.setdefault("support", lab.support("17.12.1", running=NOTHING, first_release=NOTHING, planned=NOTHING))
    return f


def vpn(peer, post_quantum="not configured", **fields):
    """The answer for one of the made-up device's two VPNs."""
    f = found("vpn", f"tunnel destination {peer}", name=f"Tunnel{10 if peer.endswith('.5') else 20} to {peer}", **fields)
    del f["post_quantum"]
    return {**f, "first_exchange": {"post_quantum": post_quantum, "evidence": [{"file": CFG, "text": "group 21"}]},
            "data_tunnel": {"post_quantum": post_quantum, "evidence": [{"file": CFG, "text": "set ikev2-profile BRANCH"}]},
            **({"how": "Set ML-KEM in the IKEv2 proposal."} if post_quantum == "not configured" else {})}


def fine(use, line, **fields):
    return found(use, line, "not needed", **fields)


def off(use, *words, device=LAB):
    return {"device": device, "use": use, "answer": "not in use", "reasoning": "None of the search words is there.",
            "absent": [{"file": CFG, "text": w} for w in words]}


def page_of(got):
    return Path(got["report"]["html"]).read_text(encoding="utf-8")


# ---------- an answer for every use ----------
def test_every_use_is_asked_for_and_a_missing_one_is_named(tmp_path, audit, first_pass):
    repo = lab.network(tmp_path)
    got = first_pass(repo)
    assert {a["use"] for a in got["devices"][0]["answer_for"]} == set(got["uses"]) == USES
    assert got["uses_not_covered"] == {"Cisco IOS XE": []}
    code, got = audit(repo, leave_out=[(LAB, u) for u in USES])
    assert code == 1 and {r["use"] for r in got["rejected"]} == USES
    assert all("no answer" in r["reason"] for r in got["rejected"])


def test_the_lab_router_can_be_answered_in_full_from_its_saved_output(tmp_path, audit):
    repo = lab.network(tmp_path)
    key = "IOS Keys in SECSH format(ssh-rsa, base64 encoded): SSH"
    code, got = audit(
        repo, lab.ssh(),
        off("vpn", "crypto map", "crypto ikev2", "crypto isakmp", "crypto ipsec", "crypto gdoi", "crypto ssl",
            "tunnel protection"),
        {"device": LAB, "use": "web_admin", "answer": "not in use", "reasoning": "HTTPS is turned off.",
         "evidence": [{"file": CFG, "text": "no ip http secure-server"}]},
        off("macsec", "macsec", "mka policy", "sap pmk"), off("wifi_login", "wlan", "wireless", "dot11"),
        off("wired_login", "dot1x", "mab", "access-session", "authentication port-control"),
        off("snmpv3", "snmp-server group", "snmp-server user"),
        off("routing_auth", "message-digest", "authentication mode", "authentication key-chain", "ospf authentication",
            "isis authentication"),
        off("ntp_auth", "ntp authentication-key"),
        off("server_connections", "radius server", "radius-server", "tacacs server", "tacacs-server", "ldap server",
            "transport tls"),
        off("tls_inspection", "sslproxy", "tls-decryption"),
        off("control_connections", "tunnel mode sdwan", "vbond", "grpc-tls", "tls-native", "gnxi secure-server",
            "gnmi-yang secure-server", "crypto tls-tunnel", "service meraki"),
        found("certificates", key, file=SSH, device=LAB,
              support=lab.support(running=NOTHING, first_release=NOTHING, planned=NOTHING)))
    assert code == 0, got
    assert {f["use"]: f["answer"] for f in got["findings"]} == {
        **dict.fromkeys(USES, "not in use"), "ssh": "found", "certificates": "found"}
    page = page_of(got)
    # what runs in clear text or without a key is never listed with what is not set up
    bare, fine = page.split("Running without protection today</h2>")[1].split("Nothing to change here</h2>")
    assert [r["name"] for r in got["unprotected"]] == ["SNMP", "Routing protocols", "NTP", "Syslog"]
    assert all(f"{n}</strong> on {LAB}: " in bare for n in ("SNMP", "Routing protocols", "NTP", "Syslog"))
    assert f"{LAB}:</strong> IPsec and SSL VPN, Web admin, MACsec, Wi-Fi logins, Wired logins (802.1X), TLS inspection, Control connections (SD-WAN, central management)." in fine
    assert "SNMP" not in fine.split("<h2>")[0]
    named = {r["Use of encryption"]: r["Status"] for r in lab.sheet(got)}       # SNMPv3 is the protected version, so not that name
    assert named["SNMP"] == named["Syslog"] == "Runs without protection" and "SNMPv3" not in named
    assert named["MACsec"] == "Not configured"
    assert "outside your inventory, apart from the far end of the tunnel above." in page and "no plan for number 1" in page
    assert ("numbered by year" in page) == ("release 26." in page)
    assert "<td>SNMPv3</td>" not in page                # one line, not a row for each


# ---------- no change needed ----------
FINE = [("macsec", "mka pre-shared-key key-chain LINK-KEYS"), ("snmpv3", "snmp-server group OPS v3 priv"),
        ("ntp_auth", "ntp authentication-key 1 hmac-sha2-256 <hidden> 7"), ("server_connections", "key 7 <hidden>"),
        ("wired_login", "mab"), ("routing_auth", "ip ospf message-digest-key 1 md5 7 <hidden>")]


def test_uses_that_do_not_have_to_change_share_one_short_line(tmp_path, audit):
    code, got = audit(made_up(tmp_path), *[fine(u, line) for u, line in FINE], releases=REL)
    assert code == 0, got
    status = {f["use"]: f["status"] for f in got["findings"]}
    assert all(status[u] == "No change needed" for u, _ in FINE)
    page = page_of(got)
    line = page.split("<p class=line><strong>In use, and no change needed:</strong> ")[1].split("</p>")[0].strip()
    assert line.startswith(f"MACsec ({HW}), Wired logins (802.1X) ({HW}), SNMPv3 ({HW}), Routing authentication ({HW}), "
                    f"NTP authentication ({HW}), Connections to log and login servers ({HW}). They use keys")
    assert page.count("no change needed") == 1 and "<td>SNMPv3" not in page
    row, = [r for r in lab.sheet(got) if r["Use of encryption"] == "SNMPv3"]            # its proof is in the workbook
    assert "snmp-server group OPS v3 priv" in row["Proof"] and row["What to do next"] == "Nothing to do."
    # the verdict still counts what is open
    assert got["verdict"].startswith("Not proven ready yet, and nothing checked is known to need a change. ")


def test_one_use_can_need_a_change_in_one_place_and_none_in_another(tmp_path, audit):
    """RADIUS with a shared secret beside RADIUS over TLS, on the same device."""
    code, got = audit(made_up(tmp_path), fine("server_connections", "key 7 <hidden>", name="ISE-1"),
                      found("server_connections", "tls port 2083", name="ISE-2"), releases=REL)
    assert code == 0, got
    page = page_of(got)
    assert f"In use, and no change needed:</strong> Connections to log and login servers ({HW} ISE-1)." in page
    assert f"Connections to log and login servers on {HW}: ISE-2" in page


def test_many_devices_do_not_make_the_line_long(tmp_path, audit):
    names = [f"sw-{n}" for n in range(1, 6)]
    config = "hostname x\nsnmp-server group OPS v3 priv\n"
    repo = lab.network(tmp_path, {n: {**lab.hardware("17.12.1"), CFG: config} for n in names}, only=())
    code, got = audit(repo, *[fine("snmpv3", "snmp-server group OPS v3 priv", device=n) for n in names],
                      releases=[{**REL[0], "device": n} for n in names])
    assert code == 0 and "<strong>In use, and no change needed:</strong> SNMPv3 (in 5 places). " in page_of(got)


@pytest.mark.parametrize("use, line", [
    ("vpn", "tunnel protection ipsec profile BRANCH"), ("ssh", "ip ssh version 2"),
    ("web_admin", "ip http secure-server"), ("certificates", "crypto pki certificate chain LAB-CA")])
def test_a_use_built_on_public_keys_can_never_be_called_no_change_needed(tmp_path, audit, use, line):
    answer = vpn("203.0.113.5", "not needed") if use == "vpn" else fine(use, line)
    code, got = audit(made_up(tmp_path), answer, releases=REL)
    assert code == 1 and "has to change" in lab.reasons(got, HW, use)


# ---------- support, one use at a time ----------
def test_ssh_web_admin_and_vpn_support_are_answered_separately(tmp_path, audit):
    no = {"answer": "no", "sources": [source(ONLY_26_1, SSH_PAGE)]}
    yes = {"answer": "yes", "sources": [source("PQC is not enabled by default and must be explicitly enabled.", SSH_PAGE)]}

    def answers(web_support):
        def sup(running):
            return lab.support("17.12.1", running=running, first_release=NOTHING, planned=NOTHING)
        return [found("ssh", "ip ssh version 2", support=sup(yes)),
                vpn("203.0.113.5", support=sup(no), stopgap=sup(NOTHING)),
                vpn("203.0.113.9", support=sup(no), stopgap=sup(NOTHING)),
                found("web_admin", "ip http secure-server", support=web_support and sup(NOTHING))]
    code, got = audit(made_up(tmp_path), *answers(True), releases=REL)
    assert code == 0, got
    status = {f["use"]: f["vpn"]["ends"][0]["status"] if f["use"] == "vpn" else f["status"] for f in got["findings"]}
    assert (status["ssh"], status["vpn"], status["web_admin"]) == (
        "Supported, not configured", "Not supported here", "Unconfirmed")
    # one use with no support answer of its own is not covered by the other two
    code, got = audit(tmp_path / "network-snapshots", *answers(None), releases=REL)
    assert code == 1 and [(r["use"], r["reason"]) for r in got["rejected"]] == [
        ("web_admin", "no support answer (support)")]


# ---------- VPNs are listed ----------
def test_each_vpn_is_listed_with_its_far_end_that_no_inventory_device_has(tmp_path, audit):
    code, got = audit(made_up(tmp_path), vpn("203.0.113.5"), vpn("203.0.113.9"), releases=REL)
    assert code == 0, got
    assert [f["name"] for f in got["findings"] if f["use"] == "vpn"] == ["Tunnel10 to 203.0.113.5",
                                                                         "Tunnel20 to 203.0.113.9"]
    page = page_of(got)
    assert f"2 VPNs, from {HW} to 203.0.113.5 and 203.0.113.9" in page and "203.0.113.9, is no address of an inventory device" in page


def test_a_config_that_was_cut_short_never_shows_that_a_use_is_off(tmp_path, audit):
    repo, answer = lab.network(tmp_path, only=(LAB,)), off("ntp_auth", "ntp authentication-key")
    code, got = audit(repo, answer)
    assert code == 0 and [f["answer"] for f in got["findings"] if f["use"] == "ntp_auth"] == ["not in use"]
    (repo / "hq" / LAB / CFG).write_text("hostname x\ninterface Gig", encoding="utf-8")
    code, got = audit(repo, answer)
    assert code == 1
    assert [r["use"] for r in got["rejected"] if "cut short" in r["reason"]] == ["ntp_auth"]


def test_a_wpa2_passphrase_that_can_stay_is_no_reason_to_leave_wpa3(tmp_path, audit, first_pass):
    """'It does not have to change' read alone sounds like a reason to go back to WPA2."""
    config = CONFIG.replace("\nend\n", "\nwlan STAFF 1 STAFF\n security wpa akm psk\nend\n")
    repo = made_up(tmp_path, config)
    for_the_model = first_pass(repo)["uses"]["wifi_login"]["what"]
    code, got = audit(repo, fine("wifi_login", "security wpa akm psk"), releases=REL)
    assert code == 0, got
    f, = [f for f in got["findings"] if f["use"] == "wifi_login"]
    assert f["status"] == "No change needed" and f["when"] is None
    assert page_of(got).count("never go back from WPA3 to WPA2") == 1
    row, = [r for r in lab.sheet(got) if r["Use of encryption"] == "Wi-Fi logins"]
    for said in (f["next_step"], row["What to do next"], for_the_model):
        assert "long and random" in said and "never go back from WPA3 to WPA2" in said


# ---------- certificates ----------
def test_a_host_key_the_device_does_not_have_is_not_listed(tmp_path, first_pass):
    none = "SSH Enabled - version 2.0\nIOS Keys in SECSH format(ssh-ec, base64 encoded): NONE\n"
    got = first_pass(made_up(tmp_path, "hostname x\nend\n", **{SSH: none}))
    assert got["devices"][0]["certificates"] == []


def keys(got):
    return [(c["what"], c["name"], c["type"], c["size"], c["expires"]) for c in got["devices"][0]["certificates"]]


@lab.needs_excel
def test_certificates_and_host_keys_are_decoded_with_type_size_and_expiry(tmp_path, audit, first_pass):
    pytest.importorskip("cryptography")
    repo = made_up(tmp_path)
    got = first_pass(repo)
    assert keys(got) == [
        ("Self-signed certificate", "TP-self-signed-1010101", "RSA", 2048, "2030-01-01"),
        ("Device certificate", "LAB-CA", "RSA", 3072, "2026-06-01"),
        ("CA certificate", "LAB-CA", "ECDSA", 384, "2044-01-05"),
        ("SSH host key", "SSH-KEY", "RSA", 3072, None)]
    first = got["devices"][0]["certificates"][0]
    assert first["subject"] == "CN=IOS-Self-Signed-Certificate-1010101" and first["problem"] is None
    assert CONFIG.splitlines()[first["line"] - 1] == " certificate self-signed 01"
    code, got = audit(repo, releases=REL)
    assert code == 0 and len(got["certificates"]) == 4 and got["certificates"][0]["device"] == HW
    table = lab.sheet(got, "Certificates")
    assert (table[0]["Type"], table[0]["Size in bits"], table[0]["Expires"]) == ("RSA", 2048, "2030-01-01")
    # the pinned clock is 2026-12-23
    assert [r["Expires"] for r in table if r["Expired"]] == ["2026-06-01"]
    assert f"4 are listed in the Excel workbook, 1 expired (LAB-CA on {HW})" in page_of(got)


def broken(config):
    """The config with its self-signed certificate damaged one way, and the reason expected."""
    head = " certificate self-signed 01\n"
    before, rest = config.split(head)
    body, after = rest.split("  \tquit\n", 1)
    lines = body.splitlines(keepends=True)
    return {
        "lines missing": (before + head + "".join(lines[:5]) + "  \tquit\n" + after, "cut short"),
        "no end": (before + head + "".join(lines[:5]) + "!\n" + after, "cut short"),
        "half a byte": (before + head + body.rstrip()[:-1] + "\n  \tquit\n" + after, "cut short"),
        "not a certificate": (before + head + "  30030201 05\n  \tquit\n" + after, "not a certificate that can be read"),
        "empty": (before + head + "  \tquit\n" + after, "not a certificate that can be read"),
        "only a file name": (before + head.rstrip() + " nvram:IOS-Self-Sig#1.cer\n" + after, "does not hold it"),
        "end of the file": (before + head + "".join(lines[:5]), "cut short"),
    }


@pytest.mark.parametrize("damage", ["lines missing", "no end", "half a byte", "not a certificate", "empty",
                                    "only a file name", "end of the file"])
def test_a_certificate_that_cannot_be_decoded_says_why_and_stops_nothing(tmp_path, audit, damage):
    pytest.importorskip("cryptography")
    config, why = broken(CONFIG)[damage]
    code, got = audit(made_up(tmp_path, config), releases=REL)
    assert code == 0, got
    bad, *others = got["certificates"]
    assert why in bad["problem"] and (bad["type"], bad["size"], bad["expires"]) == (None, None, None)
    assert not any(c["problem"] for c in others)        # the ones after it are still read
    assert len(others) == (1 if damage == "end of the file" else 3)
    assert why in page_of(got)


def test_without_the_cryptography_package_the_audit_still_finishes(tmp_path, monkeypatch, audit):
    monkeypatch.setattr(lab.readiness.pqcdevices.pqccerts, "x509", None)
    code, got = audit(made_up(tmp_path), releases=REL)
    assert code == 0
    assert [c["problem"] is not None for c in got["certificates"]] == [True, True, True, False]
    assert "pip install cryptography" in got["certificates"][0]["problem"]
    assert got["certificates"][3]["size"] == 3072       # show ip ssh says the host key's size in words
    assert "pip install cryptography" in page_of(got)


def test_a_host_key_the_saved_output_does_not_hold_is_listed_with_no_size(tmp_path, first_pass):
    """The lab router's saved key was removed by hand."""
    first = first_pass(lab.network(tmp_path))["devices"][0]["certificates"][0]
    assert (first["what"], first["name"], first["type"], first["size"]) == ("SSH host key", "SSH", "RSA", None)
    assert "does not hold the whole key" in first["problem"]


def test_the_decoder_takes_pem_chains_and_post_quantum_keys():
    """The certificate module's own interface: later platforms save PEM, not Cisco's hex blocks."""
    pytest.importorskip("cryptography")
    pqccerts = lab.readiness.pqcdevices.pqccerts
    pem = (MADE_UP / "chain.pem").read_bytes()
    assert [(c["type"], c["size"], c["expires"]) for c in pqccerts.decode(pem)] == [
        ("RSA", 3072, "2026-06-01"), ("ECDSA", 384, "2044-01-05"), ("ML-DSA-65", None, "2036-01-01")]
    cut = pqccerts.decode(pem[:pem.index(b"-----END") - 101])
    assert len(cut) == 1 and "cut short" in cut[0]["problem"]
    assert "not a certificate" in pqccerts.decode(b"-----BEGIN CERTIFICATE-----\n<hidden>\n-----END CERTIFICATE-----")[0][
        "problem"]


@pytest.mark.parametrize("number, name", [
    (18, "ML-DSA-65"), (20, "SLH-DSA-SHA2-128s"), (25, "SLH-DSA-SHA2-256f"), (26, "SLH-DSA-SHAKE-128s"), (31, "SLH-DSA-SHAKE-256f"),
    (35, "SLH-DSA-SHA2-128s (pre-hash)"), (40, "SLH-DSA-SHA2-256f (pre-hash)"), (41, "SLH-DSA-SHAKE-128s (pre-hash)"),
    (46, "SLH-DSA-SHAKE-256f (pre-hash)"), (47, "unknown key type 2.16.840.1.101.3.4.3.47")])
def test_a_certificate_with_a_post_quantum_key_is_named_by_its_identifier(number, name):
    """The numbers are the ones on NIST's list, under 2.16.840.1.101.3.4.3. The certificate is the made-up ML-DSA-65 one
    with the last byte of its identifier changed: decoding reads the identifier and checks no signature."""
    pytest.importorskip("cryptography")
    pem = (MADE_UP / "chain.pem").read_text(encoding="ascii").split("-----BEGIN CERTIFICATE-----")[-1].split("-----END")[0]
    der, nist = base64.b64decode(pem), bytes.fromhex("6086480165030403")
    assert der.count(nist + bytes([18])) >= 2           # the key's, and the signature's twice
    row, = lab.readiness.pqcdevices.pqccerts.decode(der.replace(nist + bytes([18]), nist + bytes([number])))
    assert (row["type"], row["size"], row["expires"], row["problem"]) == (name, None, "2036-01-01", None)


# ---------- the notes ----------
def test_cisco_notes_cover_every_use_and_live_apart_from_the_shared_rules(tmp_path, first_pass):
    got = first_pass(lab.network(tmp_path))
    notes = Path(got["platforms"]["cisco_ios"]["notes"]).read_text(encoding="utf-8")
    assert all(f"\n## {u['title']}\n" in notes for u in got["uses"].values())
    shared = Path(got["findings_format"]).read_text(encoding="utf-8") + str(got["uses"])
    for word in ("crypto pki", "tunnel protection", "mka ", "wlan ", "IOS XE device"):
        assert word not in shared
