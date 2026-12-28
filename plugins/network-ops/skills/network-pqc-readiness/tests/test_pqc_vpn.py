# Tests for a VPN as one item with two ends (issue #112). Seam: the skill's own command (pqc_lab.command).
# Every config and status output below is HAND-WRITTEN, not read from a device: the Cisco lines follow
# Cisco's ML-KEM for IKEv2 page, the FortiGate lines Fortinet's CLI reference and its 8.0.0 new features
# page. Addresses are from the documentation ranges, and every secret is planted. Offline, clock pinned.
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

import pqc_lab as lab
import test_pqc_missing_commands as missing
from test_pqc_missing_commands import net  # noqa: F401  (its two routers and network-snapshot's real runner)

CFG = "show-running-config-view-full.txt"
IKE, IPSEC = "show-crypto-ikev2-sa-detail.txt", "show-crypto-ipsec-sa-detail.txt"
P1, P2 = "show-full-configuration-vpn-ipsec-phase1-interface.txt", "show-full-configuration-vpn-ipsec-phase2-interface.txt"
POLICY, SSL = "show-full-configuration-vpn-ipsec-phase1.txt", "show-full-configuration-vpn-ssl-settings.txt"
KEYS = ("PlantedPsk4711", "9f3c5a7e11d24b68a0c4e2f6b8d01357", "ca11ab1eca11ab1eca11ab1eca11ab1e")
PAGE = "https://docs.fortinet.com/example/made-up-fortios-notes.html"
HQ, BRANCH, THIRD, FW = "hq-rtr", "branch-rtr", "third-rtr", "fw-01"
A, B, C = "198.51.100.1", "203.0.113.5", "192.0.2.9"


# ---------- the saved output ----------
def cisco(name, own, tunnels, pq=True, pfs="set pfs", extra="", ppk=False, nic="GigabitEthernet1", loopback=None):
    """A router's config. tunnels: [(number, destination or None, inner address)]."""
    kem = " pqc mlkem768 mlkem1024\n" if pq is True else f" {pq}\n" if pq else ""
    ring = " ppk manual id P1 key hex " + KEYS[1] + " required\n" if ppk else ""
    source = nic
    text = (f"hostname {name}\ncrypto ikev2 proposal PROP\n encryption aes-cbc-256\n integrity sha512\n group 21\n{kem}"
            f"crypto ikev2 policy POL\n proposal PROP\ncrypto ikev2 keyring RING\n peer FAR\n  pre-shared-key {KEYS[0]}\n{ring}"
            f"crypto ikev2 profile IKEP\n match identity remote address 0.0.0.0\n identity local fqdn {name}.lab.example\n"
            f" keyring local RING\n{' keyring ppk RING' + chr(10) if ppk else ''}"
            f"crypto ipsec profile IPS\n{' ' + pfs + chr(10) if pfs else ''} set ikev2-profile IKEP\n")
    if loopback:
        source = "Loopback0"
        text += f"interface Loopback0\n ip address {loopback} 255.255.255.255\n"
    text += f"interface {nic}\n ip address {own} 255.255.255.0\n"
    for n, far, inner in tunnels:
        text += (f"interface Tunnel{n}\n ip address {inner} 255.255.255.252\n tunnel source {source}\n"
                 + (f" tunnel destination {far}\n" if far else "") + " tunnel protection ipsec profile IPS\n")
    return {CFG: text + extra, "show-version.txt": "Cisco IOS XE Software, Version 26.1.1\n"}


def forti(own, tunnels, one="ml-kem-768", two="ml-kem-768", nat="", extra=""):
    """A FortiGate. tunnels: {name: (gateway, inner address, inner far address)}."""
    first = "".join(f'    edit "{n}"\n        set interface "wan1"\n        set ike-version 2\n        set remote-gw {t[0]}\n'
                    f"        set dhgrp 20\n        set addke1 {one}\n        set ppk disable\n        set psksecret ENC {KEYS[0]}\n"
                    f"{extra}    next\n" for n, t in tunnels.items())
    second = "".join(f'    edit "{n}-p2"\n        set phase1name "{n}"\n        set pfs enable\n        set addke1 {two}\n'
                     f"    next\n" for n in tunnels)
    nics = "".join(f'    edit "{n}"\n        set ip {t[1]} 255.255.255.255\n        set remote-ip {t[2]} 255.255.255.252\n'
                   f'        set interface "wan1"\n    next\n' for n, t in tunnels.items())
    return {"get-system-status.txt": "Version: FortiGate-VM64 v8.0.1,build0245,251117 (GA.F)\n",
            "show.txt": f'config system interface\n    edit "wan1"\n        set ip {own} 255.255.255.0\n    next\n{nics}end\n{nat}',
            P1: f"config vpn ipsec phase1-interface\n{first}end\n", P2: f"config vpn ipsec phase2-interface\n{second}end\n",
            POLICY: "config vpn ipsec phase1\nend\n", SSL: "config vpn ssl settings\n    set status disable\nend\n"}


def ike_sa(local, remote, kem="ML-KEM-768"):
    pq = f"      PQC Key Exchange: {kem}\n" if kem else ""
    return ("IPv4 Crypto IKEv2  SA\n\nTunnel-id Local                 Remote                fvrf/ivrf            Status\n"
            f"1         {local}/500      {remote}/500      none/none            READY\n"
            f"      Encr: AES-CBC, keysize: 256, PRF: SHA512, Hash: SHA512, DH Grp:21, Auth sign: PSK, Auth verify: PSK\n{pq}"
            "      Life/Active Time: 86400/3982 sec\n      Local spi: FAFDAD2E944DFBB9       Remote spi: A28909CE0B7DC230\n")


def ipsec_sa(local, remote, kem="ML-KEM-768", tunnel="Tunnel10", pfs="Y"):
    pq = f", PQC Key Exchange: {kem}" if kem else ""
    return (f"interface: {tunnel}\n    Crypto map tag: {tunnel}-head-0, local addr {local}\n\n"
            f"     local crypto endpt.: {local}, remote crypto endpt.: {remote}\n     current outbound spi: 0xA5BA289B(2780440731)\n"
            f"     PFS (Y/N): {pfs}, DH group: group21{pq}\n")


@pytest.fixture
def make(tmp_path):
    """Write a snapshot repo. devices: {name: files}; a FortiGate is one with a 'get system status'."""
    def write(state=None, taken="2026-12-22T09:00:00", **devices):
        repo = tmp_path / "network-snapshots"
        rows = []
        for name, files in devices.items():
            name = name.replace("_", "-")
            kind = "fortinet" if "get-system-status.txt" in files else "checkpoint_gaia" if "show-version-all.txt" in files \
                else "cisco_ios"
            rows.append(f"  - {{name: {name}, site: hq, device_type: {kind}}}")
            (repo / "hq" / name).mkdir(parents=True)
            for fn, text in files.items():
                (repo / "hq" / name / fn).write_text(lab.whole(fn, text), encoding="utf-8")
        (repo / "inventory.yaml").write_text("devices:\n" + "\n".join(rows) + "\n", encoding="utf-8")
        for name, files in (state or {}).items():
            folder = repo / ".snapshot" / "state" / "hq" / name
            folder.mkdir(parents=True)
            if taken:
                (folder / "_taken.txt").write_text(taken + "\n", encoding="utf-8")
            for fn, text in files.items():
                (folder / fn).write_text(text, encoding="utf-8")
        return repo
    return write


@pytest.fixture
def audit(monkeypatch, capsys):
    monkeypatch.setitem(lab.PAGES, PAGE, "made-up-fortios-notes.html")
    lab.serve(monkeypatch)

    def run(repo, *findings, **kw):
        names = {f["device"] for f in findings if "device" in f} | {d.name for d in (repo / "hq").iterdir()}
        pairs = [{"device": n, "first_release": "nothing found", "pages_checked": [PAGE if n.startswith("fw") else lab.SSH_PAGE]}
                 for n in sorted(names)]
        return lab.audit(monkeypatch, capsys, repo, *findings, releases=kw.pop("releases", pairs), **kw)
    return run


@pytest.fixture
def first(monkeypatch, capsys):
    lab.serve(monkeypatch)

    def run(repo, *argv):
        code, got, err = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "network-pqc-readiness",
                                     *argv)
        assert code == 0, err
        return {d["name"]: d for d in got["devices"]}
    return run


# ---------- the answers ----------
def nothing(device):
    page = PAGE if device.startswith("fw") else lab.SSH_PAGE
    return {"answer": "nothing found", "pages_checked": [page]}


def sup(device, answer="yes"):
    quote = "IPsec VPN supports ML-KEM key exchange starting with FortiOS 7.6.1."
    fw = device.startswith("fw")
    said = {"answer": answer, "sources": [lab.source(quote, PAGE) if fw else lab.source(lab.ONLY_26_1, lab.SSH_PAGE)]}
    return {"release": "8.0.1" if fw else "26.1.1", "running": said, "first_release": nothing(device),
            "planned": {"answer": "nothing found", "pages_checked": [lab.FORTI_NEWS if fw else lab.BLOG]}}


def end(device, name, pq="configured", two=None, ike="pqc mlkem768 mlkem1024", ipsec="set pfs", files=(CFG, CFG), can="yes", **more):
    """One end's answer. ike and ipsec: the quoted line of each key exchange."""
    return {"device": device, "use": "vpn", "name": name, "answer": "found", "reasoning": "Read from the saved config.",
            "first_exchange": {"post_quantum": pq, "evidence": [{"file": files[0], "text": ike}]},
            "data_tunnel": {"post_quantum": two or pq, "evidence": [{"file": files[1], "text": ipsec}]},
            "support": sup(device, can), "settings_match": {"answer": "yes"},
            **({"how": "Set ML-KEM in both proposals."} if "not configured" in (pq, two) else {}), **more}


OFF = {"pq": "not configured", "ike": "group 21", "ipsec": "set ikev2-profile IKEP"}


def fw_end(name, one="ml-kem-768", two="ml-kem-768", pq=("configured", "configured"), **more):
    return end(FW, name, pq[0], pq[1], f"set addke1 {one}", f"set addke1 {two}", (P1, P2), **more)


def two_routers(**branch):
    return {"hq_rtr": cisco(HQ, A, [(10, B, "10.9.0.1")]),
            "branch_rtr": cisco(BRANCH, B, [(10, A, "10.9.0.2")], **branch)}


def vpns(got):
    assert got["status"] == "done", got
    return [f for f in got["findings"] if f["use"] == "vpn"]


def page_of(got):
    return Path(got["report"]["html"]).read_text(encoding="utf-8")


# ---------- which Cisco lines count, and which IKEv2 policy is this VPN's ----------
def phases(got, device=HQ):
    """{tunnel: (first exchange, data tunnel)} as the script read them from the saved config."""
    return {v["tunnel"]: tuple(v[p]["state"] for p in ("first_exchange", "data_tunnel")) for v in got[device]["vpns"]}


@pytest.mark.parametrize("pfs, pq, state", [
    ("set pfs group19 pqc mlkem1024", True, ("on", "on")),
    ("set pfs group19 pqc mlkem1024", False, ("off", "on")),        # its own ML-KEM, whatever the first exchange has
    ("set pfs group19", True, ("on", "off")),
    ("set pfs", True, ("on", "on")),
    ("set pfs", False, ("off", "off"))])
def test_a_data_tunnel_line_that_names_ml_kem_counts(make, first, pfs, pq, state):
    assert phases(first(make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=pq, pfs=pfs)))) == {"Tunnel10": state}


def test_a_data_tunnel_with_its_own_ml_kem_is_configured_by_that_line(make, audit):
    line = "set pfs group19 pqc mlkem1024"
    repo = make(**two_routers(pfs=line))
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", ipsec="set ikev2-profile IKEP"))
    assert code == 1 and line in lab.reasons(got, BRANCH, "vpn")
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", ipsec=line))
    assert [f["status"] for f in vpns(got)] == ["Configured, not confirmed"]


BY_VRF = ("match fvrf INET", "match fvrf WAN")
BY_ADDRESS = (f"match address local {A}", f"match address local {C}")


def two_policies(one, two, nics=("vrf forwarding INET", "vrf forwarding WAN"), tunnels=("tunnel vrf INET", "tunnel vrf WAN"),
                 addresses=(f"ip address {A} 255.255.255.0", f"ip address {C} 255.255.255.0"),
                 sources=("GigabitEthernet1", "GigabitEthernet2"), pq=(True, False)):
    """A router with Tunnel10 out of GigabitEthernet1 and Tunnel20 out of GigabitEthernet2, and two IKEv2 policies:
    WITH and WITHOUT name a proposal with and without ML-KEM. one, two: the match lines of each policy."""
    def block(header, *lines):
        return "\n ".join([header, *[ln for ln in lines if ln]]) + "\n"
    text = f"hostname {HQ}\n" + "".join(
        block(f"crypto ikev2 proposal {n}", "encryption aes-cbc-256", "group 21", "pqc mlkem768" if kem else "")
        for n, kem in zip(("P1", "P2"), pq))
    text += block("crypto ikev2 policy WITH", *one.split("; "), "proposal P1")
    text += block("crypto ikev2 policy WITHOUT", *two.split("; "), "proposal P2")
    text += block("crypto ikev2 profile IKEP", "match fvrf any", "match identity remote address 0.0.0.0")
    text += block("crypto ipsec profile IPS", "set pfs", "set ikev2-profile IKEP")
    for n in (0, 1):
        text += block(f"interface GigabitEthernet{n + 1}", nics[n], *addresses[n].split("; "))
    for n, far in ((0, B), (1, "203.0.113.77")):
        text += block(f"interface Tunnel{n + 1}0", f"ip address 10.9.{n}.1 255.255.255.252",
                      f"tunnel source {sources[n]}" if sources[n] else "", f"tunnel destination {far}", tunnels[n],
                      "tunnel protection ipsec profile IPS")
    return {CFG: text, "show-version.txt": "Cisco IOS XE Software, Version 26.1.1\n"}


GLOBAL = {"nics": ("", ""), "tunnels": ("", "")}
SPLIT = {"Tunnel10": ("on", "on"), "Tunnel20": ("off", "off")}
OPEN = ("unknown", "unknown")


@pytest.mark.parametrize("one, two, more", [
    (*BY_VRF, {}),
    (*BY_ADDRESS, GLOBAL),
    (*BY_ADDRESS, {**GLOBAL, "sources": (A, C)}),
    ("; ".join((BY_VRF[0], BY_ADDRESS[0])), "; ".join((BY_VRF[1], BY_ADDRESS[1])), {}),
    (f"match address local 192.0.2.200; {BY_ADDRESS[0]}", BY_ADDRESS[1], GLOBAL),           # any one of the addresses
    (f"match fvrf any; {BY_ADDRESS[0]}", f"match fvrf any; {BY_ADDRESS[1]}", {}),
    ("match fvrf INET", "", {"nics": ("vrf forwarding INET", ""), "tunnels": ("tunnel vrf INET", "")}),     # none = global
    # the primary address is the tunnel's own, whichever line comes first
    (*BY_ADDRESS, {**GLOBAL, "addresses": (f"ip address {C} 255.255.255.0 secondary; ip address {A} 255.255.255.0",
                                           f"ip address {C} 255.255.255.0")})])
def test_each_vpn_is_judged_by_the_ikev2_policy_that_fits_its_tunnel(make, first, one, two, more):
    assert phases(first(make(hq_rtr=two_policies(one, two, **more)))) == SPLIT


@pytest.mark.parametrize("one, two, more, state", [
    ("", "", GLOBAL, OPEN),                                                     # both fit equally
    ("match fvrf any", "match fvrf INET", {}, OPEN),                            # two that overlap, whichever is more exact
    (*BY_ADDRESS, {**GLOBAL, "addresses": ("ip address dhcp", f"ip address {C} 255.255.255.0")}, OPEN),
    (*BY_ADDRESS, {**GLOBAL, "sources": ("GigabitEthernet9", C)}, OPEN),        # an interface the config does not have
    (*BY_ADDRESS, {**GLOBAL, "sources": ("", C)}, OPEN),
    (*BY_ADDRESS, {**GLOBAL, "tunnels": ("tunnel mode ipsec ipv6", "")}, OPEN),  # its own address is the IPv6 one
    (*BY_VRF, {"tunnels": ("", "tunnel vrf WAN")}, OPEN),                       # the source interface is in another VRF
    (*BY_VRF, {"tunnels": ("tunnel vrf LAB", "tunnel vrf WAN"), "nics": ("vrf forwarding LAB", "vrf forwarding WAN")}, OPEN),
    ("match fvrf INET; match something new", BY_VRF[1], {}, OPEN),              # a rule the script does not know
    # every policy has ML-KEM, and still none is known to be this tunnel's
    (*BY_VRF, {"pq": (True, True), "tunnels": ("tunnel vrf LAB", "tunnel vrf WAN"),
               "nics": ("vrf forwarding LAB", "vrf forwarding WAN")}, OPEN),
    ("", "", {"pq": (True, True)}, OPEN),                                       # no match fvrf means the global VRF only
    ("", "", {**GLOBAL, "pq": (True, True)}, ("on", "on")),
    ("", "", {**GLOBAL, "pq": (False, False)}, ("off", "off"))])
def test_a_vpn_no_ikev2_policy_is_tied_to_stays_unknown(make, first, one, two, more, state):
    assert phases(first(make(hq_rtr=two_policies(one, two, **more))))["Tunnel10"] == state


def test_a_vpn_of_an_unknown_policy_is_never_called_configured(make, audit):
    repo = make(hq_rtr=two_policies("", "", **GLOBAL))
    code, got = audit(repo, *[end(HQ, f"Tunnel{n} to {far}", ike="pqc mlkem768") for n, far in ((10, B), (20, "203.0.113.77"))])
    assert code == 1 and "does not settle which one this VPN uses" in lab.reasons(got, HQ, "vpn")


@pytest.mark.parametrize("source", ["", " tunnel source dynamic\n"])
def test_a_tunnel_without_a_fixed_source_is_in_the_global_vrf_when_no_vpn_line_names_one(make, first, source):
    files = cisco(HQ, A, [(1, None, "10.9.0.1")], extra="interface GigabitEthernet0\n vrf forwarding MGMT\n")
    files[CFG] = files[CFG].replace("interface Tunnel1", "interface Virtual-Template1 type tunnel").replace(
        " tunnel source GigabitEthernet1\n", source)
    assert phases(first(make(hq_rtr=files))) == {"Virtual-Template1": ("on", "on")}


def test_a_template_without_a_source_is_unknown_when_the_vpn_lines_name_a_vrf(make, first):
    files = cisco(HQ, A, [(1, None, "10.9.0.1")])
    files[CFG] = files[CFG].replace(" tunnel source GigabitEthernet1\n", "").replace(
        " match identity remote", " match fvrf any\n match identity remote")
    assert phases(first(make(hq_rtr=files))) == {"Tunnel1": OPEN}


@pytest.mark.parametrize("applied, state", [("crypto map CM", ("on", "on")), ("crypto map CM redundancy HA1", OPEN)])
def test_a_crypto_map_is_judged_by_the_vrf_and_address_of_its_interface(make, first, applied, state):
    files = two_policies(*[f"{v}; {a}" for v, a in zip(BY_VRF, BY_ADDRESS)])
    files[CFG] = files[CFG].replace("interface GigabitEthernet1\n", f"interface GigabitEthernet1\n {applied}\n")
    files[CFG] += "crypto map CM 10 ipsec-isakmp\n set peer 192.0.2.77\n set pfs\n set ikev2-profile IKEP\n"
    assert phases(first(make(hq_rtr=files)))["CM 10 on GigabitEthernet1"] == state


# ---------- ML-KEM that a release may turn on by itself ----------
CMDS = "https://www.cisco.com/example/made-up-ikev2-commands.html"
BY_DEFAULT = "In this made-up release every proposal has mlkem768 optional by default."


def by_default(quote=BY_DEFAULT, **more):
    return {"device": HQ, "use": "vpn", "name": f"Tunnel10 to {B}", "answer": "unconfirmed",
            "reasoning": "No pqc line is saved, and Cisco writes that this release has it on by default.",
            "settled_by": "show crypto ikev2 proposal",
            "on_by_default": {"release": "26.1.1", "sources": [lab.source(quote, CMDS)]}, **more}


@pytest.fixture
def commands_page(monkeypatch):
    monkeypatch.setitem(lab.PAGES, CMDS, "made-up-ikev2-commands.html")


def test_a_quoted_default_leaves_a_missing_line_unconfirmed(make, audit, commands_page):
    repo = make(**sizes(False, False))
    code, got = audit(repo, by_default(), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    assert code == 0, got
    f, = vpns(got)
    assert f["status"] == "Unconfirmed" and "show crypto ikev2 proposal" in f["settled_by"]
    assert BY_DEFAULT in f["lead"] and CMDS in f["lead"] and BY_DEFAULT in page_of(got)


@pytest.mark.parametrize("change, why", [
    ({"on_by_default": None}, "both key exchanges are set up"),
    ({"on_by_default": {"release": "26.1.1", "sources": []}}, "no vendor quote"),
    ({"on_by_default": {"release": "26.2.1", "sources": [lab.source(BY_DEFAULT, CMDS)]}}, "this device runs 26.1.1"),
    ({"on_by_default": by_default("Every proposal has mlkem768 optional by default.")["on_by_default"]}, "is not on"),
    ({"on_by_default": by_default("ML-KEM for IKEv2 was added in release 26.1.1 for this made-up router.")["on_by_default"]},
     "says that it is on by default"),
    ({"settled_by": "Ask the vendor."}, "settled_by has to name show crypto ikev2 proposal")])
def test_a_missing_line_is_not_configured_without_a_good_quote(make, audit, commands_page, change, why):
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False))
    code, got = audit(repo, by_default(**change))
    assert code == 1 and why in lab.reasons(got, HQ, "vpn")
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF))
    assert code == 0 and vpns(got)[0]["vpn"]["ends"][0]["status"] == "Supported, not configured"


@pytest.mark.parametrize("old, new", [
    (" group 21\n", " group 21\n pqc mlkem768\n"), (" group 21\n", " group 21\n no pqc mlkem768 optional\n"),
    (" set ikev2-profile IKEP\n", "")])
def test_a_default_says_nothing_where_the_config_settles_it(make, audit, commands_page, old, new):
    files = cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False)
    files[CFG] = files[CFG].replace(old, new)
    code, got = audit(make(hq_rtr=files), by_default())
    assert code == 1 and "a default does not change that" in lab.reasons(got, HQ, "vpn")


# ---------- two ends with no ML-KEM size in common ----------
def sizes(hq, branch):
    return {"hq_rtr": cisco(HQ, A, [(10, B, "10.9.0.1")], pq=hq), "branch_rtr": cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=branch)}


NONE_SHARED = "no ML-KEM size in common, so they can't agree on one"


def test_two_ends_with_no_ml_kem_size_in_common_do_not_match(make, audit):
    one, two = "pqc mlkem768", "pqc mlkem1024 optional"
    _, got = audit(make(**sizes(one, two)), end(HQ, f"Tunnel10 to {B}", ike=one), end(BRANCH, f"Tunnel10 to {A}", ike=two))
    f, = vpns(got)
    why = f["vpn"]["mismatch"]
    assert NONE_SHARED in why and "First key exchange (IKE)" in why and "Data tunnel" not in why     # set pfs names no size
    assert f"{HQ} has only ML-KEM-768" in why and f"{BRANCH} has only ML-KEM-1024" in why
    item, = [i for i in got["top_five"] + got["after_those"] if i["check_first"]]
    assert why in item["check_first"] and why.split(".")[0] in page_of(got)


def test_the_models_own_mismatch_is_kept_beside_the_sizes(make, audit):
    one, two, said = "pqc mlkem768", "pqc mlkem1024", {"answer": "no", "why": "one end offers aes-gcm-256 only"}
    _, got = audit(make(**sizes(one, two)), end(HQ, f"Tunnel10 to {B}", ike=one, settings_match=said),
                   end(BRANCH, f"Tunnel10 to {A}", ike=two))
    f, = vpns(got)
    assert NONE_SHARED in f["vpn"]["mismatch"] and said["why"] in f["vpn"]["mismatch"]


@pytest.mark.parametrize("one, two", [("pqc mlkem768", "pqc mlkem1024 mlkem768"), ("pqc mlkem768", "pqc mlkem768 optional")])
def test_one_shared_size_is_enough(make, audit, one, two):
    _, got = audit(make(**sizes(one, two)), end(HQ, f"Tunnel10 to {B}", ike=one), end(BRANCH, f"Tunnel10 to {A}", ike=two))
    assert vpns(got)[0]["vpn"]["mismatch"] is None


@pytest.mark.parametrize("first_, second, where", [
    ("ml-kem-1024", "ml-kem-1024", ["First key exchange (IKE)"]), ("37", "37", ["First key exchange (IKE)"]),
    ("36", "36", []), ("35 ml-kem-768", "ml-kem-512", [])])
def test_the_sizes_of_a_fortigate_and_a_cisco_router_are_compared(make, audit, first_, second, where):
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq="pqc mlkem768"),
                fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}, one=first_, two=second))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", ike="pqc mlkem768"), fw_end(f"to-hq to {A}", one=first_, two=second))
    why = vpns(got)[0]["vpn"]["mismatch"]
    assert (why is not None) == bool(where) and all(w in why for w in where)


def test_the_data_tunnels_sizes_are_compared_where_both_ends_name_them(make, audit):
    pfs = "set pfs group19 pqc mlkem1024"
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pfs=pfs), fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", ipsec=pfs), fw_end(f"to-hq to {A}"))
    why = vpns(got)[0]["vpn"]["mismatch"]
    assert "Data tunnel (IPsec)" in why and "First key exchange" not in why


def test_live_ml_kem_is_newer_than_saved_sizes_that_differ(make, audit):
    one, two = "pqc mlkem768", "pqc mlkem1024"
    repo = make(**sizes(one, two), state={HQ: {IKE: ike_sa(A, B)}})
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", ike=one), end(BRANCH, f"Tunnel10 to {A}", ike=two))
    assert vpns(got)[0]["vpn"]["mismatch"] is None


# ---------- one finding with two ends ----------
def test_two_inventory_devices_give_one_finding_with_the_weaker_ends_status(make, audit):
    repo = make(**two_routers(pq=False))
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    f, = vpns(got)
    assert f["status"] == "Supported, not configured"
    assert {e["device"]: e["status"] for e in f["vpn"]["ends"]} == {HQ: "Configured, not confirmed",
                                                                    BRANCH: "Supported, not configured"}
    assert f["vpn"]["id"] == f"{BRANCH}/Tunnel10 <-> {HQ}/Tunnel10"
    assert f["vpn"]["far_end"] is None and f["vpn"]["protected"] == "no" and got["seen_not_audited"] == []
    page = page_of(got)
    assert f"{BRANCH} and {HQ}" in page or f"{HQ} and {BRANCH}" in page


def test_an_end_that_cannot_do_ml_kem_decides(make, audit):
    repo = make(**two_routers(pq=False))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", stopgap=sup(HQ)),
                   end(BRANCH, f"Tunnel10 to {A}", can="no", stopgap=sup(BRANCH), **OFF))
    f, = vpns(got)
    assert f["status"] == "Not supported here"


def test_each_end_of_an_inventory_vpn_needs_an_answer(make, audit):
    code, got = audit(make(**two_routers()), end(HQ, f"Tunnel10 to {B}"), leave_out=[(BRANCH, "vpn")])
    assert code == 1 and "vpn" in [r["use"] for r in got["rejected"] if r["device"] == BRANCH]


def test_only_one_device_in_this_run_leaves_the_vpn_unconfirmed(make, audit):
    code, got = audit(make(**two_routers()), end(HQ, f"Tunnel10 to {B}"), argv=["--device", HQ])
    f, = vpns(got)
    assert f["status"] == "Unconfirmed" and f"{BRANCH}, is in the inventory but not in this run" in f["settled_by"]
    assert got["seen_not_audited"] == [] and f["vpn"]["id"] == f"{BRANCH}/Tunnel10 <-> {HQ}/Tunnel10"


# ---------- which ends belong together ----------
def pairs(devices):
    return {(n, v["name"]): [(x.get("device"), x.get("address")) for x in v["far_ends"]] for n, d in devices.items()
            for v in d["vpns"]}


def test_a_loopback_source_is_paired(make, first):
    repo = make(hq_rtr=cisco(HQ, A, [(10, "192.0.2.2", "10.9.0.1")], loopback="192.0.2.1"),
                branch_rtr=cisco(BRANCH, B, [(10, "192.0.2.1", "10.9.0.2")], loopback="192.0.2.2"))
    assert pairs(first(repo))[HQ, "Tunnel10 to 192.0.2.2"] == [(BRANCH, None)]


def test_a_hub_that_takes_any_peer_is_paired_with_each_spoke(make, first, audit):
    repo = make(hq_rtr=cisco(HQ, A, [(1, None, "10.9.0.1")]), branch_rtr=cisco(BRANCH, B, [(2, A, "10.9.0.2")]),
                third_rtr=cisco(THIRD, C, [(3, A, "10.9.0.3")], pq=False))
    assert pairs(first(repo))[HQ, "Tunnel1, any peer"] == [(BRANCH, None), (THIRD, None)]
    _, got = audit(repo, end(HQ, "Tunnel1, any peer"), end(BRANCH, f"Tunnel2 to {A}"), end(THIRD, f"Tunnel3 to {A}", **OFF))
    assert {f["vpn"]["id"]: f["status"] for f in vpns(got)} == {
        f"{BRANCH}/Tunnel2 <-> {HQ}/Tunnel1": "Configured, not confirmed",
        f"{HQ}/Tunnel1 <-> {THIRD}/Tunnel3": "Supported, not configured"}
    assert "takes any VPN peer" in page_of(got)


def test_a_policy_based_vpn_is_paired(make, first):
    def crypto_map(far):
        return (f"crypto map CM 10 ipsec-isakmp\n set peer {far}\n set pfs\n set ikev2-profile IKEP\n match address VPN\n"
                "interface GigabitEthernet2\n")
    one, two = cisco(HQ, A, []), cisco(BRANCH, B, [])
    for files, own, far in ((one, A, B), (two, B, A)):
        files[CFG] = files[CFG].replace(f" ip address {own} 255.255.255.0\n", f" ip address {own} 255.255.255.0\n crypto map CM\n")
        files[CFG] += crypto_map(far)
    got = pairs(first(make(hq_rtr=one, branch_rtr=two)))
    assert got[HQ, f"CM 10 on GigabitEthernet1 to {B}"] == [(BRANCH, None)]


def test_a_fortigate_behind_nat_is_paired_by_the_tunnel_subnet(make, first):
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]),
                fw_01=forti("10.1.1.2", {"to-hq": (A, "10.9.0.2", "10.9.0.1")}))
    got = pairs(first(repo))
    assert got[HQ, f"Tunnel10 to {B}"] == [(FW, None)] and got[FW, f"to-hq to {A}"] == [(HQ, None)]


def test_two_vpns_that_fit_the_same_far_end_are_not_guessed(make, first):
    hub = cisco(HQ, A, [(1, None, "10.8.0.1"), (2, None, "10.7.0.1")])
    got = first(make(hq_rtr=hub, branch_rtr=cisco(BRANCH, B, [(9, A, "10.9.0.2")])))
    v, = got[BRANCH]["vpns"]
    assert "2 VPNs fit it" in v["far_ends"][0]["not_paired"] and "device" not in v["far_ends"][0]


def test_an_address_of_a_device_with_no_vpn_back_is_not_paired(make, first):
    got = first(make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]), branch_rtr=cisco(BRANCH, B, [])))
    assert "no VPN saved there points back" in got[HQ]["vpns"][0]["far_ends"][0]["not_paired"]


# ---------- a pairing the model states ----------
def natted(remote="hq-rtr.lab.example"):
    """Two ends behind NAT whose tunnel interfaces share no subnet. Only the IKE identities tie them."""
    one = cisco(HQ, "10.1.1.2", [(10, B, "10.9.0.1")])
    two = cisco(BRANCH, "10.2.2.2", [(10, A, "10.7.0.2")])
    two[CFG] = two[CFG].replace(" match identity remote address 0.0.0.0", f" match identity remote fqdn {remote}")
    return {"hq_rtr": one, "branch_rtr": two}


def far_end(**change):
    return {"far_end": {"device": BRANCH, "name": f"Tunnel10 to {A}", "evidence": [
        {"device": HQ, "file": CFG, "text": "identity local fqdn hq-rtr.lab.example"},
        {"device": BRANCH, "file": CFG, "text": "match identity remote fqdn hq-rtr.lab.example"}], **change}}


def test_a_stated_pairing_holds_when_the_quoted_identities_tie_the_ends(make, audit):
    repo = make(**natted())
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))
    assert len(vpns(got)) == 2 and {f["status"] for f in vpns(got)} == {"Unconfirmed"}
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **far_end()), end(BRANCH, f"Tunnel10 to {A}"))
    f, = vpns(got)
    assert f["vpn"]["paired"]["how"] == "stated" and f["status"] == "Configured, not confirmed"
    assert got["seen_not_audited"] == []


def test_a_stated_pairing_without_proof_is_rejected(make, audit):
    repo = make(**natted(remote="someone-else.lab.example"))
    claim = far_end(evidence=[{"device": HQ, "file": CFG, "text": "identity local fqdn hq-rtr.lab.example"},
                              {"device": BRANCH, "file": CFG, "text": "match identity remote fqdn someone-else.lab.example"}])
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **claim), end(BRANCH, f"Tunnel10 to {A}"))
    assert code == 1 and "do not tie the two ends" in lab.reasons(got, HQ, "vpn")
    claim = far_end(evidence=[{"device": BRANCH, "file": CFG, "text": "match identity remote fqdn hq-rtr.lab.example"}])
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **claim), end(BRANCH, f"Tunnel10 to {A}"))
    assert code == 1 and "far_end" in lab.reasons(got, HQ, "vpn")


# ---------- both key exchanges ----------
def test_a_half_protected_fortigate_vpn_is_never_configured(make, audit):
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]), fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}, two="none"))
    hq = end(HQ, f"Tunnel10 to {B}")
    code, got = audit(repo, hq, fw_end(f"to-hq to {A}", two="none"))
    assert code == 1 and "data tunnel (IPsec)" in lab.reasons(got, FW, "vpn")
    code, got = audit(repo, hq, fw_end(f"to-hq to {A}", two="none", pq=("configured", "not configured")))
    f, = vpns(got)
    assert f["status"] == "Supported, not configured" and f["vpn"]["protected"] == "unknown"      # the first exchange covers it
    assert got["vpns"][0]["today"] == "Partly"
    assert "First key exchange (IKE): ML-KEM configured. Data tunnel (IPsec): no ML-KEM" in page_of(got)


def test_the_old_single_answer_for_a_vpn_is_rejected(make, audit):
    one = end(HQ, f"Tunnel10 to {B}", post_quantum="configured")
    del one["first_exchange"], one["data_tunnel"]
    code, got = audit(make(**two_routers()), one, end(BRANCH, f"Tunnel10 to {A}"))
    assert code == 1 and "first_exchange and data_tunnel" in lab.reasons(got, HQ, "vpn")


@pytest.mark.parametrize("pfs", ["set pfs group21", None])
def test_a_cisco_data_tunnel_without_inherited_ml_kem_is_not_configured(make, audit, pfs):
    repo = make(**two_routers(pfs=pfs))
    far = end(BRANCH, f"Tunnel10 to {A}", ipsec=pfs or "set ikev2-profile IKEP")
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), far)
    assert code == 1 and "data tunnel (IPsec)" in lab.reasons(got, BRANCH, "vpn")


def test_an_optional_method_is_shown_as_a_possible_fallback(make, audit):
    line = "pqc mlkem768 mlkem1024 optional"
    _, got = audit(make(**two_routers(pq=line)), end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", ike=line))
    f, = vpns(got)
    assert f["vpn"]["may_fall_back"] is True and "allow a fallback" in page_of(got)


@pytest.mark.parametrize("change, why", [
    ({POLICY: 'config vpn ipsec phase1\n    edit "old"\n        set interface "wan1"\n    next\nend\n'}, "the saved config has a VPN"),
    ({SSL: "config vpn ssl settings\n    set status enable\n    set source-interface \"wan1\"\nend\n"}, "turns a VPN on"),
    ({POLICY: None}, f"{POLICY} is not saved")])
def test_one_empty_section_does_not_prove_that_no_vpn_is_in_use(make, audit, change, why):
    files = {**forti(B, {}), **change}
    off = {"device": FW, "use": "vpn", "answer": "not in use", "reasoning": "The section is empty.",
           "absent": [{"file": P1, "text": "edit "}]}
    code, got = audit(make(fw_01={k: v for k, v in files.items() if v}), off)
    assert code == 1 and why in lab.reasons(got, FW, "vpn")


# ---------- far ends outside the inventory ----------
def test_a_far_end_outside_the_inventory_is_unconfirmed_and_listed_as_seen(make, audit):
    _, got = audit(make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")])), end(HQ, f"Tunnel10 to {B}"))
    f, = vpns(got)
    assert f["status"] == "Unconfirmed" and "Configured, not confirmed" in f["lead"]
    assert f["vpn"]["id"] == f"{HQ}/Tunnel10 <-> {B}" and f["vpn"]["far_end"]["state"] == "outside"
    seen, = got["seen_not_audited"]
    assert (seen["address"], seen["seen_from"]) == (B, [{"device": HQ, "vpn": f"Tunnel10 to {B}"}])


def live(kem="ML-KEM-768", two="ML-KEM-768", **kw):
    return {HQ: {IKE: ike_sa(A, B, kem), IPSEC: ipsec_sa(A, B, two, **kw)}}


IN_USE = {"pq": "in use", "ike": "PQC Key Exchange: ML-KEM-768", "files": (IKE, IPSEC),
          "ipsec": "PFS (Y/N): Y, DH group: group21, PQC Key Exchange: ML-KEM-768"}


def test_live_output_proves_a_vpn_to_a_far_end_outside_the_inventory(make, audit):
    repo = make(live(), hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **IN_USE))
    f, = vpns(got)
    assert f["status"] == "Confirmed in use" and f["vpn"]["protected"] == "yes"
    # a proven VPN is not counted a second time among the uses that are still open
    assert got["verdict"].startswith("Not proven ready yet, and nothing checked is known to need a change. Of 1 VPN, 1 has it proven "
                                     "in use. Of the ") and " other places where encryption is used (" in got["verdict"], got["verdict"]
    assert [s["address"] for s in got["seen_not_audited"]] == [B]
    assert "live output of 2026-12-22 09:00" in " ".join(r["Proof"] for r in lab.sheet(got) if r["Use of encryption"] == "VPN")


# ---------- live output ----------
def test_live_output_on_one_end_confirms_the_whole_vpn(make, audit):
    _, got = audit(make(live(), **two_routers()), end(HQ, f"Tunnel10 to {B}", **IN_USE), end(BRANCH, f"Tunnel10 to {A}"))
    f, = vpns(got)
    assert f["status"] == "Confirmed in use"


@pytest.mark.parametrize("state, taken, why", [
    (live(), "2026-12-01T09:00:00", "22 days old"), (live(), None, "no usable time"),
    (live(two=None), "2026-12-22T09:00:00", "up without ML-KEM"),
    (live(pfs="N", two=None), "2026-12-22T09:00:00", "needs live output"),
    ({HQ: {IKE: ike_sa(A, C), IPSEC: ipsec_sa(A, C)}}, "2026-12-22T09:00:00", "needs live output")])
def test_live_output_that_does_not_prove_this_vpn_is_refused(make, audit, state, taken, why):
    repo = make(state, taken, **two_routers())
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **IN_USE), end(BRANCH, f"Tunnel10 to {A}"))
    assert code == 1 and why in lab.reasons(got, HQ, "vpn")


def test_a_live_session_that_fell_back_is_said_so(make, audit):
    _, got = audit(make(live(kem=None, two=None), **two_routers()), end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))
    f, = vpns(got)
    assert f["status"] == "Configured, not confirmed" and f["vpn"]["protected"] == "no"
    assert "up without ML-KEM in the first key exchange (IKE) and the data tunnel (IPsec)" in f["settled_by"]


# ---------- FortiGate output the engineer supplies ----------
def gateway(pq="yes", extra="", gw=A):
    return (f"fw-01 # diagnose vpn ike gateway list | grep 'name:\\|addr:\\|status:\\|PQC-KEM'\nname: to-hq\naddr: {B}:500 -> {gw}:500\n"
            f"status: established 2818-2818s ago = 50ms\n{extra}PQC-KEM (IKE): {pq}\nPQC-KEM (all IPsec): {pq}\n")


SUPPLIED = f"{FW}-vpn-status.txt"


@pytest.fixture
def supply(make):
    def write(text, age_hours=1, **kw):
        repo = make(fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}, **kw))
        path = repo.parent / "network-pqc-readiness" / "supplied" / SUPPLIED
        path.parent.mkdir(parents=True)
        path.write_text(text, encoding="utf-8")
        t = lab.NOW.timestamp() - age_hours * 3600
        os.utime(path, (t, t))
        return repo
    return write


def test_a_vpn_that_does_not_come_up_is_read_as_not_up(supply, first):
    down = gateway().replace("status: established 2818-2818s ago = 50ms", "  status: connecting, state 3, started 12s ago")
    got = first(supply(down))[FW]
    assert not got["supply"]["problem"] and got["vpns"][0]["live"] == {}


def test_the_engineer_gets_the_filtered_command_and_where_to_save_it(make, first):
    got = first(make(fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")})))[FW]["supply"]
    assert got["command"] == r"diagnose vpn ike gateway list | grep 'name:\|addr:\|status:\|PQC-KEM\|PPK:'"
    assert got["save_as"].endswith(SUPPLIED) and os.path.isdir(os.path.dirname(got["save_as"]))


def claim():
    f = fw_end(f"to-hq to {A}")
    f["first_exchange"] = {"post_quantum": "in use", "evidence": [{"file": SUPPLIED, "text": "PQC-KEM (IKE): yes"}]}
    f["data_tunnel"] = {"post_quantum": "in use", "evidence": [{"file": SUPPLIED, "text": "PQC-KEM (all IPsec): yes"}]}
    return f


def test_supplied_output_proves_the_vpn_and_is_marked_as_supplied(supply, audit):
    _, got = audit(supply(gateway()), claim())
    f, = vpns(got)
    assert f["status"] == "Confirmed in use"
    rows = f["vpn"]["ends"][0]["phases"]["first_exchange"]["evidence"]
    assert rows[0]["supplied_by_engineer"] is True and rows[0]["taken"] == "2026-12-23T08:00"
    assert "supplied by the engineer" in " ".join(r["Proof"] for r in lab.sheet(got) if r["Use of encryption"] == "VPN")


@pytest.mark.parametrize("secret", [f"SK_ei: {KEYS[1]}-{KEYS[2]}", f"  key: {KEYS[1][:16]}-{KEYS[2][:16]}", KEYS[0],
                                    "SK_ai: 9f3c5a7e-11d24b68"])
def test_supplied_output_that_holds_a_key_is_refused_without_an_echo(supply, audit, secret):
    repo = supply(gateway(extra=secret + "\n"))
    code, got = audit(repo, claim())
    text = lab.reasons(got, FW, "vpn")
    assert code == 1 and "Delete the file" in text
    _, got = audit(repo, fw_end(f"to-hq to {A}"))
    assert any("Delete the file" in n for n in got["notes"])
    value = secret.split(": ")[-1].strip()
    everything = json.dumps(got) + text + page_of(got)
    assert value not in everything and not any(part in everything for part in re.findall(r"[0-9a-f]{8,}", value))


def test_old_supplied_output_and_an_older_method_prove_nothing(supply, audit):
    code, got = audit(supply(gateway(), age_hours=24 * 9), claim())
    assert code == 1 and "9 days old" in lab.reasons(got, FW, "vpn")


def test_a_yes_from_a_tunnel_that_may_use_kyber_is_no_proof(supply, audit):
    code, got = audit(supply(gateway(), one="kyber768"), claim())
    assert code == 1 and "only standardized ML-KEM groups count" in lab.reasons(got, FW, "vpn")


# ---------- FortiGate: PPK lines, tunnel names, and ML-KEM in one of the two key exchanges ----------
def status_file(ike="yes", ipsec="yes", ppk=None, name="to-hq", prompt=True):
    """The filtered output in the order Fortinet's 8.0.0 page shows it: PPK for the gateway, then again for its session."""
    key = f"PPK: {ppk}\n" if ppk else ""
    head = "fw-01 # diagnose vpn ike gateway list | grep 'name:\\|addr:\\|status:\\|PQC-KEM\\|PPK:'\n" if prompt else ""
    return (f"{head}name: {name}\naddr: {B}:500 -> {A}:500\n{key}  status: established 2818-2818s ago = 50ms\n  {key}"
            f"  PQC-KEM (IKE): {ike}\n  PQC-KEM (all IPsec): {ipsec}\nfw-01 #\n")


@pytest.mark.parametrize("ppk", ["yes", "no"])
def test_the_stopgaps_filtered_output_is_read_with_its_prompt_line(supply, audit, ppk):
    _, got = audit(supply(status_file(ppk=ppk)), claim())
    f, = vpns(got)
    assert f["status"] == "Confirmed in use" and not any("Delete the file" in n for n in got["notes"])


def test_output_saved_with_the_bare_command_above_it_is_read(supply, audit):
    """How a script or a copy without the prompt saves it (lab run on FortiOS 8.0.1, 2026-12-26)."""
    _, got = audit(supply(status_file().removeprefix("fw-01 # ")), claim())
    assert vpns(got)[0]["status"] == "Confirmed in use" and not any("Delete the file" in n for n in got["notes"])


@pytest.mark.parametrize("line", [
    "PPK: 9f3c5a7e11d2", "PPK: yes 9f3c5a7e11d2", "PPK: maybe", "PPK ID: P1", "PQC-KEM (IKE): 9f3c5a7e11d2",
    "ppk-secret: Planted4711", "name: SK_ei 9f3c5a7e11d2", "name: 9f3c5a7e11d24b68a0c4e2f6", "name: 9f3c 5a7e 11d2 4b68 a0c4 e2f6",
    "name: UGxhbnRlZEtleQ+/x==", "name: Branch Office 2", "network-id: 0"])
def test_a_line_that_is_no_status_name_or_yes_and_no_is_still_refused(supply, audit, line):
    repo = supply(status_file(ppk="yes") + line + "\n")
    code, got = audit(repo, claim())
    assert code == 1 and "Delete the file" in lab.reasons(got, FW, "vpn")
    assert not any(k in json.dumps(got) for k in ("9f3c", "Planted4711", "UGxhbnRl"))


@pytest.mark.parametrize("tunnel, live_name", [("Branch Office 2", "Branch Office 2"), ("Branch Office 2", "Branch Office 2_0"),
                                               ("HQ/backup+1", "HQ/backup+1")])
def test_a_tunnel_name_the_saved_config_has_is_read_whatever_is_in_it(make, audit, tunnel, live_name):
    repo = make(fw_01=forti(B, {tunnel: (A, "10.9.0.2", "10.9.0.1")}))
    path = repo.parent / "network-pqc-readiness" / "supplied" / SUPPLIED
    path.parent.mkdir(parents=True)
    path.write_text(status_file(name=live_name), encoding="utf-8")
    os.utime(path, (lab.NOW.timestamp() - 3600,) * 2)
    code, got = audit(repo, {**claim(), "name": f"{tunnel} to {A}"})
    assert code == 0, got
    assert vpns(got)[0]["status"] == "Confirmed in use"


def on_fw(audit, repo, one="ml-kem-768", two="ml-kem-768", pq=("configured", "configured")):
    code, got = audit(repo, fw_end(f"to-hq to {A}", one, two, pq))
    assert code == 0, got
    return vpns(got)[0], got["vpns"][0], got


def test_ml_kem_in_the_first_exchange_only_is_partly_protected(supply, audit):
    """RFC 9370, section 2.2.2: SK_d, which the data tunnel's first keys are made from, is updated by the extra exchange."""
    repo = supply(status_file(ipsec="no"))
    f, row, got = on_fw(audit, repo)
    assert row["today"] == "Partly" and "not in the data tunnel" in row["why"]
    assert f["rank_step"] == 3 and "stays protected" in f["rank_reason"] and f["vpn"]["protected"] == "unknown"
    assert "only the fresh exchange at each rekey is missing" in f["settled_by"]
    assert "rekey" in f["next_step"] and "fell back" not in json.dumps(got) and "up without" not in json.dumps(got)
    code, got = audit(repo, claim())
    assert code == 1 and "data tunnel (IPsec)" in lab.reasons(got, FW, "vpn")          # partly is never "in use" for both


def test_the_half_that_live_output_shows_can_be_answered_as_in_use(supply, audit):
    f = {**claim(), "data_tunnel": fw_end("x")["data_tunnel"]}
    code, got = audit(supply(status_file(ipsec="no")), f)
    assert code == 0, got
    assert got["vpns"][0]["today"] == "Partly" and vpns(got)[0]["status"] == "Unconfirmed"


def test_live_ml_kem_against_an_old_snapshot_of_the_far_end_asks_for_a_new_one(make, audit):
    repo = make(live(two=None), hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]), branch_rtr=cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    f, = vpns(got)
    assert f"the saved config of {BRANCH} has none. Take a new snapshot" in f["settled_by"] and "stays protected" not in json.dumps(f)


def test_a_cisco_session_with_ml_kem_in_the_first_exchange_only_is_partly_protected(make, audit):
    _, got = audit(make(live(two=None), **two_routers()), end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))
    assert got["vpns"][0]["today"] == "Partly" and vpns(got)[0]["rank_step"] == 3


@pytest.mark.parametrize("ipsec", ["yes", "no"])
@pytest.mark.parametrize("ppk", ["no", None])
def test_no_ml_kem_in_the_first_exchange_is_unprotected(supply, audit, ipsec, ppk):
    f, row, _ = on_fw(audit, supply(status_file("no", ipsec, ppk)))
    assert row["today"] == "No" and f["rank_step"] == 1 and f["vpn"]["protected"] == "no"
    assert "Live output shows it up without post-quantum" in f["rank_reason"] and "Find out why it fell back" in f["next_step"]


def test_live_output_decides_when_only_the_first_exchange_is_set_up(supply, audit):
    pq = ("configured", "not configured")
    f, row, _ = on_fw(audit, supply(status_file("yes", "no"), two="none"), two="none", pq=pq)
    assert row["today"] == "Partly" and FW in row["why"] and f["rank_step"] == 3


def test_an_old_session_is_unprotected_when_only_the_first_exchange_is_set_up(supply, audit):
    pq = ("configured", "not configured")
    f, row, _ = on_fw(audit, supply(status_file("no", "no"), two="none"), two="none", pq=pq)
    assert row["today"] == "No" and "live output shows the VPN up without ML-KEM" in row["why"] and f["rank_step"] == 1


# ---------- FortiGate: a pre-shared key in place of ML-KEM ----------
def keyed(supply, audit, ppk):
    """A tunnel without ML-KEM and with 'set ppk allow', and what its live output says about the key."""
    repo = supply(status_file("no", "no", ppk), one="none", two="none")
    table = repo / "hq" / FW / P1
    table.write_text(table.read_text(encoding="utf-8").replace("set ppk disable", "set ppk allow"), encoding="utf-8")
    return on_fw(audit, repo, "none", "none", ("not configured", "not configured"))


@pytest.mark.parametrize("ppk, today, step, why, then", [
    ("yes", "Partly", 3, "pre-shared key (PPK) in use", "is in use, and it protects the data"),
    ("no", "No", 1, "a session without the post-quantum pre-shared key (PPK)", "live output shows a session without it"),
    (None, "No", 1, "a far end without it can still connect", "Check on a live session that it does")])
def test_live_output_says_whether_the_pre_shared_key_is_used(supply, audit, ppk, today, step, why, then):
    f, row, _ = keyed(supply, audit, ppk)
    assert (row["today"], f["rank_step"]) == (today, step) and why in row["why"] and then in f["next_step"]
    assert f["vpn"]["protected"] == ("no" if ppk == "no" else "unknown") and "Turn on ML-KEM" in f["next_step"]


def test_a_pre_shared_key_protects_a_vpn_whose_ml_kem_was_not_used(supply, audit):
    f, row, _ = on_fw(audit, supply(status_file("no", "no", "yes")))
    assert row["today"] == "Partly" and f["rank_step"] == 3 and "why it does not use ML-KEM" in f["next_step"]
    assert "post-quantum pre-shared key (PPK) instead" in f["settled_by"]


def test_a_pre_shared_key_next_to_ml_kem_changes_nothing(supply, audit):
    f, row, _ = on_fw(audit, supply(status_file("yes", "yes", "yes")))
    assert row["today"] == "Set up, not proven" and "Find out why" not in f["next_step"]


def test_one_session_without_the_pre_shared_key_decides(supply, audit):
    second = status_file("no", "no", "no", prompt=False)
    f, row, _ = on_fw(audit, supply(status_file("no", "no", "yes") + second))
    assert row["today"] == "No" and f["rank_step"] == 1


def test_the_first_pass_shows_whether_a_session_uses_the_pre_shared_key(supply, first):
    v, = first(supply(status_file("no", "no", "yes")))[FW]["vpns"]
    assert v["live_pre_shared_key"] == "yes" and v["live"] == {"first_exchange": "no ML-KEM", "data_tunnel": "no ML-KEM"}


# ---------- the stopgap ----------
def test_the_stopgap_covers_both_ends_and_says_what_it_does_not_protect(make, audit):
    repo = make(**two_routers(pq=False, ppk=True))
    hq, far = end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", can="no", **OFF)
    code, got = audit(repo, hq, far)
    assert code == 1 and "stopgap" in lab.reasons(got, HQ, "vpn") and "stopgap" in lab.reasons(got, BRANCH, "vpn")
    _, got = audit(repo, {**hq, "stopgap": sup(HQ)}, {**far, "stopgap": sup(BRANCH)})
    gap = vpns(got)[0]["vpn"]["stopgap"]
    assert gap["both_ends"] == "yes" and gap["ends"] == {HQ: "yes", BRANCH: "yes"}
    page = page_of(got)
    assert "does not protect the first key exchange" in page and "identities" in page
    assert "https://www.rfc-editor.org/rfc/rfc8784.html" in page


def test_no_stopgap_is_asked_for_when_both_ends_can_do_ml_kem(make, audit):
    _, got = audit(make(**two_routers()), end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))
    assert vpns(got)[0]["vpn"]["stopgap"] is None


# ---------- what the link crosses ----------
def test_whether_the_link_crosses_the_internet_is_recorded_with_evidence(make, audit):
    inside = {"hq_rtr": cisco(HQ, "10.1.1.1", [(10, "10.1.1.2", "10.9.0.1")]),
              "branch_rtr": cisco(BRANCH, "10.1.1.2", [(10, "10.1.1.1", "10.9.0.2")])}
    inside["hq_rtr"][CFG] = inside["hq_rtr"][CFG].replace("interface GigabitEthernet1\n",
                                                          "interface GigabitEthernet1\n description MPLS carrier circuit\n")
    repo = make(**inside)
    hq, far = end(HQ, "Tunnel10 to 10.1.1.2"), end(BRANCH, "Tunnel10 to 10.1.1.1")
    _, got = audit(repo, hq, far)
    assert vpns(got)[0]["vpn"]["crosses"]["answer"] == "unknown"
    says = {"answer": "yes", "evidence": [{"file": CFG, "text": "description MPLS carrier circuit"}]}
    _, got = audit(repo, {**hq, "crosses": says}, far)
    c = vpns(got)[0]["vpn"]["crosses"]
    assert c["answer"] == "yes" and c["evidence"][0]["text"] == "description MPLS carrier circuit"
    code, got = audit(repo, {**hq, "crosses": {"answer": "no"}}, far)
    assert code == 1 and "needs a saved line" in lab.reasons(got, HQ, "vpn")


def test_a_public_far_end_crosses_the_internet_and_a_no_is_refused(make, audit):
    one = cisco(HQ, "9.9.9.1", [(10, "8.8.4.4", "10.9.0.1")])
    repo = make(hq_rtr=one)
    ans = end(HQ, "Tunnel10 to 8.8.4.4")
    _, got = audit(repo, ans)
    assert vpns(got)[0]["vpn"]["crosses"]["answer"] == "yes"
    code, got = audit(repo, {**ans, "crosses": {"answer": "no", "evidence": [{"file": CFG, "text": "tunnel destination 8.8.4.4"}]}})
    assert code == 1 and "does not fit" in lab.reasons(got, HQ, "vpn")


# ---------- asked output, keys, and #110's gap ----------
def test_a_wrong_pair_leaves_a_use_that_needs_no_change_alone(make, audit):
    files = {**cisco(HQ, A, []), "show-version.txt": "Cisco IOS XE Software, Version 26.1.1\ncisco C8999 (1RU) processor with 1K/1K "
                                                     "bytes of memory.\n"}
    files[CFG] += "snmp-server group OPS v3 priv\n"
    pair = [{"device": HQ, "first_release": "27.1.1", "sources": [lab.source(lab.PLANNED, lab.BLOG)]}]
    fine = {"device": HQ, "use": "snmpv3", "answer": "found", "post_quantum": "not needed", "reasoning": "Shared keys only.",
            "evidence": [{"file": CFG, "text": "snmp-server group OPS v3 priv"}]}
    _, got = audit(make(hq_rtr=files), fine, releases=pair)
    assert got["wrong_pairs"], got
    assert next(f["status"] for f in got["findings"] if f["use"] == "snmpv3") == "No change needed"


def test_asked_vpn_status_is_kept_out_of_git_and_read_as_live_output(net):  # noqa: F811
    device, file = lab.HW, "show-crypto-ikev2-sa-detail.txt"
    missing.FakeConn.answers = {"show crypto ikev2 sa detail": ike_sa(A, B)}
    open_vpn = {"device": device, "use": "vpn", "answer": "unconfirmed", "reasoning": "The config does not show it.",
                "settled_by": "The IKEv2 status.", "commands": ["show crypto ikev2 sa"]}
    got = missing.asked(net, open_vpn)
    assert got["commands"] == [{"device": device, "commands": ["show crypto ikev2 sa detail"], "uses": ["vpn"]}]
    _, got, _ = net.run("--judged", "--run-missing")
    state = net.repo / ".snapshot" / "state" / "branch1" / device
    assert (state / file).is_file() and not (net.repo / "branch1" / device / file).exists()
    log = subprocess.run(["git", "-C", str(net.repo), "log", "-p", "--all"], capture_output=True, text=True).stdout
    assert "ML-KEM-768" not in log and "crypto" not in log
    d = next(d for d in got["devices"] if d["name"] == device)
    assert [o["file"] for o in d["asked_output"]] == [file]
    (state / f"_taken-{file}").write_text(lab.NOW.isoformat(), encoding="utf-8")       # pinned: the runner uses the real clock
    quoted = {**{k: v for k, v in open_vpn.items() if k != "commands"},
              "evidence": [{"file": file, "text": "PQC Key Exchange: ML-KEM-768"}]}
    missing.save(net, got, quoted)
    code, done, _ = net.run("--judged")
    assert code == 0 and done["status"] == "done", done
    row, = [f for f in done["findings"] if f["use"] == "vpn" and f["device"] == device]
    assert row["evidence"][0]["taken"] == "2026-12-23T09:00"


def test_no_key_reaches_the_output_or_the_report(make, audit):
    state = live()
    state[HQ][IKE] += f"      SK_ei: {KEYS[2]}\n"
    repo = make(state, **two_routers(pq=False, ppk=True))
    say = f"The keyring has pre-shared-key {KEYS[0]} and SK_ei: {KEYS[2]}."
    hq = end(HQ, f"Tunnel10 to {B}", stopgap=sup(HQ), reasoning=say, how=say, settings_match={"answer": "no", "why": say})
    far = end(BRANCH, f"Tunnel10 to {A}", can="no", stopgap=sup(BRANCH), evidence=[
        {"file": CFG, "text": f"ppk manual id P1 key hex {KEYS[1]} required"}, {"file": CFG, "text": f"pre-shared-key {KEYS[0]}"}], **OFF)
    _, got = audit(repo, hq, far)
    assert vpns(got)
    texts = [json.dumps(got)] + [p.read_text(encoding="utf-8", errors="replace") for p in
                                 (repo.parent / "network-pqc-readiness").rglob("*") if p.is_file() and p.name != "findings.json"]
    assert len(texts) > 2 and not [k for k in KEYS for t in texts if k in t]
