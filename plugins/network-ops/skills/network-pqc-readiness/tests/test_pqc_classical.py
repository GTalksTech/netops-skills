# Tests for the older key exchanges and keys that NSA and NIST want replaced first (settings/classical.yaml has both sources).
# Seam: the skill's own command (pqc_lab.command). The configs are HAND-WRITTEN, from test_pqc_vpn.py, except the Check Point one,
# which is the lab's with the changed lines a test names. Offline, clock pinned.
import pytest

import pqc_lab as lab
import classic  # noqa: E402  (pqc_lab puts the scripts on the path)
import test_pqc_checkpoint as cp
import vpnpairs
from test_pqc_report_files import section
from vpnproof import PHASES
from test_pqc_vpn import A, B, BRANCH, C, CFG, HQ, OFF, P1, P2, audit, cisco, end, forti, make, page_of, vpns  # noqa: F401

EDGE = "GigabitEthernet1"


def router(name, own, tunnels, group="21", pfs="set pfs", pq=False):
    """The router of test_pqc_vpn.py with other groups in its IKEv2 proposal."""
    files = cisco(name, own, tunnels, pq=pq, pfs=pfs)
    return {**files, CFG: files[CFG].replace(" group 21\n", f" group {group}\n" if group else "", 1)}


def pair(make, *groups, **kw):  # noqa: F811
    """hq-rtr and branch-rtr with one VPN and no ML-KEM. groups: the IKE groups of each."""
    one, two = groups if len(groups) == 2 else groups * 2
    return make(hq_rtr=router(HQ, A, [(10, B, "10.9.0.1")], one, **kw), branch_rtr=router(BRANCH, B, [(10, A, "10.9.0.2")], two, **kw))


def answers(group="21", ipsec=None):
    return [end(d, f"Tunnel10 to {ip}", "not configured", ike=f"group {group}", ipsec=ipsec or OFF["ipsec"]) for d, ip in ((HQ, B), (BRANCH, A))]


def one(got):
    (f,), (row,) = vpns(got), got["vpns"]
    return f, row


# ---------- which groups the saved config allows ----------
def groups(repo, device):
    net = vpnpairs.read(repo, {"devices": [{"name": device, "site": "hq", "device_type": kind(repo, device)}]}, lab.readiness.catalog.load_platforms())
    return {e["tunnel"]: tuple(e["phases"][p]["groups"] for p in PHASES) for e in net.of(device)}


def kind(repo, device):
    folder = repo / "hq" / device
    return "fortinet" if (folder / "get-system-status.txt").exists() else "checkpoint_gaia" if (folder / "show-version-all.txt").exists() \
        else "cisco_ios"


@pytest.mark.parametrize("group, pfs, want", [
    ("19 20", "set pfs", ([19, 20], [19, 20])),             # bare: the data tunnel takes the first exchange's groups
    ("24", "set pfs group14", ([24], [14])),
    ("20", "", ([20], [])),                                 # no PFS: no exchange of its own
    (None, "set pfs group5", ([None], [5]))])                # no group line: nothing is guessed
def test_the_groups_of_a_cisco_ikev2_vpn(make, group, pfs, want):  # noqa: F811
    assert groups(make(hq_rtr=router(HQ, A, [(10, B, "10.9.0.1")], group, pfs)), HQ) == {"Tunnel10": want}


def test_the_groups_of_a_cisco_ikev1_vpn_come_from_the_isakmp_policies(make):  # noqa: F811
    text = (f"hostname {HQ}\ncrypto isakmp policy 10\n encryption aes 256\n group 2\ncrypto isakmp policy 20\n encryption aes 256\n"
            f"crypto map VPN 10 ipsec-isakmp\n set peer {B}\n set pfs group14\ninterface {EDGE}\n ip address {A} 255.255.255.0\n crypto map VPN\n")
    files = {CFG: text, "show-version.txt": "Cisco IOS XE Software, Version 17.9.4a\n"}
    assert groups(make(hq_rtr=files), HQ) == {f"VPN 10 on {EDGE}": ([2, None], [14])}         # policy 20 leaves its group out


@pytest.mark.parametrize("second, want", [("set dhgrp 14 5", [5, 14]), ("set pfs disable\n        set dhgrp 5", [])])
def test_the_groups_of_a_fortigate_vpn(make, second, want):  # noqa: F811
    files = forti(A, {"to-far": (C, "10.9.0.1", "10.9.0.2")}, one="none", two="none")
    files[P1] = files[P1].replace("set dhgrp 20", "set dhgrp 24 19")
    files[P2] = files[P2].replace("set pfs enable", "set pfs enable\n        " + second if "disable" not in second else second)
    first, data = groups(make(fw_01=files), "fw-01")["to-far"]
    assert first == [24, 19] and sorted(data) == want


@pytest.mark.parametrize("changes, want", [
    ((), ([20], [20])),
    ((("use-multiple-key-exchanges true", "use-multiple-key-exchanges false"), ("diffie-hellman-group group-20", "diffie-hellman-group group-2"),
      ("ike-p2-use-pfs true", "ike-p2-use-pfs false")), ([2], [])),
    ((("encryption-suite custom", "encryption-suite vpn-a"),), ([None], [None])),           # a ready-made suite does not name its groups
    ((("changed-since-policy-install false", "changed-since-policy-install true"),), ([None], [None]))])
def test_the_groups_of_a_check_point_vpn(make, changes, want):  # noqa: F811
    assert groups(make(cp_r8210=cp.gateway(*changes)), cp.CP) == {"PQC-fw-01": want}


# ---------- what the report says of them ----------
def test_a_group_nsa_wants_gone_is_something_to_do_now(make, audit):  # noqa: F811
    got = audit(pair(make, "24"), *answers("24"))[1]
    f, row = one(got)
    assert row["why"].endswith("It uses Diffie-Hellman group 24, which NSA wants replaced immediately and NIST no longer allows.")
    assert f["when"] == "You can do this now" and f["next_step"].startswith("Take group 24 out at both ends now, and use group 20 or 21 as a "
                                                                            "stopgap. ") and "ML-KEM" in f["next_step"]
    assert f["rank_step"] == 1 and "NSA and NIST:" in page_of(got) and classic.RULES["sources"]["nist"] in page_of(got)


def test_old_groups_nsa_does_not_name_are_put_on_nist_only(make, audit):  # noqa: F811
    f, row = one(audit(pair(make, "2 5 14"), *answers("2 5 14"))[1])
    assert "It allows Diffie-Hellman groups 2 and 5, which NIST no longer allows." in row["why"] and "NSA" not in row["why"]


def test_two_groups_keep_their_own_reasons(make, audit):  # noqa: F811
    _, row = one(audit(pair(make, "2 24"), *answers("2 24"))[1])
    assert "It uses Diffie-Hellman group 24, which NSA" in row["why"] and "It also uses Diffie-Hellman group 2, which NIST" in row["why"] \
        or "It uses Diffie-Hellman group 2, which NIST" in row["why"] and "It also uses Diffie-Hellman group 24, which NSA" in row["why"]


def test_p_256_and_curve25519_each_get_their_own_reason(make, audit):  # noqa: F811
    got = audit(pair(make, "19 31"), *answers("19 31"))[1]
    f, row = one(got)
    assert "group 19 (P-256), which NSA wants replaced quickly and NIST disallows after 2027" in row["why"]
    assert "group 31 (Curve25519), a type of elliptic curve NSA wants replaced quickly, though its statement does not name this one" in row["why"]
    assert "As a stopgap, move both ends from groups 19 and 31 to group 20 or 21 soon." in f["next_step"]


@pytest.mark.parametrize("both", [("20",), ("14",), ("21 24", "21")])
def test_an_approved_group_or_a_weak_one_only_one_end_allows_says_nothing(make, audit, both):  # noqa: F811
    got = audit(pair(make, *both), *[end(d, f"Tunnel10 to {ip}", "not configured", ike=f"group {g}", ipsec=OFF["ipsec"])
                                     for d, ip, g in ((HQ, B, both[0]), (BRANCH, A, both[-1]))])[1]
    f, row = one(got)
    assert "Diffie-Hellman" not in row["why"] + f["next_step"] + f["rank_reason"] and "NSA and NIST:" not in page_of(got)


def test_a_vpn_with_ml_kem_may_keep_its_group(make, audit):  # noqa: F811
    got = audit(pair(make, "19", pq=True), *[end(d, f"Tunnel10 to {ip}") for d, ip in ((HQ, B), (BRANCH, A))])[1]
    f, row = one(got)
    assert f["rank_step"] == 3 and "group 19" not in row["why"] + f["next_step"] + f["rank_reason"]


@lab.needs_excel
def test_the_workbook_has_the_groups_of_each_key_exchange(make, audit):  # noqa: F811
    row, = [r for r in lab.sheet(audit(pair(make, "19 20", pfs="set pfs group14"), *answers("19 20", "set pfs group14"))[1])
            if r["Use of encryption"] == "VPN"]
    assert "Diffie-Hellman group 19, 20\n" in row["Older key exchange or key in use"] and "Diffie-Hellman group 14\n" in \
        row["Older key exchange or key in use"]


# ---------- the order ----------
@pytest.mark.parametrize("cls, private, before", [
    ("now", "no", True), ("soon", "no", True), ("later", "no", False), (None, "no", False)])
def test_the_algorithm_goes_before_the_privacy_answer(cls, private, before):
    """'assuming algorithms and exposure are the same' (the NSA statement): only then does what the data is worth decide."""
    def f(name, cls, answer, crosses="yes"):
        said = {"class": cls, "say": "It allows X.", "fix": "Move."} if cls in ("now", "soon") else {"class": cls, "say": None, "fix": None}
        ends = [{"device": name, "judged": True, "ike_version": 2, "pre_shared_key": {"state": "off"}, "support": None, "stopgap": None,
                 "phases": {p: {"post_quantum": "not configured"} for p in PHASES}, "status": None, "settled_by": None}]
        return {"device": name, "use": "vpn", "name": name, "status": lab.readiness.findings.UNCONFIRMED, "post_quantum": "not configured",
                "settled_by": "x", "support": None, "classical": said, "vpn": {
                    "id": name, "ends": ends, "live": {}, "live_pre_shared_key": None, "protected": "no", "far_end": None, "prove_with": [],
                    "crosses": {"answer": crosses, "why": "w"}, "privacy": {"answer": answer}}}
    rank = lab.readiness.pqcrank.rank
    got = rank([f("strong", "later", "yes"), f("this", cls, private)], ["vpn"])
    assert (got[0]["name"] == "this") == before and got[0]["rank_step"] == 1
    inside = rank([f("strong", "later", "yes"), f("this", cls, private, "no")], ["vpn"])
    assert (inside[0]["name"] == "this") == (cls == "now")           # "immediately" holds inside too, "quickly" does not outrank a crossing link
    assert [x["name"] for x in rank([f("in", "now", "yes", "no"), f("out", "now", "no")], ["vpn"])] == ["out", "in"]


# ---------- SSH and keys ----------
def test_ssh_with_a_curve_stays_in_its_place_and_an_old_group_does_not():
    def f(text):
        return classic.of({"use": "ssh", "status": lab.readiness.findings.SUPPORTED, "post_quantum": "not configured"}, [], [text])
    soon = f(lab.KEX)
    assert soon["class"] == "soon" and soon["fix"] is None and soon["what"] == ["curve25519-sha256", "ecdh-sha2-nistp256"]
    assert f("set ssh server kex diffie-hellman-group1-sha1 off") is None and f("KEX Algorithms:diffie-hellman-group14-sha256") is None
    old = f("KEX Algorithms:ecdh-sha2-nistp256,diffie-hellman-group1-sha1")
    assert old["class"] == "now" and old["fix"].startswith("Take diffie-hellman-group1-sha1 out")


def test_every_saved_ssh_line_counts_not_only_the_quoted_one(make, audit):  # noqa: F811
    """The lab's Check Point, 2026-12-31: the answer quoted curve25519, and the config also turns P-256 on."""
    repo = make(cp_r8210=cp.gateway(), hq_rtr={**router(HQ, A, []), "show-ip-ssh.txt": lab.KEX + "\n"})
    platforms = lab.readiness.catalog.load_platforms()
    for name, kind_ in ((cp.CP, "checkpoint_gaia"), (HQ, "cisco_ios")):
        d = {"answer_for": lab.readiness.pqcdevices._answer_for(repo / "hq" / name, platforms[kind_]), "folder": str(repo / "hq" / name), "live_files": {}}
        got = classic.of({"use": "ssh", "status": lab.readiness.findings.SUPPORTED, "post_quantum": "not configured"}, [],
                         classic.ssh_lines(d, platforms[kind_]))
        assert got["what"] == ["curve25519-sha256", "ecdh-sha2-nistp256"], name
    page = page_of(audit(repo, lab.ssh(HQ, support=lab.support("26.1.1")))[1])
    assert "SSH on 2 devices also offers P-256 or a similar curve" in page


@pytest.mark.parametrize("kind, size, cls", [("DSA", 1024, "now"), ("RSA", 1024, "now"), ("RSA", 2048, None), ("ECDSA", 256, "soon"),
                                             ("ECDSA", 384, None), ("Ed25519", None, "soon"), ("ML-DSA-65", None, None), (None, None, None)])
def test_which_keys_are_on_the_list(kind, size, cls):
    assert (classic.key({"type": kind, "size": size}) or {}).get("class") == cls


def certificates(*keys):
    f = {"use": "certificates", "status": lab.readiness.findings.NOT_SUPPORTED, "device": "sw", "name": None}
    return classic.of(f, [{"name": n, "type": t, "size": s} for n, t, s in keys])


def test_a_dsa_key_goes_first_and_a_p_256_one_stays_with_the_certificates():
    place = lab.readiness.pqcrank._place
    base = {"use": "certificates", "status": lab.readiness.findings.NOT_SUPPORTED}
    dsa, curve, rsa = (certificates(k, ("web", "RSA", 2048)) for k in (("vty", "DSA", 1024), ("vty", "ECDSA", 256), ("vty", "RSA", 4096)))
    assert place({**base, "classical": dsa})[0] == 1 and "vty (DSA 1024) still uses it" in place({**base, "classical": dsa})[1]
    assert place({**base, "classical": curve})[0] == 5 and "before the end of 2027" in curve["fix"]
    assert rsa is None and place({**base, "classical": None})[0] == 5


def test_the_page_never_says_a_key_with_a_date_can_wait():
    def line(*rows):
        rep = {"date": "2026-12-31", "findings": [], "certificates": [{"device": "sw", "name": n, "type": t, "size": s, "expires": None}
                                                                      for n, t, s in rows]}
        return lab.readiness.pqcreport._certificates(rep, "workbook")
    assert "can wait" in line(("web", "RSA", 2048)) and "2027" not in line(("web", "RSA", 2048))
    said = line(("web", "ECDSA", 256), ("vty", "DSA", 1024))
    assert "can wait" not in said and "replace DSA now (vty on sw), any other by the end of 2027" in said
