# Tests for what an engineer reads about one finding: when it can be fixed, the next step, how to do it, and what to
# check first. Seam: the skill's own command, on test_pqc_vpn.py's HAND-WRITTEN routers and firewall. Offline, clock pinned.
import pytest

import pqc_lab as lab
from test_pqc_vpn import A, B, BRANCH, C, FW, HQ, OFF, audit, cisco, end, forti, fw_end, make, page_of, sup, two_routers, vpns  # noqa: F401

NOW, UPGRADE, WAIT = "You can do this now", "Upgrade first", "Wait for the vendor"


def item(got, key):
    return next(i for i in got["top_five"] + got["after_those"] if key in i["keys"])


def old_pair(make, audit, *gaps, can="no", **more):  # noqa: F811
    """A VPN between two routers without ML-KEM, where neither running release has it. gaps: the stopgap answer of each end."""
    ends = [end(d, f"Tunnel10 to {far}", can=can, **OFF, **({"stopgap": g} if g else {}), **more)
            for d, far, g in zip((HQ, BRANCH), (B, A), gaps)]
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False), branch_rtr=cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False))
    code, got = audit(repo, *ends)
    assert code == 0, got
    f, = vpns(got)
    return f, got


def test_a_stopgap_that_works_today_comes_before_waiting(make, audit):  # noqa: F811
    f, got = old_pair(make, audit, sup(HQ), sup(BRANCH))
    assert f["when"] == NOW and f["next_step"].startswith("Add a post-quantum pre-shared key (PPK) at both ends now")
    assert "Later: " in f["next_step"] and "No release has it yet" in f["next_step"]
    assert got["vpns"][0]["today"] == "No" and got["vpns"][0]["why"] == "Neither end has ML-KEM."


def test_without_a_stopgap_the_answer_is_wait_and_who_to_ask(make, audit):  # noqa: F811
    f, _ = old_pair(make, audit, sup(HQ, "no"), sup(BRANCH, "no"))
    assert f["when"] == WAIT and "Ask the vendor when it comes" in f["next_step"]


def test_ml_kem_that_can_be_turned_on_today_is_said_so(make, audit):  # noqa: F811
    f, got = old_pair(make, audit, None, None, can="yes", how="In proposal `PROP` add `pqc mlkem768`.")
    assert f["when"] == NOW and f["next_step"] == f"Turn on ML-KEM at {BRANCH} and {HQ} in both key exchanges. " \
                                                 "The running release supports it."
    top = item(got, f["key"])
    assert top["how"] == [{"device": f"{BRANCH} and {HQ}", "how": "In proposal `PROP` add `pqc mlkem768`."}]
    assert "In proposal <code>PROP</code> add <code>pqc mlkem768</code>." in page_of(got)
    row = next(r for r in lab.sheet(got) if r["Use of encryption"] == "VPN")
    assert row["When"] == NOW and "pqc mlkem768" in row["How"]


def test_an_ikev1_vpn_is_never_told_to_move_to_plain_ikev2(make, audit):  # noqa: F811
    """RFC 8784, section 1: IKEv1 mixes a strong shared key into the encryption, IKEv2 does not."""
    fw = forti(B, {"to-old": (C, "10.9.0.2", "10.9.0.1")}, one="none", two="none")
    phase1 = next(n for n in fw if "phase1" in n)
    fw[phase1] = fw[phase1].replace("set ike-version 2", "set ike-version 1")
    answer = fw_end(f"to-old to {C}", "none", "none", ("not configured", "not configured"))
    code, got = audit(make(fw_01=fw), answer)
    assert code == 0, got
    f, = vpns(got)
    assert f["when"] == NOW and "agree on a new key with the owner of " + C in f["next_step"]
    assert "IKEv2 on its own would be weaker" in f["next_step"] and "older IKEv1" in got["vpns"][0]["why"]
    # the key only holds when the rest is strong too, so those settings come before it
    settings, key = f["next_step"].index("main mode, AES-256 and SHA-256 or better"), f["next_step"].index("agree on a new key")
    assert settings < key and "aggressive mode" in f["next_step"] and len(f["next_step"].split()) < 110


def test_settings_that_do_not_match_are_said_before_the_change(make, audit):  # noqa: F811
    why = "hq-rtr offers aes-gcm-256, branch-rtr only aes-cbc-128"
    f, got = old_pair(make, audit, sup(HQ), sup(BRANCH), settings_match={"answer": "no", "why": why})
    first = item(got, f["key"])["check_first"]
    assert "may not come up again" in first and why in first
    assert page_of(got).index("Check first:") < page_of(got).index("Do:</strong>")


@pytest.mark.parametrize("change, reason", [
    ({"how": ""}, "say how to fix it"), ({"how": "x" * 401}, "keep it to 400"),
    ({"settings_match": None}, "compare the saved settings"), ({"settings_match": {"answer": "no"}}, "needs why")])
def test_an_answer_without_how_or_the_comparison_is_rejected(make, audit, change, reason):  # noqa: F811
    hq, far = end(HQ, f"Tunnel10 to {B}", **OFF), end(BRANCH, f"Tunnel10 to {A}", **OFF)
    code, got = audit(make(**two_routers(pq=False)), {**hq, **change}, far)
    assert code == 1 and reason in lab.reasons(got, HQ, "vpn")


def test_all_missing_output_is_one_thing_to_do_and_listed_by_device(make, audit):  # noqa: F811
    code, got = audit(make(**two_routers()), end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))
    assert code == 0, got
    collect = [i for i in got["top_five"] + got["after_those"] if i["when"] == "Settle this first"]
    assert len(collect) == 1 and collect[0]["what"] == f"Collect missing output from {BRANCH} and {HQ}"
    assert {r["device"] for r in got["to_collect"]} == {HQ, BRANCH} and all(r["settle_with"] for r in got["to_collect"])
    assert all(len(r["uses_of"]) == len(r["settle_with"]) and {u for x in r["uses_of"] for u in x} == set(r["uses"]) for r in got["to_collect"])


# ---------- a vendor page that nobody could read ----------
def test_a_page_the_model_could_not_read_sends_the_engineer_there(make, audit):  # noqa: F811
    """The config still says that ML-KEM is off, and the vendor is not called silent."""
    closed = {"answer": "nothing found", "pages_not_read": [lab.SSH_PAGE]}
    support = {"release": "26.1.1", "running": closed, "first_release": closed,
               "planned": {"answer": "nothing found", "pages_not_read": [lab.BLOG]}}
    f, got = old_pair(make, audit, None, None, support=support)
    assert f["when"] == "Look it up first" and f"Open {lab.SSH_PAGE}" in f["next_step"] and "Ask the vendor" not in f["next_step"]
    assert got["vpns"][0]["today"] == "No" and "Could not be read during this audit" in page_of(got)


def test_a_vpn_the_config_shows_is_never_answered_unconfirmed(make, audit):  # noqa: F811
    hq = {"device": HQ, "use": "vpn", "name": f"Tunnel10 to {B}", "answer": "unconfirmed", "reasoning": "No page could be read.",
          "settled_by": "Cisco's page."}
    code, got = audit(make(**two_routers(pq=False)), hq, end(BRANCH, f"Tunnel10 to {A}", **OFF))
    assert code == 1 and "pages_not_read" in lab.reasons(got, HQ, "vpn")


def test_a_release_the_network_runs_is_not_planned(make, audit):  # noqa: F811
    """'Already out in 26.1' as planned made the report say to wait for a release that is out."""
    first = {"answer": "26.1", "sources": [lab.source(lab.ONLY_26_1, lab.SSH_PAGE)]}
    old = {"release": "17.12.4", "running": {"answer": "no", "sources": first["sources"]}, "first_release": first,
           "planned": {"answer": "Already out in 26.1", "sources": first["sources"]}}
    files = two_routers(pq=False)
    files["branch_rtr"]["show-version.txt"] = "Cisco IOS XE Software, Version 17.12.4\n"
    gap = {"stopgap": sup(HQ, "no")}, {"stopgap": {**sup(BRANCH, "no"), "release": "17.12.4"}}
    ends = (end(HQ, f"Tunnel10 to {B}", **gap[0]), {**end(BRANCH, f"Tunnel10 to {A}", **OFF, **gap[1]), "support": old})
    ws = make(**files)
    code, got = audit(ws, *ends)
    assert code == 1 and "release 26.1 is out" in lab.reasons(got, BRANCH, "vpn")
    old["planned"] = {"answer": "nothing found", "pages_checked": [lab.BLOG]}
    code, got = audit(ws, *ends)
    assert code == 0, got
    assert vpns(got)[0]["when"] == UPGRADE and f"Upgrade {BRANCH} to release 26.1 or later" in vpns(got)[0]["next_step"]
