# Tests for what a network of many devices needs: alike VPNs as one job, output that fits a screen, one answer for many
# devices. And a VPN with a pre-shared key in place of ML-KEM, which the audit itself tells people to set up. Seam: the
# skill's own command, on test_pqc_vpn.py's HAND-WRITTEN routers. Offline, clock pinned.
import json
import re
import sys

import pytest

import pqc_lab as lab
from test_pqc_vpn import A, B, BRANCH, C, HQ, OFF, THIRD, audit, cisco, end, make, page_of, sup, two_routers, vpns  # noqa: F401

SPOKES = {"spoke-1": "203.0.113.1", "spoke-2": "203.0.113.2", "spoke-10": "203.0.113.10"}
KEXES = "KEX Algorithms:curve25519-sha256,ecdh-sha2-nistp256"


def star(make):  # noqa: F811
    """A hub and three branches with no ML-KEM anywhere."""
    hub = cisco(HQ, A, [(n, ip, f"10.8.{n}.1") for n, ip in enumerate(SPOKES.values(), 1)], pq=False)
    return make(hq_rtr=hub, **{name.replace("-", "_"): cisco(name, ip, [(10, A, f"10.8.{n}.2")], pq=False)
                               for n, (name, ip) in enumerate(SPOKES.items(), 1)})


def answers(odd=None):
    """Every end's answer. odd: the branch whose settings do not match the hub's."""
    out = []
    for n, (name, ip) in enumerate(SPOKES.items(), 1):
        match = {"settings_match": {"answer": "no", "why": "one end offers group 14 only"}} if name == odd else {}
        out += [end(HQ, f"Tunnel{n} to {ip}", **OFF, **match), end(name, f"Tunnel10 to {A}", **OFF, **match)]
    return out


# ---------- alike VPNs are one job ----------
def test_vpns_that_need_the_same_step_are_one_thing_to_do(make, audit):  # noqa: F811
    code, got = audit(star(make), *answers())
    assert code == 0, got
    top = got["top_five"][0]
    assert top["what"] == f"3 VPNs, from {HQ} to spoke-1, spoke-2 and spoke-10" and len(top["keys"]) == 3
    assert top["next_step"].startswith(f"Turn on ML-KEM at {HQ}, spoke-1, spoke-2 and spoke-10 in both key exchanges.")
    assert "crosses the internet" in top["why"] and top["what"] in page_of(got)
    assert len(got["vpns"]) == 3 and not [i for i in got["top_five"][1:] if i["what"].startswith("VPN")]


def test_a_vpn_whose_settings_do_not_match_stays_its_own_item(make, audit):  # noqa: F811
    _, got = audit(star(make), *answers(odd="spoke-2"))
    todo = [i for i in got["top_five"] if "VPN" in i["what"]]
    assert sorted(len(i["keys"]) for i in todo) == [1, 2]
    alone, = [i for i in todo if len(i["keys"]) == 1]
    assert "spoke-2" in alone["what"] and alone["check_first"]
    assert not next(i for i in todo if len(i["keys"]) == 2)["check_first"]


def test_turning_on_ml_kem_comes_before_a_pre_shared_key_that_waits_for_it(make, audit):  # noqa: F811
    gap = {"stopgap": sup(HQ)}
    odd = [end(HQ, f"Tunnel1 to {SPOKES['spoke-1']}", can="no", **OFF, **gap), end("spoke-1", f"Tunnel10 to {A}", can="no", **OFF, **gap)]
    code, got = audit(star(make), *odd, *[a for a in answers()[2:]])
    assert code == 0, got
    first, second = [i for i in got["top_five"] if "VPN" in i["what"]]
    assert first["next_step"].startswith("Turn on ML-KEM") and "spoke-10" in first["what"]
    assert second["next_step"].startswith("Add a post-quantum pre-shared key") and "spoke-1 " in second["what"]


def test_a_placeholder_for_a_new_key_is_shown_and_a_real_one_is_not(make, audit):  # noqa: F811
    how = "In keyring `RING` add `ppk manual id P1 key <NEW-KEY>`, never key Planted4711Secret here."
    _, got = audit(star(make), *[{**a, "how": how} for a in answers()])
    assert "key <NEW-KEY>`" in got["top_five"][0]["how"][0]["how"] and "Planted4711" not in json.dumps(got) + page_of(got)


# ---------- a pre-shared key in place of ML-KEM ----------
def test_a_vpn_with_a_ppk_at_both_ends_is_set_up_and_not_proven(make, audit):  # noqa: F811
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False, ppk=True),
                branch_rtr=cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False, ppk=True))
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    assert code == 0, got
    row, (f,) = got["vpns"][0], vpns(got)
    assert row["today"] == "Set up, not proven" and "pre-shared key (PPK) is set" in row["why"]
    assert f["rank_step"] == 3 and f["when"] == "Check that it works" and "Later: Turn on ML-KEM" in f["next_step"]
    assert "1 has it set up but not proven in use" in got["verdict"] and "to change" not in got["verdict"]


def test_a_ppk_at_one_end_only_protects_nothing(make, audit):  # noqa: F811
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False, ppk=True),
                branch_rtr=cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    assert got["vpns"][0]["today"] == "No" and vpns(got)[0]["rank_step"] == 1


@pytest.mark.parametrize("required", [True, False])
def test_a_partner_that_may_connect_without_the_ppk_is_said_so(make, audit, required):  # noqa: F811
    router = cisco(HQ, A, [(10, C, "10.9.0.1")], pq=False, ppk=True)
    if not required:
        router = {k: v.replace(" required\n", "\n") for k, v in router.items()}
    _, got = audit(make(hq_rtr=router), end(HQ, f"Tunnel10 to {C}", **OFF))
    row, (f,) = got["vpns"][0], vpns(got)
    assert (row["today"], f["rank_step"]) == (("Set up, not proven", 3) if required else ("No", 1))
    assert all(("without it can still connect" in said) is not required for said in (row["why"], f["rank_reason"]))


def optional(router):
    return {k: v.replace(" required\n", "\n") for k, v in router.items()}


@pytest.mark.parametrize("ppk, today, step", [(True, "Set up, not proven", 3), (False, "No", 1)])
def test_an_optional_ppk_counts_only_when_both_ends_have_it(make, audit, ppk, today, step):  # noqa: F811
    hq, far = (optional(cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False, ppk=True)),
               optional(cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False, ppk=ppk)))
    _, got = audit(make(hq_rtr=hq, branch_rtr=far), end(HQ, f"Tunnel10 to {B}", **OFF), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    row, (f,) = got["vpns"][0], vpns(got)
    assert (row["today"], f["rank_step"]) == (today, step)
    assert all(("without it can still connect" in said) is not ppk for said in (row["why"], f["rank_reason"]))


def test_a_far_end_outside_this_run_counts_when_its_saved_config_has_the_ppk(make, audit):  # noqa: F811
    repo = make(hq_rtr=optional(cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False, ppk=True)),
                branch_rtr=optional(cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False, ppk=True)))
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF), argv=["--device", HQ])
    row, (f,) = got["vpns"][0], vpns(got)
    assert (row["today"], f["rank_step"]) == ("Set up, not proven", 3) and f"is set at {BRANCH} and {HQ}" in row["why"].replace(
        f"{HQ} and {BRANCH}", f"{BRANCH} and {HQ}")


# ---------- what is set up and lacks only proof ----------
def test_a_check_far_down_the_list_is_still_named_on_the_page(make, audit):  # noqa: F811
    """Fourteen unprotected VPNs come before the one that is set up, so it is past the last row of the page's tables."""
    far = {f"spoke-{n}": f"203.0.113.{n}" for n in range(1, 15)}
    hub = cisco(HQ, A, [(n, ip, f"10.8.{n}.1") for n, ip in enumerate(far.values(), 1)], pq=False)
    odd, said = {"settings_match": {"answer": "no", "why": "one end offers group 14 only"}}, []
    for n, (name, ip) in enumerate(far.items(), 1):
        said += [end(HQ, f"Tunnel{n} to {ip}", **OFF, **odd), end(name, f"Tunnel10 to {A}", **OFF, **odd)]
    repo = make(hq_rtr=hub, third_rtr=cisco(THIRD, C, [(5, "192.0.2.31", "10.6.0.1")]), **{
        name.replace("-", "_"): cisco(name, ip, [(10, A, f"10.8.{n}.2")], pq=False) for n, (name, ip) in enumerate(far.items(), 1)})
    code, got = audit(repo, *said, end(THIRD, "Tunnel5 to 192.0.2.31"))
    assert code == 0, got
    what = [i["what"] for i in got["top_five"] + got["after_those"]]
    at = next(n for n, w in enumerate(what) if THIRD in w and "VPN" in w)
    page = re.sub(r"<[^>]+>", "", page_of(got))
    assert at >= 13 and "Check that it works: " in page and what[at] in page.split("Check that it works: ")[-1]


# ---------- output that fits, answers that repeat ----------
def switches(count, release="17.12.5"):
    files = {"show-version.txt": f"Cisco IOS XE Software, Version {release}\n", "show-ip-ssh.txt": f"SSH Enabled - version 2.0\n{KEXES}\n",
             "show-running-config-view-full.txt": "hostname SW\nip ssh version 2\n"}
    return {f"sw_{n:02}": files for n in range(count)}


def printed(monkeypatch, capsys, repo, *argv):
    monkeypatch.setattr(sys, "argv", ["readiness.py", "run", "--repo", str(repo), "--folder", str(repo.parent / "pqc"), *argv])
    lab.readiness.main()
    return capsys.readouterr().out


def test_the_first_pass_of_many_devices_fits_a_screen_and_keeps_the_rest_in_a_file(make, monkeypatch, capsys):  # noqa: F811
    lab.serve(monkeypatch)
    out = printed(monkeypatch, capsys, make(**switches(40), hq_rtr=two_routers()["hq_rtr"]))
    got = json.loads(out)
    assert len(out) < 30000 and len(got["devices"]) == 41
    assert got["platforms"]["cisco_ios"]["look_in"]["ssh"]["show ip ssh"] == "show-ip-ssh.txt"
    row = next(d for d in got["devices"] if d["name"] == HQ)
    assert row["vpns"] == 1 and "show ip ssh" in row["not_saved"]
    whole = json.loads(open(got["first_pass"], encoding="utf-8").read())
    assert next(d for d in whole["devices"] if d["name"] == HQ)["vpns"][0]["name"] == f"Tunnel10 to {B}"


def ssh(release="17.12.5", **who):
    return lab.ssh(evidence=[{"file": "show-ip-ssh.txt", "text": KEXES}], support=lab.support(release), **who)


def many():
    return {k: v for k, v in ssh(device="any").items() if k != "device"}


def test_one_answer_for_several_devices_is_checked_on_each(make, audit):  # noqa: F811
    names = [f"sw-{n:02}" for n in range(3)]
    repo = make(**switches(3))
    code, got = audit(repo, *[ssh(device=n) for n in names])
    each = [(f["device"], f["status"], f["evidence"]) for f in got["findings"] if f["use"] == "ssh"]
    (repo.parent / "network-pqc-readiness" / "findings.json").unlink()
    code, got = audit(repo, {**many(), "devices": names}, leave_out=[(n, "ssh") for n in names])
    assert code == 0 and [(f["device"], f["status"], f["evidence"]) for f in got["findings"] if f["use"] == "ssh"] == each
    (repo / "hq" / "sw-01" / "show-ip-ssh.txt").write_text("SSH Disabled\n", encoding="utf-8")
    code, got = audit(repo, {**many(), "devices": names}, leave_out=[(n, "ssh") for n in names])
    assert code == 1 and {r["device"] for r in got["rejected"]} == {"sw-01"}


def test_what_the_last_pass_prints_leaves_each_finding_to_the_file(make, audit, monkeypatch, capsys):  # noqa: F811
    repo = make(**switches(2))
    audit(repo)
    monkeypatch.setattr(sys, "argv", ["readiness.py", "run", "--repo", str(repo), "--judged"])
    lab.readiness.main()
    got = json.loads(capsys.readouterr().out)
    assert got["status"] == "done" and "findings" not in got and "certificates" not in got and "vpns" in got
    assert re.search(r"\.json$", got["report"]["json"]) and json.loads(open(got["report"]["json"], encoding="utf-8").read())["findings"]


def test_what_waits_for_output_names_the_uses_that_matter_most(make, audit):  # noqa: F811
    _, got = audit(make(**switches(1)))
    row, = got["to_collect"]
    text = re.sub(r"<[^>]+>", "", page_of(got))
    assert row["uses"][:2] == ["VPN", "SSH"] and f"sw-00: VPN, SSH and {len(row['uses']) - 2} more uses" in text
