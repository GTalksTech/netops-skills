# Tests for the privacy question and the ranking (issue #113). Seam: the skill's own command (pqc_lab.command),
# and the inventory it writes. The configs are HAND-WRITTEN, from test_pqc_vpn.py and here. Offline, clock pinned.
import json
import random
from pathlib import Path

import pytest
import yaml

import pqc_lab as lab
import test_pqc_vpn as vpn
from test_pqc_vpn import A, B, BRANCH, C, CFG, FW, HQ, OFF, PAGE, THIRD, cisco, end, make  # noqa: F401  (make: a fixture)

HQ_BRANCH = f"{BRANCH}/Tunnel10 <-> {HQ}/Tunnel10"
HQ_FAR = f"{HQ}/Tunnel20 <-> {C}"
ASK = "Must the data on this VPN stay private for more than 5 years?"


@pytest.fixture
def skill(monkeypatch, capsys):
    """skill(repo, *findings) runs a whole new audit up to the first question or the report; skill.go(repo,
    *flags) runs the second pass again."""
    monkeypatch.setitem(lab.PAGES, PAGE, "made-up-fortios-notes.html")
    lab.serve(monkeypatch)

    def go(repo, *argv, code=0):
        got_code, got, err = lab.command(monkeypatch, capsys, "--repo", repo, "--folder", repo.parent / "network-pqc-readiness", *argv)
        assert got_code == code, (err, got and got.get("rejected"), got)
        return got if code == 0 else err

    def run(repo, *found, argv=()):
        first = go(repo, *argv)
        run.first = first
        done = {(f["device"], f["use"]) for f in found}
        rest = [{"device": d["name"], "use": a["use"], "answer": "not in use", "reasoning": "Searched.",
                 "absent": [{"file": next(x["file"] for x in a["look_in"] if x["saved"] and x["file"] != "show.txt"),
                             "text": "words that are not there"}]}
                if any(x["saved"] and x["file"] != "show.txt" for x in a["look_in"]) and a["use"] != "vpn" else
                {"device": d["name"], "use": a["use"], "answer": "unconfirmed", "reasoning": "Not in this test.", "settled_by": "Nothing."}
                for d in first["devices"] for a in d["answer_for"] if (d["name"], a["use"]) not in done]
        pairs = [{"device": d["name"], "first_release": "nothing found",
                  "pages_checked": [PAGE if d["name"] == FW else lab.SSH_PAGE]} for d in first["devices"]]
        Path(first["findings_file"]).write_text(json.dumps({"model_releases": pairs, "findings": list(found) + rest}), encoding="utf-8")
        return go(repo, "--judged", *argv)
    run.go = go
    return run


def by_vpn(got):
    assert got["status"] == "done", got
    return {f["vpn"]["id"]: f for f in got["findings"] if f.get("vpn")}


def privacy(got):
    return {i: f["vpn"]["privacy"]["answer"] for i, f in by_vpn(got).items()}


def inventory(repo):
    return (repo / "inventory.yaml").read_bytes().decode()


def saved(repo):
    return {frozenset(v["ends"]): v["private_over_5_years"] for v in yaml.safe_load(inventory(repo)).get("vpns") or []}


def two_vpns(make):  # noqa: F811
    """hq-rtr with one VPN to branch-rtr and one to an address outside the inventory. None is protected."""
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1"), (20, C, "10.8.0.1")], pq=False),
                branch_rtr=cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False))
    return repo, [end(HQ, f"Tunnel10 to {B}", **OFF), end(HQ, f"Tunnel20 to {C}", **OFF), end(BRANCH, f"Tunnel10 to {A}", **OFF)]


# ---------- asking, saving and changing ----------
def test_every_vpn_is_asked_about_once_and_the_approved_answers_are_saved(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    text = "# kept by hand\r\n" + inventory(repo).replace("\n", "\r\n") + "# the end\r\n"
    (repo / "inventory.yaml").write_bytes(text.encode())
    skill.go(repo)                                              # saves the folder choice first
    text = inventory(repo)
    ask = skill(repo, *found)
    assert ask["status"] == "question" and ask["question"].startswith(ASK)
    numbers = {v["id"]: v["number"] for v in ask["vpns"]}
    assert set(numbers) == {HQ_BRANCH, HQ_FAR}
    assert all(i in ask["question"] for i in numbers)

    show = skill.go(repo, "--judged", "--private-yes", numbers[HQ_BRANCH], "--private-no", "rest")
    assert show["status"] == "question" and str(repo / "inventory.yaml") in show["question"] and inventory(repo) == text
    assert '+   - {ends: ["branch-rtr/Tunnel10", "hq-rtr/Tunnel10"], private_over_5_years: "yes"}' in show["lines"]

    got = skill.go(repo, "--judged", "--save-privacy")
    added = "".join(x[2:] + "\r\n" for x in show["lines"])
    assert inventory(repo) == text + added and got["privacy"]["saved_lines"] == show["lines"]
    assert saved(repo) == {frozenset([f"{BRANCH}/Tunnel10", f"{HQ}/Tunnel10"]): "yes", frozenset([f"{HQ}/Tunnel20", C]): "no"}
    assert set(privacy(got).values()) == {"yes", "no"}

    again = skill(repo, *found)                                 # a whole new audit: no question
    assert privacy(again) == privacy(got) and by_vpn(again)[HQ_BRANCH]["vpn"]["privacy"]["from"] == "inventory"
    assert len(skill.first["privacy_saved"]) == 2


def test_a_saved_answer_can_be_changed(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    skill(repo, *found)
    skill.go(repo, "--judged", "--private-yes", "rest")
    skill.go(repo, "--judged", "--save-privacy")
    path = repo / "inventory.yaml"
    path.write_text(inventory(repo).replace('private_over_5_years: "yes"}', 'private_over_5_years: "yes"}  # ask Sam', 1), encoding="utf-8")
    ask = skill.go(repo, "--judged", "--change-privacy")
    assert "(now: yes)" in ask["question"] and len(ask["vpns"]) == 2
    n = next(v["number"] for v in ask["vpns"] if v["id"] == HQ_BRANCH)
    show = skill.go(repo, "--judged", "--change-privacy", "--private-no", n)
    assert [x[0] for x in show["lines"]] == ["-", "+"]
    before = inventory(repo)
    got = skill.go(repo, "--judged", "--change-privacy", "--save-privacy")
    assert privacy(got)[HQ_BRANCH] == "no" and sorted(privacy(got).values()) == ["no", "yes"]
    assert sum(a != b for a, b in zip(before.splitlines(), inventory(repo).splitlines())) == 1 and "# ask Sam" in inventory(repo)


def test_no_to_saving_writes_nothing_and_the_answer_counts_in_this_audit_only(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    skill(repo, *found)
    before = inventory(repo)
    skill.go(repo, "--judged", "--private-no", "1,2")
    got = skill.go(repo, "--judged", "--no-save-privacy")
    assert set(privacy(got).values()) == {"no"} and inventory(repo) == before
    assert set(privacy(skill.go(repo, "--judged")).values()) == {"no"}      # the same audit: not asked again
    assert skill(repo, *found)["status"] == "question"                       # a new one: asked, nothing was saved


def test_an_approval_writes_only_lines_the_user_saw(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    skill(repo, *found)
    before = inventory(repo)
    assert skill.go(repo, "--judged", "--save-privacy")["question"].startswith(ASK)
    assert skill.go(repo, "--judged", "--private-yes", "1", "2", "--save-privacy")["lines"]       # shown first
    changed = skill.go(repo, "--judged", "--private-no", "1", "--save-privacy")                     # another answer: shown again
    assert changed["status"] == "question" and any('"no"' in x for x in changed["lines"]) and inventory(repo) == before


def test_nobody_answers_and_the_audit_finishes(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    skill(repo, *found)
    before = inventory(repo)
    got = skill.go(repo, "--judged", "--skip-privacy")
    assert set(privacy(got).values()) == {None} and {f["rank_step"] for f in by_vpn(got).values()} == {1}
    assert len(got["privacy"]["not_answered"]) == 2 and inventory(repo) == before
    assert all("Nobody answered" in f["rank_reason"] for f in by_vpn(got).values())
    assert "not answered, so it ranks as yes" in vpn.page_of(got)
    assert skill.go(repo, "--judged")["status"] == "done"


def test_not_sure_ranks_as_yes(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    ask = skill(repo, *found)
    n = next(v["number"] for v in ask["vpns"] if v["id"] == HQ_BRANCH)
    skill.go(repo, "--judged", "--private-not-sure", n, "--private-no", "rest")
    got = by_vpn(skill.go(repo, "--judged", "--save-privacy"))
    assert got[HQ_BRANCH]["rank_step"] == 1 and "Nobody is sure" in got[HQ_BRANCH]["rank_reason"]
    assert [f["rank_step"] for i, f in got.items() if i != HQ_BRANCH] == [2]
    assert "not sure" in saved(repo).values()


@pytest.mark.parametrize("flags", [("--private-yes", "9"), ("--private-yes", "1", "--private-no", "1"),
                                   ("--private-yes", "rest", "--private-no", "rest")])
def test_answers_that_name_no_vpn_or_one_twice_are_refused(make, skill, flags):  # noqa: F811
    repo, found = two_vpns(make)
    skill(repo, *found)
    assert "privacy" in skill.go(repo, "--judged", *flags, code=2)


def test_numbers_without_an_open_question_are_refused(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    skill(repo, *found)
    skill.go(repo, "--judged", "--skip-privacy")
    assert "--change-privacy" in skill.go(repo, "--judged", "--private-yes", "1", code=2)


def test_an_inventory_that_cannot_be_edited_is_left_alone_and_the_audit_finishes(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    path = repo / "inventory.yaml"
    skill.go(repo)
    path.write_text(json.dumps(yaml.safe_load(inventory(repo))), encoding="utf-8")         # one flow mapping
    before = inventory(repo)
    skill(repo, *found)
    got = skill.go(repo, "--judged", "--private-yes", "rest")
    assert set(privacy(got).values()) == {"yes"} and inventory(repo) == before
    assert any("were not saved" in n and "by hand" in n for n in got["notes"])


# ---------- an answer outlives the VPN's id ----------
def say(repo, *vpns):
    text = "vpns:\n" + "".join(f'  - {{ends: ["{a}", "{b}"], private_over_5_years: {v}}}\n' for a, b, v in vpns)
    (repo / "inventory.yaml").write_text(inventory(repo) + text, encoding="utf-8")


def test_an_answer_saved_before_the_far_end_was_known_still_counts(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    say(repo, (f"{HQ}/Tunnel10", B, "no"), (f"{HQ}/Tunnel20", C, "yes"))         # unquoted: YAML reads a boolean
    got = skill(repo, *found)
    assert privacy(got)[HQ_BRANCH] == "no"


def test_an_answer_for_another_far_end_or_two_that_disagree_is_not_used(make, skill):  # noqa: F811
    repo, found = two_vpns(make)
    say(repo, (f"{HQ}/Tunnel20", "192.0.2.77", "no"), (f"{HQ}/Tunnel10", B, "no"), (f"{BRANCH}/Tunnel10", A, "yes"))
    assert len(skill(repo, *found)["vpns"]) == 2
    skill.go(repo, "--judged", "--private-yes", "rest")
    skill.go(repo, "--judged", "--save-privacy")
    assert privacy(skill(repo, *found)) == {HQ_BRANCH: "yes", HQ_FAR: "yes"}
    assert len(saved(repo)) == 4                                # no second row for a VPN that had one


@pytest.mark.parametrize("spokes, asked", [((BRANCH,), 0), ((BRANCH, THIRD), 2)])
def test_an_any_peer_answer_covers_one_paired_vpn_and_never_two(make, skill, spokes, asked):  # noqa: F811
    own = {BRANCH: B, THIRD: C}
    repo = make(hq_rtr=cisco(HQ, A, [(1, None, "10.9.0.1")], pq=False),
                **{n.replace("-", "_"): cisco(n, own[n], [(2, A, f"10.9.0.{i}")], pq=False) for i, n in enumerate(spokes, 2)})
    say(repo, (f"{HQ}/Tunnel1", "any peer", "no"))
    got = skill(repo, end(HQ, "Tunnel1, any peer", **OFF), *[end(n, f"Tunnel2 to {A}", **OFF) for n in spokes])
    if asked:
        assert len(got["vpns"]) == asked
    else:
        assert privacy(got) == {f"{BRANCH}/Tunnel2 <-> {HQ}/Tunnel1": "no"}


# ---------- the ranking ----------
def lab_network(make):  # noqa: F811
    """Findings for every step. hq-rtr and fw-01 face the internet, and fw-01 lets SSH in there. third-rtr
    has private addresses only, and all of its VPNs have ML-KEM."""
    fw = vpn.forti(B, {})
    fw["show.txt"] = fw["show.txt"].replace("        set ip", "        set allowaccess ping ssh\n        set ip")
    fw["show-full-configuration-system-global.txt"] = "config system global\n    set admin-sport 443\nend\n"
    fw["show-full-configuration-system-ssh-config.txt"] = "config system ssh-config\n    set ssh-kex-algo curve25519-sha256\nend\n"
    hq = cisco(HQ, A, [(10, C, "10.9.0.1"), (20, "192.0.2.10", "10.8.0.1")], pq=False)
    hq[CFG] += "snmp-server group OPS v3 priv\nip ssh version 2\n"
    third = cisco(THIRD, "10.1.1.1", [(5, "10.1.1.2", "10.6.0.1"), (30, "10.1.1.3", "10.7.0.1")])
    third[CFG] = third[CFG].replace("interface Tunnel30\n", "interface Tunnel30\n description only inside the data center\n")
    hq["show-ip-ssh.txt"] = third["show-ip-ssh.txt"] = lab.KEX + "\n"
    repo = make(hq_rtr=hq, third_rtr=third, fw_01=fw)
    ssh = {"device": HQ, "use": "ssh", "answer": "found", "post_quantum": "not configured", "reasoning": "No ML-KEM.", "how": "Turn ML-KEM on.",
           "evidence": [{"file": "show-ip-ssh.txt", "text": lab.KEX}], "support": vpn.sup(HQ)}
    fw_ssh = {**ssh, "device": FW, "support": vpn.sup(FW),
              "evidence": [{"file": "show-full-configuration-system-ssh-config.txt", "text": "set ssh-kex-algo curve25519-sha256"}]}
    inside = {"answer": "no", "evidence": [{"file": CFG, "text": "description only inside the data center"}]}
    snmp = {"device": HQ, "use": "snmpv3", "answer": "found", "post_quantum": "not needed", "reasoning": "Shared keys.",
            "evidence": [{"file": CFG, "text": "snmp-server group OPS v3 priv"}]}
    keys = {"device": HQ, "use": "certificates", "answer": "unconfirmed", "reasoning": "Not read.", "settled_by": "Read them."}
    no_vpn = {"device": FW, "use": "vpn", "answer": "not in use", "reasoning": "Empty.", "absent": [{"file": vpn.P1, "text": "edit "}]}
    return repo, [ssh, {**ssh, "device": THIRD}, fw_ssh, snmp, keys, no_vpn, end(HQ, f"Tunnel10 to {C}", **OFF), end(HQ, "Tunnel20 to 192.0.2.10", **OFF),
                  end(THIRD, "Tunnel30 to 10.1.1.3", crosses=inside), end(THIRD, "Tunnel5 to 10.1.1.2")]


def ranked(got):
    return [(f["rank_step"], f["device"], f["use"], f["name"]) for f in got["findings"] if f["rank"]]


def test_the_ranking_follows_the_five_steps_and_two_runs_agree(make, skill):  # noqa: F811
    repo, found = lab_network(make)
    say(repo, (f"{HQ}/Tunnel10", C, "yes"), (f"{HQ}/Tunnel20", "192.0.2.10", "no"), (f"{THIRD}/Tunnel30", "10.1.1.3", "yes"),
        (f"{THIRD}/Tunnel5", "10.1.1.2", "yes"))
    got = skill(repo, *found)
    tests = {(HQ, "vpn"), (THIRD, "vpn"), (HQ, "ssh"), (FW, "ssh"), (THIRD, "ssh"), (HQ, "certificates")}
    assert [r for r in ranked(got) if r[1:3] in tests] == [
        (1, HQ, "vpn", f"Tunnel10 to {C}"), (2, FW, "ssh", None), (2, HQ, "ssh", None), (2, HQ, "vpn", "Tunnel20 to 192.0.2.10"),
        (3, THIRD, "vpn", "Tunnel5 to 10.1.1.2"), (4, THIRD, "ssh", None), (4, THIRD, "vpn", "Tunnel30 to 10.1.1.3"),
        (5, HQ, "certificates", None)]
    ranks = [f["rank"] for f in got["findings"]]
    n = len(ranked(got))
    assert ranks == list(range(1, n + 1)) + [None] * (len(ranks) - n) and all(f["rank_reason"] for f in got["findings"])
    assert next(f["rank"] for f in got["findings"] if (f["device"], f["use"]) == (HQ, "snmpv3")) is None        # no change needed
    why = {(f["device"], f["name"]): f["rank_reason"] for f in got["findings"]}
    assert "What it crosses is not known" in why[THIRD, "Tunnel5 to 10.1.1.2"] and "stays inside" in why[THIRD, "Tunnel30 to 10.1.1.3"]
    page = vpn.page_of(got)
    assert page.index(f"Tunnel10 to {C}") < page.index("Tunnel20 to 192.0.2.10") < page.index("Tunnel5 to 10.1.1.2")
    # certificates never fill the top five, and the workbook has every finding in the same order
    assert not any("ertificates" in i["what"] for i in got["top_five"])
    assert [int(r["Order"]) if r["Order"] else None for r in lab.sheet(got)] == ranks

    path = Path(skill.first["findings_file"])
    for seed in range(4):
        doc = json.loads(path.read_text(encoding="utf-8"))
        random.Random(seed).shuffle(doc["findings"])
        path.write_text(json.dumps(doc), encoding="utf-8")
        again = skill.go(repo, "--judged")
        assert [(f["rank"], f["rank_reason"], f["device"], f["use"], f["name"]) for f in again["findings"]] == \
            [(f["rank"], f["rank_reason"], f["device"], f["use"], f["name"]) for f in got["findings"]]


def test_ml_kem_in_only_the_first_key_exchange_is_not_ranked_as_exposed(make, skill):  # noqa: F811
    routers = {"hq_rtr": cisco(HQ, A, [(10, B, "10.9.0.1")]), "branch_rtr": cisco(BRANCH, B, [(10, A, "10.9.0.2")], pfs="set pfs group21")}
    repo = make(**routers)
    skill(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", two="not configured", ipsec="set pfs group21"))
    f = by_vpn(skill.go(repo, "--judged", "--skip-privacy"))[HQ_BRANCH]
    # the data tunnel's keys are made from the first key exchange (RFC 9370, section 2.2.2)
    assert f["rank_step"] == 3 and "stays protected" in f["rank_reason"] and f["when"] == "You can do this now"
    row, = skill.go(repo, "--judged", "--skip-privacy")["vpns"]
    assert row["today"] == "Partly" and BRANCH in row["why"]


def test_ml_kem_in_only_the_data_tunnel_or_at_one_end_ranks_as_unprotected(make, skill):  # noqa: F811
    routers = {"hq_rtr": cisco(HQ, A, [(10, B, "10.9.0.1")]), "branch_rtr": cisco(BRANCH, B, [(10, A, "10.9.0.2")], pq=False)}
    repo = make(**routers)
    skill(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", **vpn.OFF))
    got = skill.go(repo, "--judged", "--skip-privacy")
    f = by_vpn(got)[HQ_BRANCH]
    assert f["rank_step"] == 1 and "Only one end" in f["rank_reason"]
    assert got["vpns"][0]["today"] == "No" and f"{HQ} offers ML-KEM and {BRANCH} does not" in got["vpns"][0]["why"]


def test_a_vpn_that_fell_back_ranks_as_unprotected(make, skill):  # noqa: F811
    repo = make(vpn.live(kem=None, two=None), **vpn.two_routers())
    skill(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))
    f = by_vpn(skill.go(repo, "--judged", "--skip-privacy"))[HQ_BRANCH]
    assert f["status"] == "Configured, not confirmed" and f["rank_step"] == 1 and "Live output shows" in f["rank_reason"]


def test_a_confirmed_vpn_has_no_rank_and_an_unread_one_ranks_as_unprotected(make, skill):  # noqa: F811
    repo = make(vpn.live(), hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]), third_rtr=cisco(THIRD, C, [(5, "192.0.2.31", "10.6.0.1")]))
    unread = {"device": THIRD, "use": "vpn", "answer": "unconfirmed", "reasoning": "Not read.", "settled_by": "Read it."}
    asked = skill(repo, end(HQ, f"Tunnel10 to {B}", **vpn.IN_USE), unread)
    assert [v["id"] for v in asked["vpns"]] == [f"{THIRD}/Tunnel5 <-> 192.0.2.31"]      # the protected one is not asked about
    got = by_vpn(skill.go(repo, "--judged", "--skip-privacy"))
    assert got[f"{HQ}/Tunnel10 <-> {B}"]["rank"] is None
    open_one = got[f"{THIRD}/Tunnel5 <-> 192.0.2.31"]
    assert open_one["rank_step"] == 1 and "not settled" in open_one["rank_reason"]


def test_unprotected_ssh_ranks_above_what_only_lacks_proof(make, skill):  # noqa: F811
    """Three routers face the internet: one has a VPN with ML-KEM, one ML-KEM for SSH, and one SSH without it."""
    on = "KEX Algorithms:mlkem768x25519-sha256,ecdh-sha2-nistp256"
    routers = {n: {**cisco(n, f"9.9.9.{i}", [(10, "8.8.4.4", "10.9.0.1")] if n == HQ else []), "show-ip-ssh.txt": text + "\n"}
               for i, (n, text) in enumerate(((HQ, on), (BRANCH, on), (THIRD, lab.KEX)), 1)}
    ssh = [{"device": n, "use": "ssh", "answer": "found", "reasoning": "Read.", "support": vpn.sup(n), "post_quantum": said, "how": "Turn ML-KEM on.",
            "evidence": [{"file": "show-ip-ssh.txt", "text": text}]}
           for n, said, text in ((HQ, "configured", on), (BRANCH, "configured", on), (THIRD, "not configured", lab.KEX))]
    repo = make(**{n.replace("-", "_"): f for n, f in routers.items()})
    skill(repo, end(HQ, "Tunnel10 to 8.8.4.4"), *ssh)
    got = skill.go(repo, "--judged", "--skip-privacy")
    tests = {(THIRD, "ssh"), (BRANCH, "ssh"), (HQ, "ssh"), (HQ, "vpn")}
    assert [r[:3] for r in ranked(got) if r[1:3] in tests] == [(2, THIRD, "ssh"), (3, BRANCH, "ssh"), (3, HQ, "ssh"), (3, HQ, "vpn")]
    assert next(i["when"] for i in got["top_five"] if "Tunnel10 to 8.8.4.4" in i["what"]) == "Check that it works"
    steps = {(r["Devices"], r["Use of encryption"]): r["Ranking step"] for r in lab.sheet(got)}
    assert steps[HQ, "VPN"] == "3. Links set up for post-quantum encryption, but not completely or not proven"


def test_any_use_ranks_as_crossing_when_a_saved_line_says_so(make, skill):  # noqa: F811
    hq = cisco(HQ, A, [])
    hq[CFG] = hq[CFG].replace("interface GigabitEthernet1\n", "interface GigabitEthernet1\n description MPLS carrier circuit\n")
    repo = make(hq_rtr=hq)
    macsec = {"device": HQ, "use": "macsec", "answer": "unconfirmed", "reasoning": "Not read.", "settled_by": "Read it."}
    step = {f["use"]: f["rank_step"] for f in skill(repo, macsec)["findings"]}
    assert step["macsec"] == 4 and step["vpn"] == 2          # not even known whether it has a VPN: it may be an unprotected one
    says = {"answer": "yes", "evidence": [{"file": CFG, "text": "description MPLS carrier circuit"}]}
    f = next(f for f in skill(repo, {**macsec, "crosses": says})["findings"] if f["use"] == "macsec")
    assert f["rank_step"] == 2 and f["crosses"]["evidence"][0]["text"] == "description MPLS carrier circuit"
    skill.go(repo)
    path = Path(skill.first["findings_file"])           # a line that is not saved proves nothing
    path.write_text(path.read_text(encoding="utf-8").replace("MPLS carrier", "made up"), encoding="utf-8")
    skill.go(repo, "--judged", code=1)


def test_ssh_on_a_router_that_faces_the_internet_ranks_as_crossing(make, skill):  # noqa: F811
    repo = make(hq_rtr=cisco(HQ, "9.9.9.1", []))
    ssh = {"device": HQ, "use": "ssh", "answer": "unconfirmed", "reasoning": "Not read.", "settled_by": "show ip ssh"}
    f = next(f for f in skill(repo, ssh)["findings"] if f["use"] == "ssh")
    assert f["rank_step"] == 2 and "GigabitEthernet1 faces the internet" in f["rank_reason"]
