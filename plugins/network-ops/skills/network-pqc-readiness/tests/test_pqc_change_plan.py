# Tests for the change plan for one finding (issue #117). Seam: the skill's own command, `readiness.py plan`,
# after a real audit of test_pqc_vpn.py's HAND-WRITTEN routers and firewall. The vendor page the commands
# are quoted from is made up (fixtures/vendor-pages/made-up-ikev2-commands.html). Offline, clock pinned.
import copy
import datetime as dt
import json
import re
import sys
import urllib.error
from html import escape, unescape
from pathlib import Path

import pytest

import pqc_lab as lab
import plancheck
import planpage
from test_pqc_vpn import (A, B, BRANCH, CFG, FW, HQ, IN_USE, OFF, P1, PAGE, audit, cisco, end, forti, fw_end, live,  # noqa: F401
                          make, nothing, sup, two_routers)

DOC = "https://www.cisco.com/example/made-up-ikev2-commands.html"
ENTER = "configure terminal Enters global configuration mode."
PROPOSAL = "crypto ikev2 proposal name Opens the IKEv2 proposal."
PQC = "pqc {mlkem512 | mlkem768 | mlkem1024} [optional] Adds ML-KEM to the proposal."
IKE_SHOW = "show crypto ikev2 sa detail Shows what the first key exchange negotiated."
IPSEC_SHOW = "show crypto ipsec sa detail Shows what the data tunnel negotiated."
FRAG = "crypto ikev2 fragmentation mtu 1400 Splits large IKEv2 messages into packets of at most 1400 bytes."
FRAG_ON, FRAG_OFF = "crypto ikev2 fragmentation mtu 1400", "no crypto ikev2 fragmentation"
FRAG_SHOW = "show running-config | include ikev2 fragmentation"
PPK = "ppk manual id name key hex key [required] Adds a post-quantum pre-shared key."
ADDED = "ML-KEM for IKEv2 was added in release 26.1.1 for this made-up router."


def src(*quotes):
    return [lab.source(q, DOC) for q in quotes]


@pytest.fixture
def plan(monkeypatch, capsys):
    monkeypatch.setitem(lab.PAGES, DOC, "made-up-ikev2-commands.html")

    def run(repo, *argv):
        monkeypatch.setattr(sys, "argv", ["readiness.py", "plan", "--repo", str(repo), *map(str, argv)])
        try:
            code = lab.readiness.main()
        except SystemExit as e:
            code = e.code
        out, err = capsys.readouterr()
        return code, json.loads(out) if out.strip() else None, err
    return run


@pytest.fixture
def ask(plan):
    """Pick the only VPN of the last report. Returns the first pass."""
    def run(repo):
        code, got, err = plan(repo)
        assert code == 0 and got["status"] == "pick", err
        item, = [i["key"] for i in got["items"] if i["item"].startswith("VPN ")]
        return plan(repo, "--item", item)[1]
    return run


@pytest.fixture
def submit(plan, ask):
    """Write a plan file for the VPN and check it. change(doc) edits the good plan first."""
    def run(repo, doc=None, change=None):
        first = ask(repo)
        assert first["status"] == "write", first
        doc = {"item": first["item"]["key"], **copy.deepcopy(doc or turn_on())}
        if change:
            change(doc)
        Path(first["plan_file"]).write_text(json.dumps(doc), encoding="utf-8")
        return plan(repo, "--item", first["item"]["key"], "--written")[:2]
    return run


def fragmentation(device, command=FRAG_SHOW, expect="No line comes back: it is off, and the action turns it on."):
    return {"device": device, "check": "fragmentation", "do": "Check that IKEv2 fragmentation is on.", "commands": [command],
            "expect": expect}


def backup(device):
    return {"device": device, "check": "backup", "do": "Save today's config on your own computer."}


def turn_on():
    """A good plan that turns ML-KEM on at both routers, and IKEv2 fragmentation first: neither saved config has it."""
    def each(fn):
        return [fn(HQ), fn(BRANCH)]
    on = ["configure terminal", FRAG_ON, "crypto ikev2 proposal PROP", "pqc mlkem768 optional", "end"]
    off = ["configure terminal", FRAG_OFF, "crypto ikev2 proposal PROP", "no pqc", "end"]
    return {
        "method": "post-quantum", "outage": "The VPN drops for about a minute when it is set up again.",
        "pre_check": each(lambda d: {"device": d, "check": "out_of_band", "do": "Log in through the console server and stay in."})
        + each(lambda d: {"device": d, "check": "today", "do": "Save the VPN's state today.",
                          "commands": ["show crypto ikev2 sa detail", "ping 10.9.0.2"],
                          "expect": "One session, READY, with no ML-KEM. Replies come back: repeat a ping that fails.", "sources": src(IKE_SHOW)})
        + each(fragmentation) + each(backup),
        "action": [{"device": d, "do": "Add ML-KEM as optional, so the VPN comes up while one end has it.", "commands": list(on),
                    "sources": src(ENTER, FRAG, PROPOSAL, PQC)} for d in (BRANCH, HQ)],
        "post_check": each(lambda d: {"device": d, "check": "negotiated", "do": "Read what the new session negotiated.",
                                      "commands": ["show crypto ikev2 sa detail"], "expect": "PQC Key Exchange: ML-KEM-768"})
        + each(lambda d: {"device": d, "check": "after_rekey", "do": "Look again after the data tunnel has rekeyed.",
                          "commands": ["show crypto ipsec sa detail"], "expect": "PQC Key Exchange: ML-KEM-768",
                          "sources": src(IPSEC_SHOW)}),
        "rollback": [{"device": HQ, "check": "not_back", "do": "If the VPN is not up after five minutes, undo both ends from the "
                      "console."}]
        + [{"device": d, "undoes": [n], "do": "Take ML-KEM out of the proposal.", "commands": list(off)}
           for d, n in ((HQ, 2), (BRANCH, 1))]}


def stopgap():
    """A good plan that adds a post-quantum pre-shared key at both routers."""
    doc = turn_on()
    doc["method"] = "stopgap"
    doc["pre_check"] = [s for s in doc["pre_check"] if s.get("check") != "fragmentation"]
    for s in doc["action"]:
        s.update(do="Add the key to the keyring.", sources=src(ENTER, PPK), commands=[
            "configure terminal", "crypto ikev2 keyring RING", "peer FAR", "ppk manual id P1 key hex <NEW-KEY>", "end"])
    for s in doc["rollback"][1:]:
        s.update(do="Remove the key.", commands=["configure terminal", "crypto ikev2 keyring RING", "peer FAR", "no ppk manual id P1"])
    return doc


@pytest.fixture
def ready(make, audit):  # noqa: F811
    """Two routers without ML-KEM whose release supports it, audited."""
    repo = make(**two_routers(pq=False))
    (repo / "hq" / HQ / CFG).write_text(lab.whole(CFG, cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False)[CFG]), encoding="utf-8")
    audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    return repo


@pytest.fixture
def one_cannot(make, audit):  # noqa: F811
    """The branch can't do ML-KEM. branch: its stopgap answer; support: changes to its support answer."""
    def run(gap="yes", **support):
        repo = make(**two_routers(pq=False))
        far = end(BRANCH, f"Tunnel10 to {A}", can="no", stopgap=sup(BRANCH, gap), **OFF)
        if gap == "nothing found":
            far["stopgap"]["running"] = nothing(BRANCH)
        far["support"].update(support)
        code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", stopgap=sup(HQ)), far)
        assert code == 0, got
        return repo
    return run


def page_of(got):
    return Path(got["plan"]).read_text(encoding="utf-8")


def words(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(style|script)>.*?</\1>", "", html, flags=re.S))).split())


def why(got):
    assert got["status"] == "rejected", got
    return " | ".join(got["rejected"])


# ---------- picking one finding ----------
def test_the_findings_that_need_a_change_can_be_picked_by_a_short_key(ready, plan):
    _, got, _ = plan(ready)
    assert "SNMPv3" not in json.dumps(got) or got["items"]
    vpn, = [i for i in got["items"] if i["item"].startswith("VPN ")]
    assert re.fullmatch(r"vpn-[0-9a-f]{6}", vpn["key"]) and vpn["status"] == "Supported, not configured"
    code, bad, _ = plan(ready, "--item", "vpn-000000")
    assert code == 1 and "no such item" in bad["problem"] and bad["items"] == got["items"]
    assert plan(ready, "--item", f"{BRANCH}/Tunnel10 <-> {HQ}/Tunnel10")[1]["item"]["key"] == vpn["key"]


def test_a_plan_needs_an_audit_first(make, plan):  # noqa: F811
    code, got, err = plan(make(**two_routers()))
    assert code == 2 and got is None and "run the audit first" in err


def test_an_item_that_needs_no_change_gets_no_plan(make, audit, plan):  # noqa: F811
    repo = make(live(), **two_routers())
    _, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **IN_USE), end(BRANCH, f"Tunnel10 to {A}"))
    vpn = next(f for f in got["findings"] if f["use"] == "vpn")
    code, got, _ = plan(repo, "--item", vpn["vpn"]["id"])
    assert vpn["status"] == "Confirmed in use" and code == 1 and "needs no change" in got["problem"]


def test_a_protected_vpn_does_not_ask_for_a_privacy_answer(make, audit):  # noqa: F811
    _, got = audit(make(live(), **two_routers()), end(HQ, f"Tunnel10 to {B}", **IN_USE), end(BRANCH, f"Tunnel10 to {A}"))
    assert got["privacy"]["not_answered"] == [] and "ranks as yes" not in Path(got["report"]["html"]).read_text(encoding="utf-8")


# ---------- a good plan ----------
def test_the_plan_has_the_four_sections_in_order_for_both_ends(ready, submit):
    code, got = submit(ready)
    assert code == 0 and got["planned"] is True, got
    page = page_of(got)
    at = [page.index(f"<h2>{s}</h2>") for s in ("Pre-check", "Action", "Post-check", "Rollback")]
    assert at == sorted(at)
    for a, b in zip(at, at[1:] + [len(page)]):
        assert HQ in page[a:b] and BRANCH in page[a:b]
    text = words(page)
    for said in ("Out-of-band access.", "Proof.", "After a rekey.", "If it does not come back.", "Undoes action 1"):
        assert said in text
    assert Path(got["plan"]).parent == ready.parent / "network-pqc-readiness" / "plans"


def test_commands_not_on_a_vendor_page_are_marked_unverified_by_the_script(ready, submit):
    _, got = submit(ready)
    assert {u["command"] for u in got["unverified"]} == {"no pqc", FRAG_OFF}
    page = page_of(got)
    assert page.count(">Unverified</i>") == len(got["unverified"]) == 4 and "4 commands marked Unverified" in page
    # its own check commands are named as such, and a line that only closes a part of the config has no mark
    assert page.count("from this skill</i>") == 2 and "end</span></span>" in page
    assert DOC in page and "Enters global configuration mode" in page


def test_the_model_cannot_call_a_command_verified(ready, submit):
    def claim(doc):
        doc["action"][0].update(commands=[FRAG_ON, "crypto made up", "pqc mlkem768 forever"], verified=True)
    _, got = submit(ready, change=claim)
    assert {"crypto made up", "pqc mlkem768 forever"} <= {u["command"] for u in got["unverified"]}


def test_a_quote_that_is_not_on_the_page_is_rejected(ready, submit):
    code, got = submit(ready, change=lambda d: d["action"][0].update(sources=src("no pqc removes ML-KEM from the proposal.")))
    assert code == 1 and "is not on" in why(got)
    code, got = submit(ready, change=lambda d: d["action"][0].update(sources=[lab.source(PQC, "https://example.com/x")]))
    assert code == 1 and "known vendor site" in why(got)


def test_a_blocked_page_marks_its_commands_and_a_saved_page_clears_them(ready, submit, monkeypatch):
    def refuse(url):
        raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
    monkeypatch.setattr(lab.vendorpages, "http_get", refuse)
    code, got = submit(ready)
    marked = {u["command"] for u in got["unverified"]}
    assert code == 0 and {"pqc mlkem768 optional", FRAG_ON} <= marked
    assert "from-browser" in got["pages_not_opened"][0]["what_to_do"] and "the page could not be opened" in page_of(got)
    body = (lab.FX / "vendor-pages" / "made-up-ikev2-commands.html").read_text(encoding="utf-8").replace("<!DOCTYPE html>", "")
    saved = ready.parent / "network-pqc-readiness" / "vendor-pages" / "from-browser" / "x.html"
    saved.write_text(f"<!DOCTYPE html>\n<!-- saved from url=({len(DOC):04d}){DOC} -->\n{body}", encoding="utf-8")
    _, got = submit(ready)
    assert {u["command"] for u in got["unverified"]} == {"no pqc", FRAG_OFF}
    assert "a page supplied by the engineer" in page_of(got)


def test_a_tunnel_with_a_post_quantum_word_in_its_name_is_still_just_a_name():
    quote = "diagnose vpn ike gateway clear name to-branch"
    command = "diagnose vpn ike gateway clear name pqc-cp"
    assert plancheck.shown_by(command, quote, {"pqc-cp"}) and not plancheck.shown_by(command, quote)
    assert not plancheck.shown_by("set addke1 ml-kem-768", "set addke1 none", {"pqc-cp"})


def test_a_long_quote_is_cut_around_the_line_that_counts():
    quote = "config vpn ipsec phase1-interface " + "set made up setting " * 12 + "set addke1 ml-kem-768 " + "set more of it " * 9
    part = planpage._excerpt(quote, "set addke1 ml-kem-768")
    assert "set addke1 ml-kem-768" in part and part.startswith("...") and part.endswith("...") and len(part) <= planpage.MAX_QUOTE + 6
    assert planpage._excerpt("a short quote", "x") == "a short quote"


def test_the_limit_is_two_pages_and_one_more_for_a_second_device():
    assert [plancheck.limit(["end"] * n) for n in (1, 2)] == [86, 129] and plancheck.limit(["end"], B) == 129


def test_a_blank_to_fill_in_is_named_at_the_top(ready, submit):
    _, got = submit(ready, change=lambda d: d["post_check"][0]["commands"].append("ping <FAR-END-HOST>"))
    assert "Fill in first: <FAR-END-HOST>" in words(page_of(got)).replace(" ,", ",")
    assert "Fill in first" not in words(page_of(submit(ready)[1]))


def test_text_from_the_model_is_escaped_and_the_page_loads_nothing(ready, submit):
    def attack(doc):
        doc["outage"] = "<script>alert(1)</script> one minute"
        doc["action"][0]["commands"].append('show "<b onclick=x>"')
    code, got = submit(ready, change=attack)
    assert code == 1 and "placeholder" in why(got)
    _, got = submit(ready, change=lambda d: d.update(outage="<script>alert(1)</script> one minute"))
    page = page_of(got)
    assert "<script>alert" not in page and "&lt;script&gt;alert" in page
    assert "default-src 'none'" in page and not re.findall(r"(?:src|@import|url\()=?[\"']?http", page)


# ---------- what the plan must hold ----------
def drop(section, check):
    def change(doc):
        doc[section] = [s for s in doc[section] if s.get("check") != check]
    return change


def edit(section, n, **fields):
    return lambda doc: doc[section][n].update(fields)


@pytest.mark.parametrize("change, reason", [
    (drop("pre_check", "out_of_band"), "out_of_band"), (drop("pre_check", "backup"), "saved off the device"),
    (drop("pre_check", "today"), "a ping through the VPN"),
    (lambda d: [s["commands"].pop() for s in d["pre_check"] if s.get("check") == "today"], "a ping through the VPN"), (drop("post_check", "negotiated"), "negotiated"),
    (drop("post_check", "after_rekey"), "after the next rekey"), (drop("rollback", "not_back"), "does not come back"),
    (lambda d: d["pre_check"].pop(0), f"no step for {HQ} with check \"out_of_band\""),
    (lambda d: d["action"].pop(0), f"no step for {BRANCH}"),
    (edit("rollback", 1, undoes=[]), "nothing undoes action step 2"),
    (edit("rollback", 1, undoes=[1]), f"action step 1 is on {BRANCH}"),
    (edit("post_check", 0, commands=["show running-config"]), "live output"),
    (edit("post_check", 2, commands=["show crypto ikev2 sa detail"]), "also needs show crypto ipsec sa detail"),
    (edit("post_check", 0, expect=""), "expect"),
    (edit("action", 0, commands=[FRAG_ON, "crypto ikev2 proposal PROP"]), "standardized ML-KEM"),
    (edit("action", 0, do="Run `reload` now."), "put a command in commands"),
    (edit("action", 0, device="other-rtr"), "device is not one of"),
    (lambda d: d.update(method="stopgap"), "method"), (lambda d: d.update(item="vpn-000000"), "is for item"),
    (lambda d: d.pop("outage"), "outage")])
def test_a_plan_with_a_required_part_missing_is_rejected(ready, submit, change, reason):
    code, got = submit(ready, change=change)
    assert code == 1 and reason in why(got)
    assert not (ready.parent / "network-pqc-readiness" / "plans").exists()


def test_a_plan_that_is_too_long_says_what_to_cut(ready, submit):
    def pad(doc):
        doc["action"][0]["commands"] = [f"show made up {n}" for n in range(130)]
    code, got = submit(ready, change=pad)
    assert code == 1 and "the limit is" in why(got) and "Longest steps: action step 1" in why(got)
    assert "characters, and the limit" in why(submit(ready, change=edit("action", 0, do="word " * 80))[1])


@pytest.mark.parametrize("said", ["Use network-push to apply it.", "Claude can apply this.", "I can push it for you."])
def test_a_plan_never_offers_to_make_the_change(ready, submit, said):
    code, got = submit(ready, change=edit("action", 0, do=said))
    assert code == 1 and "engineer to carry out" in why(got)
    _, got = submit(ready)
    assert not re.search(r"network-push|claude", page_of(got) + json.dumps(got), re.I)


# ---------- keys ----------
SECRETS = ["9f3c5a7e11d24b68a0c4e2f6b8d01357", "Summer2026!", "hunter2hunter2"]


@pytest.mark.parametrize("secret", SECRETS)
@pytest.mark.parametrize("fields", [
    {"commands": ["ppk manual id P1 key hex {}"]}, {"commands": ["pre-shared-key {}"]}, {"commands": ["set psksecret {}"]},
    {"do": "The new key is {} for both ends."}, {"do": "Type the password {} on the console."}])
def test_a_real_looking_key_is_rejected_without_an_echo(one_cannot, submit, fields, secret):
    fields = {k: [x.format(secret) for x in v] if isinstance(v, list) else v.format(secret) for k, v in fields.items()}
    code, got = submit(one_cannot(), stopgap(), change=edit("action", 0, **fields))
    assert code == 1 and "real key or password" in why(got) and secret not in json.dumps(got)


def test_ordinary_words_and_commands_are_not_taken_for_keys(ready, submit):
    def change(doc):
        doc["action"][0]["do"] = "Check that the key exchange on TenGigabitEthernet1/0/24 uses mlkem768 and AES256."
        doc["pre_check"][2]["commands"] = ["show crypto key mypubkey rsa", "show key chain"]
    code, got = submit(ready, change=change)
    assert code == 0, got


def test_a_plan_with_a_key_warns_never_to_send_it_across_the_vpn(one_cannot, submit):
    code, got = submit(one_cannot(), stopgap())
    assert code == 0, got
    text = words(page_of(got))
    assert "Never send a new key across the VPN it will protect" in text and "key hex <NEW-KEY>" in text


# ---------- only what both ends support ----------
def test_when_one_end_cannot_the_stopgap_is_planned_with_its_limits(one_cannot, ask, submit):
    repo = one_cannot()
    assert [m["method"] for m in ask(repo)["methods"]] == ["stopgap"]
    code, got = submit(repo, stopgap())
    text = words(page_of(got))
    assert code == 0 and "stopgap, not ML-KEM" in text and "does not protect the first key exchange" in text
    code, got = submit(repo, turn_on())
    assert code == 1 and "method" in why(got)
    code, got = submit(repo, stopgap(), change=lambda d: d["action"][0]["commands"].insert(1, "pqc mlkem768"))
    assert code == 1 and f"{BRANCH} can't do ML-KEM" in why(got)


def first_in(release, quote, url=DOC):
    return {"first_release": {"answer": release, "sources": [lab.source(quote, url)]}}


@pytest.fixture
def needs_upgrade(make, audit, monkeypatch):  # noqa: F811
    """The branch runs 17.16.1, and 26.1.1 adds ML-KEM for it. No stopgap there."""
    monkeypatch.setitem(lab.PAGES, DOC, "made-up-ikev2-commands.html")
    files = two_routers(pq=False)
    files["branch_rtr"]["show-version.txt"] = "Cisco IOS XE Software, Version 17.16.1\n"
    repo = make(**files)
    far = end(BRANCH, f"Tunnel10 to {A}", can="no", **OFF)
    far["support"].update(release="17.16.1", **first_in("26.1.1", ADDED))
    far["stopgap"] = {**sup(BRANCH, "no"), "release": "17.16.1"}
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", stopgap=sup(HQ)), far)
    assert code == 0, got
    return repo


def with_upgrade(release="26.1.1", first=True, **target):
    def change(doc):
        doc["upgrades"] = {BRANCH: {"release": release, **target}}
        step = {"device": BRANCH, "check": "upgrade", "do": f"Upgrade to {release} by your usual steps."}
        doc["action"].insert(0 if first else 2, step)
        for s, n in zip(doc["rollback"][1:], (3, 2) if first else (2, 1)):
            s["undoes"] = [n]
        doc["rollback"].append({"device": BRANCH, "undoes": [1 if first else 3], "do": "Boot the old image again."})
    return change


def test_an_upgrade_that_must_come_first_is_stated_first(needs_upgrade, ask, submit):
    method, = ask(needs_upgrade)["methods"]
    assert {e["device"]: e["upgrade_to_at_least"] for e in method["ends"]} == {HQ: None, BRANCH: "26.1.1"}
    code, got = submit(needs_upgrade, change=with_upgrade())
    assert code == 0, got
    assert [(u["device"], u["from"], u["to"]) for u in got["upgrades"]] == [(BRANCH, "17.16.1", "26.1.1")]
    text = words(page_of(got))
    assert text.index(f"Upgrade first. {BRANCH}: from 17.16.1 to 26.1.1") < text.index("Outage:") < text.index("Pre-check")


@pytest.mark.parametrize("change, reason", [
    (lambda d: None, "needs an upgrade first"), (with_upgrade("17.17.1"), "does not have it"),
    (with_upgrade(first=False), "comes before every other action"), (with_upgrade("26.1.2"), "no vendor quote"),
    (with_upgrade("26.1.2", sources=src(ADDED)), "no quote names the release 26.1.2")])
def test_an_upgrade_has_to_be_named_supported_and_first(needs_upgrade, submit, change, reason):
    code, got = submit(needs_upgrade, change=change)
    assert code == 1 and reason in why(got)


def test_a_later_target_release_needs_a_page_that_names_it(needs_upgrade, submit):
    code, got = submit(needs_upgrade, change=with_upgrade("26.1.2", sources=src("Release 26.1.2 fixes a made-up defect.")))
    assert code == 0 and got["upgrades"][0]["checked"] is True


def test_unconfirmed_support_is_settled_first_and_never_planned(one_cannot, ask):
    got = ask(one_cannot(gap="nothing found"))
    assert (got["status"], got["planned"], got["why"]) == ("done", False, "settle first")
    text = words(page_of(got))
    assert "Settle this first" in text and f"{BRANCH}: The vendor's pages checked do not say" in text and "Action" not in text


def one_ended(doc):
    """The good plan for hq-rtr alone, with the check of a far end this audit can't see."""
    for section in ("pre_check", "post_check"):
        doc[section] = [s for s in doc[section] if s["device"] == HQ]
    doc["pre_check"].insert(0, {"device": HQ, "check": "far_end", "do": f"Ask who runs {B} whether it can use ML-KEM too.",
                                "expect": "They confirm ML-KEM-768 in both key exchanges, and the time and who goes first."})
    doc["action"] = [s for s in doc["action"] if s["device"] == HQ]
    doc["post_check"].append({"device": HQ, "check": "fallback_off", "do": "The far end turns the older method off. Clear the VPN.",
                              "commands": ["clear crypto ikev2 sa", "show crypto ikev2 sa detail"], "expect": "PQC Key Exchange: ML-KEM-768"})
    doc["rollback"] = [doc["rollback"][0], {**doc["rollback"][1], "undoes": [1]}]


@pytest.fixture
def partner(make, audit):  # noqa: F811
    """A VPN to a far end outside the inventory, such as a partner's firewall. This end can do ML-KEM and has it off."""
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")], pq=False))
    return repo, audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF))[1]


def test_a_vpn_to_a_partner_gets_a_plan_that_starts_with_the_partner(partner, ask, submit):
    repo, got = partner
    assert got["verdict"].startswith("Not ready yet. Of 1 VPN, 1 has no post-quantum protection.")
    f, = [x for x in got["findings"] if x["use"] == "vpn"]
    assert f["status"] == "Supported, not configured" and f["when"] == "Agree it with the far end first"
    assert f["next_step"].startswith(f"Ask who runs the far end, {B}, whether it can use ML-KEM too") and "live output" not in f["next_step"]
    assert "at one end only, the VPN can go down" in f["next_step"]
    first = ask(repo)
    assert first["status"] == "write" and [m for m in first["must_have"] if '"far_end"' in m and B in m]
    code, done = submit(repo, change=one_ended)
    assert code == 0, done
    text = words(page_of(done))
    assert f"This audit could not check {B}. Do not start until whoever runs it confirms" in text


def test_a_plan_without_the_far_ends_yes_is_rejected(partner, submit):
    def forget(doc):
        one_ended(doc)
        doc["pre_check"].pop(0)
    code, got = submit(partner[0], change=forget)
    assert code == 1 and f'no step for {HQ} with check "far_end"' in why(got) and B in why(got)


def test_the_vpn_is_proved_again_once_the_far_end_drops_the_older_method(partner, submit):
    def forget(doc):
        one_ended(doc)
        doc["post_check"].pop()
    code, got = submit(partner[0], change=forget)
    assert code == 1 and f'no step for {HQ} with check "fallback_off"' in why(got)
    page = page_of(submit(partner[0], change=one_ended)[1])
    assert "Without the older method." in words(page) and "the old session can still be running" in unescape(page)


def test_a_proof_after_a_change_waits_and_is_copied_on_its_own(partner, submit):
    step = page_of(submit(partner[0], change=one_ended)[1]).split("Without the older method.")[1].split("</li>")[0]
    cleared, waited = step.split(escape(plancheck.WAIT))
    assert "clear crypto" in cleared and "show crypto" not in cleared and "show crypto ikev2 sa detail" in waited
    assert step.count("<button") == 2 and step.index("Stop here first.") < step.index("clear crypto")


def test_only_the_first_proof_after_the_change_waits(ready, submit):
    page = page_of(submit(ready)[1])
    before, after = page.split("<h2>Post-check</h2>")
    assert plancheck.WAIT not in unescape(before) and unescape(after).count(plancheck.WAIT) == 1


def test_a_far_end_this_audit_could_still_judge_is_settled_first(make, audit, ask):  # noqa: F811
    repo = make(**two_routers(pq=False))
    code, got = audit(repo, end(BRANCH, f"Tunnel10 to {A}", **OFF), argv=["--device", BRANCH])
    assert code == 0, got
    got = ask(repo)
    assert got["planned"] is False and "Settle this first" in words(page_of(got)) and HQ in words(page_of(got))


def test_when_nothing_can_be_planned_it_says_what_would_change_that(one_cannot, ask):
    got = ask(one_cannot(gap="no", planned={"answer": "27.1.1", "sources": [lab.source(lab.PLANNED, lab.BLOG)]}))
    assert (got["planned"], got["why"]) == (False, "nothing to plan")
    text = words(page_of(got))
    assert "Nothing can be planned today" in text and "What would change that" in text and "27.1.1" in text
    assert "hardware" not in text


def test_a_release_that_is_only_announced_is_no_upgrade(one_cannot, ask):
    got = ask(one_cannot(gap="no", planned={"answer": "27.1.1", "sources": [lab.source(lab.PLANNED, lab.BLOG)]},
                         **first_in("27.1.1", lab.PLANNED, lab.BLOG)))
    assert got["planned"] is False and "Release 27.1.1 is planned to add it" in words(page_of(got))


def test_a_vpn_set_up_on_both_ends_gets_a_plan_that_only_proves_it(make, audit, submit):  # noqa: F811
    repo = make(**two_routers())
    audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}"))

    def prove(doc):
        doc.update(action=[], rollback=doc["rollback"][:1])
    code, got = submit(repo, change=prove)
    assert code == 0 and "Nothing to change: it is set up already" in words(page_of(got)), got


# ---------- a report that no longer holds ----------
def test_a_newer_snapshot_means_the_audit_runs_again(ready, ask, plan):
    item = ask(ready)["item"]["key"]
    last = ready / ".snapshot" / "last-report.json"
    last.parent.mkdir(exist_ok=True)
    last.write_text(json.dumps({"taken": "2026-12-22 21:00", "devices_ok": [HQ, BRANCH]}), encoding="utf-8")
    code, got, _ = plan(ready, "--item", item)
    assert code == 1 and got["status"] == "stale" and HQ in " ".join(got["changed"]) and "Run the audit again" in got["how"]


def test_a_changed_config_line_or_release_means_the_audit_runs_again(ready, ask, plan):
    item = ask(ready)["item"]["key"]
    path = ready / "hq" / BRANCH / CFG
    old = path.read_text(encoding="utf-8")
    path.write_text(old.replace(" group 21\n", " group 19\n"), encoding="utf-8")
    assert "no longer in its saved output" in " ".join(plan(ready, "--item", item)[1]["changed"])
    path.write_text(old, encoding="utf-8")
    (ready / "hq" / HQ / "show-version.txt").write_text("Cisco IOS XE Software, Version 26.2.1\n", encoding="utf-8")
    assert "runs 26.2.1" in " ".join(plan(ready, "--item", item)[1]["changed"])


def test_an_old_audit_is_said_in_the_plan(ready, submit, monkeypatch):
    monkeypatch.setattr(lab.readiness, "_now", lambda: dt.datetime(2027, 1, 20, 9, 0))
    _, got = submit(ready)
    assert "The audit behind this plan is 28 days old" in page_of(got)


# ---------- a FortiGate ----------
@pytest.fixture
def mixed(make, audit):  # noqa: F811
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]),
                fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}, one="none", two="none"))
    audit(repo, end(HQ, f"Tunnel10 to {B}"), fw_end(f"to-hq to {A}", "none", "none", ("not configured", "not configured")))
    return repo


FILTERED = r"diagnose vpn ike gateway list | grep 'name:\|addr:\|status:\|PQC-KEM'"


FW_FRAG = r"show full-configuration vpn ipsec phase1-interface | grep 'edit\|fragmentation'"


def fortigate(doc, group="ml-kem-768", proof=FILTERED, both=True, first=()):
    """The good plan with the branch replaced by a FortiGate that needs the change. first: more lines for its phase 1."""
    doc["action"] = [{"device": HQ, "do": "Turn IKEv2 fragmentation on. ML-KEM is set there already.", "commands": [FRAG_ON]},
                     {"device": FW, "do": "Add ML-KEM to both phases.", "commands": [
        "config vpn ipsec phase1-interface", 'edit "to-hq"', *first, f"set addke1 {group}", "end"]
        + ["config vpn ipsec phase2-interface", 'edit "to-hq-p2"', "set addke1 ml-kem-768", "end"] * both}]
    for section in ("pre_check", "post_check"):
        for s in doc[section]:
            if s["device"] == BRANCH:
                s["device"] = FW
                s.pop("sources", None)
                if s.get("commands"):
                    s["commands"] = [FW_FRAG if s.get("check") == "fragmentation" else proof] + ["execute ping 10.9.0.1"] * (s.get("check") == "today")
    doc["rollback"] = [doc["rollback"][0], {"device": FW, "undoes": [2], "do": "Take ML-KEM out.", "commands": ["unset addke1"]},
                       {"device": HQ, "undoes": [1], "do": "Turn fragmentation off again.", "commands": [FRAG_OFF]}]


def test_a_fortigate_end_is_proved_by_the_filtered_command_only(mixed, submit):
    code, got = submit(mixed, change=fortigate)
    assert code == 0 and FILTERED not in {u["command"] for u in got["unverified"]}, got
    assert not {u["command"] for u in got["unverified"]} & {"end", 'edit "to-hq"'} and "from this skill" in page_of(got)
    assert "Never send a new key" not in page_of(got)               # this method needs no new key
    code, got = submit(mixed, change=lambda d: (fortigate(d), d["rollback"][1].update(commands=["set addke1 none"])))
    assert code == 0 and "set addke1 none" not in {u["command"] for u in got["unverified"]}, got
    assert "from your saved config" in page_of(got)
    for proof in ("diagnose vpn ike gateway list", "diagnose vpn ike gateway list | grep 'SK_'"):
        code, got = submit(mixed, change=lambda d: fortigate(d, proof=proof))
        assert code == 1 and "prints session keys" in why(got)
    code, got = submit(mixed, change=lambda d: fortigate(d, proof=FILTERED[:-1] + "\\|PPK:'"))
    assert code == 0, got
    code, got = submit(mixed, change=lambda d: fortigate(d, group="kyber768"))
    assert code == 1 and "Kyber is not standardized" in why(got)
    code, got = submit(mixed, change=lambda d: fortigate(d, both=False))
    assert code == 1 and f"{FW}: only the first key exchange would get ML-KEM" in why(got)


def test_a_fortigate_step_that_clears_the_vpn_makes_the_data_tunnel_again(mixed, submit):
    clear, down, up = "diagnose vpn ike gateway clear name to-hq", "diagnose vpn tunnel down to-hq-p2", "diagnose vpn tunnel up to-hq-p2"

    def rekey(*lines):
        def change(doc):
            fortigate(doc)
            step, = [s for s in doc["post_check"] if s["device"] == FW and s["check"] == "after_rekey"]
            step["commands"] = [*lines, FILTERED]
        return change
    code, got = submit(mixed, change=rekey(clear, up))
    assert code == 1 and "the first data tunnel still says no. Add diagnose vpn tunnel down" in why(got)
    assert submit(mixed, change=rekey(clear, up, down, up))[0] == submit(mixed, change=rekey(down, up))[0] == 0


def test_a_cisco_data_tunnel_with_its_own_group_needs_its_own_line(make, audit, submit):  # noqa: F811
    repo = make(**two_routers(pq=False, pfs="set pfs group21"))
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}"), end(BRANCH, f"Tunnel10 to {A}", **OFF))
    assert code == 0, got
    code, got = submit(repo)
    assert code == 1 and f"{BRANCH}: only the first key exchange" in why(got) and f"{HQ}: only" not in why(got)
    assert submit(repo, change=lambda d: d["action"][0]["commands"].append("set pfs"))[0] == 0
    own = "set pfs group19 pqc mlkem1024"
    assert submit(repo, change=lambda d: d["action"][0]["commands"].append(own))[0] == 0
    code, got = submit(repo, change=lambda d: d["action"][0]["commands"].append("set pfs group19"))
    assert code == 1 and f"{BRANCH}: only the first key exchange" in why(got)

    def data_tunnel_only(d):
        d["action"][0]["commands"] = [own if c == "pqc mlkem768 optional" else c for c in d["action"][0]["commands"]]
    code, got = submit(repo, change=data_tunnel_only)       # the first key exchange needs its own line too
    assert code == 1 and f"no command on {BRANCH} turns on a standardized ML-KEM group" in why(got)


# ---------- IKEv2 fragmentation before ML-KEM ----------
def frag_state(first, device):
    end_, = [e for m in first["methods"] if m["method"] == "post-quantum" for e in m["ends"] if e["device"] == device]
    return end_["ikev2_fragmentation"]


def test_the_first_pass_says_where_the_saved_config_has_no_fragmentation_line(ready, ask):
    path = ready / "hq" / BRANCH / CFG
    path.write_text(path.read_text(encoding="utf-8").removesuffix("end\n") + f"{FRAG_ON}\nend\n", encoding="utf-8")
    got = ask(ready)
    off, on = frag_state(got, HQ), frag_state(got, BRANCH)
    assert off["state"] == "off" and "off by default" in off["why"] and off["turn_on"] == FRAG_ON
    assert on["state"] == "on" and FRAG_ON in on["why"]
    said = [r for r in got["must_have"] if FRAG_ON in r]
    assert len(said) == 1 and HQ in said[0] and BRANCH not in said[0] and FRAG_OFF in said[0]
    assert any("\"fragmentation\"" in r and HQ in r and BRANCH in r for r in got["must_have"])


def test_a_config_that_may_be_cut_short_leaves_fragmentation_not_known(ready, ask, submit):
    path = ready / "hq" / HQ / CFG
    path.write_text(path.read_text(encoding="utf-8").removesuffix("end\n"), encoding="utf-8")
    assert frag_state(ask(ready), HQ)["state"] == "not known"

    def no_change_there(doc):
        for s in doc["action"] + doc["rollback"]:
            if s["device"] == HQ and "commands" in s:
                s["commands"] = [c for c in s["commands"] if "fragmentation" not in c]
    code, got = submit(ready, change=no_change_there)
    assert code == 0, got


def without(section, n, line):
    return lambda d: d[section][n]["commands"].remove(line)


def later(doc):
    """HQ turns fragmentation on in a step after its ML-KEM step."""
    doc["action"][1]["commands"].remove(FRAG_ON)
    doc["action"].append({"device": HQ, "do": "Turn it on.", "commands": [FRAG_ON]})
    doc["rollback"][1]["undoes"] = [2, 3]


@pytest.mark.parametrize("change, reason", [
    (without("action", 1, FRAG_ON), f"IKEv2 fragmentation is off in the saved config of {HQ}"),
    (without("rollback", 1, FRAG_OFF), "nothing takes back the IKEv2 fragmentation"),
    (later, "before or with ML-KEM"),
    (lambda d: d["action"][0]["commands"].append(FRAG_OFF), "turns IKEv2 fragmentation off"),
    (lambda d: d["pre_check"].pop(5), f"no step for {BRANCH} with check \"fragmentation\""),
    (edit("pre_check", 5, commands=["show crypto ikev2 sa detail"]), "a command that shows the setting"),
    (edit("pre_check", 5, expect=""), "expect")])
def test_ml_kem_without_working_fragmentation_is_rejected(ready, submit, change, reason):
    code, got = submit(ready, change=change)
    assert code == 1 and reason in why(got)


def test_the_page_says_why_fragmentation_matters_and_where_it_is_off(ready, submit):
    _, got = submit(ready)
    text = words(page_of(got))
    assert "too big for one packet" in text and f"It is off today on {BRANCH} and {HQ}" in text
    assert text.index("too big for one packet") < text.index("Pre-check")


def test_a_pre_shared_key_plan_asks_for_no_fragmentation(one_cannot, ask, submit):
    repo = one_cannot()
    first = ask(repo)
    assert "fragmentation" not in json.dumps([first["methods"], first["must_have"]])
    code, got = submit(repo, stopgap())
    assert code == 0 and "too big for one packet" not in words(page_of(got))


def test_a_fortigate_has_fragmentation_on_unless_a_line_turns_it_off(mixed, ask, submit):
    state = frag_state(ask(mixed), FW)
    assert state["state"] == "on" and "on by default" in state["why"]
    path = mixed / "hq" / FW / P1
    keep = "        set ppk disable\n"
    path.write_text(path.read_text(encoding="utf-8").replace(keep, keep + "        set fragmentation disable\n"), encoding="utf-8")
    state = frag_state(ask(mixed), FW)
    assert state["state"] == "off" and state["turn_on"] == "set fragmentation enable"
    code, got = submit(mixed, change=fortigate)
    assert code == 1 and f"off in the saved config of {FW}" in why(got)

    def turned_on(doc):
        fortigate(doc, first=["set fragmentation enable"])
        doc["rollback"][1]["commands"].append("set fragmentation disable")
    code, got = submit(mixed, change=turned_on)
    assert code == 0, got


def test_another_vpn_of_the_fortigate_does_not_decide_its_fragmentation(make, audit, plan):  # noqa: F811
    fw = forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1"), "to-lab": ("192.0.2.77", "10.7.0.2", "10.7.0.1")}, one="none", two="none")
    head, tail = fw[P1].split('    edit "to-lab"\n')
    fw[P1] = head + '    edit "to-lab"\n        set fragmentation disable\n' + tail
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1")]), fw_01=fw)
    off = ("not configured", "not configured")
    audit(repo, end(HQ, f"Tunnel10 to {B}"), fw_end(f"to-hq to {A}", "none", "none", off),
          fw_end("to-lab to 192.0.2.77", "none", "none", off))
    item, = [i["key"] for i in plan(repo)[1]["items"] if i["item"].startswith("VPN ") and HQ in i["item"]]
    assert frag_state(plan(repo, "--item", item)[1], FW)["state"] == "on"


# ---------- a use with one end ----------
OLD_KEX = lab.KEX.partition(":")[2].split(",")
NEW_KEX = "mlkem768nistp256-sha256"
SET_KEX = "ip ssh server algorithm kex"


def clients(device=lab.HW):
    return {"device": device, "check": "clients", "do": "List every program that logs in: jump hosts, monitoring, backup jobs and "
            "network-snapshot. Log in to a spare device with each one, using the new method.", "expect": "Each one logs in."}


@pytest.fixture
def one_end(monkeypatch, capsys, plan):
    """Audit a repo, pick its one item of this use and return submit(doc, change). submit.first is the first pass."""
    def start(repo, title, finding, pair):
        lab.serve(monkeypatch)
        code, got = lab.audit(monkeypatch, capsys, repo, finding, releases=[pair])
        assert code == 0, got
        item, = [i["key"] for i in plan(repo)[1]["items"] if i["item"].startswith(f"{title} on")]
        first = plan(repo, "--item", item)[1]

        def submit(doc, change=None):
            doc = {"item": item, "method": "post-quantum", **copy.deepcopy(doc)}
            if change:
                change(doc)
            Path(first["plan_file"]).write_text(json.dumps(doc), encoding="utf-8")
            return plan(repo, "--item", item, "--written")[:2]
        submit.first = first
        return submit
    return start


ROUTER = {"device": lab.HW, "first_release": "26.1.1", "sources": [lab.source(
    "The Cisco C8999 Secure Router is supported starting with Cisco IOS XE 26.1.1.", lab.NOTES)]}


@pytest.fixture
def ssh(one_end, tmp_path):
    yes = {"answer": "yes", "sources": [lab.source(lab.ONLY_26_1, lab.SSH_PAGE)]}
    return one_end(lab.network(tmp_path, {lab.HW: lab.hardware("26.1.1")}, only=()), "SSH",
                   lab.ssh(lab.HW, support=lab.support("26.1.1", running=yes)), ROUTER)


def ssh_plan(*names):
    """A good plan for SSH that offers ML-KEM beside every older method."""
    table = f"Server {SET_KEX} {NEW_KEX}"
    return {"outage": "None. Open sessions stay up.",
            "pre_check": [{"device": lab.HW, "check": "out_of_band", "do": "Log in on the console and stay in."}, clients(), backup(lab.HW)],
            "action": [{"device": lab.HW, "do": "Offer ML-KEM first, beside the older methods.",
                        "sources": [lab.source(table, lab.SSH_PAGE)],
                        "commands": [f"{SET_KEX} {' '.join(names or [NEW_KEX, *OLD_KEX])}"]}],
            "post_check": [{"device": lab.HW, "check": "negotiated", "do": "From your computer, open a new session.",
                            "commands": ["ssh -v branch-rtr-01"], "expect": f"kex: algorithm: {NEW_KEX}"}],
            "rollback": [{"device": lab.HW, "check": "not_back", "undoes": [1],
                          "do": "On the console, go back to the default list.",
                          "commands": [f"default {SET_KEX}"]}]}


def test_ssh_on_one_device_gets_a_plan_with_the_same_parts(ssh):
    code, got = ssh(ssh_plan())
    assert code == 0, got
    assert {"ssh -v branch-rtr-01", f"default {SET_KEX}"} <= {u["command"] for u in got["unverified"]}
    code, got = ssh(ssh_plan(), change=edit("post_check", 0, commands=["show ip ssh"]))
    assert "not what is configured" in why(got)


def test_a_plan_for_ssh_needs_a_check_of_every_client_first(ssh):
    rule, = [r for r in ssh.first["must_have"] if "\"clients\"" in r]
    assert "network-snapshot" in rule and "jump hosts" in rule
    code, got = ssh(ssh_plan(), change=drop("pre_check", "clients"))
    assert code == 1 and "no step for branch-rtr-01 with check \"clients\"" in why(got)
    code, got = ssh(ssh_plan(), change=edit("pre_check", 1, expect=""))
    assert code == 1 and "expect" in why(got)
    text = words(page_of(ssh(ssh_plan())[1]))
    assert "Your clients and tools." in text and "Remove the older ones in a later change" in text


def test_a_plan_that_removes_every_older_ssh_method_is_rejected(ssh):
    assert ssh.first["methods"][0]["ends"][0]["ssh_methods_today"] == OLD_KEX
    for names in ([NEW_KEX], [NEW_KEX, "mlkem1024nistp384-sha384"]):
        code, got = ssh(ssh_plan(*names))
        assert code == 1 and "removes every older SSH method" in why(got) and "later change" in why(got)
    one_by_one = {"device": lab.HW, "do": "Take the older ones out.", "commands": [f"no {SET_KEX} {x}" for x in OLD_KEX]}

    def then_remove(doc):
        doc["action"].append(one_by_one)
        doc["rollback"][0]["undoes"] = [1, 2]
    code, got = ssh(ssh_plan(), change=then_remove)
    assert code == 1 and "action step 2: it removes every older SSH method" in why(got)


def test_a_plan_that_drops_one_ssh_method_in_use_today_names_it(ssh):
    code, got = ssh(ssh_plan(NEW_KEX, *OLD_KEX[:-1]))
    assert code == 1 and f"leaves out {OLD_KEX[-1]}" in why(got) and "every older" not in why(got)


SSH_CONFIG = "show-full-configuration-system-ssh-config.txt"


@pytest.mark.parametrize("line, bad", [
    ("set ssh-kex-algo mlkem768x25519-sha256", True), ("set ssh-kex-algo mlkem768x25519-sha256 {}", False),
    ("append ssh-kex-algo mlkem768x25519-sha256", False), ("unselect ssh-kex-algo {}", True), ("unset ssh-kex-algo", False)])
def test_a_fortigate_keeps_its_older_ssh_methods_too(make, monkeypatch, one_end, line, bad):  # noqa: F811
    monkeypatch.setitem(lab.PAGES, PAGE, "made-up-fortios-notes.html")
    old = "diffie-hellman-group14-sha256 curve25519-sha256@libssh.org"
    files = forti(B, {})
    files[SSH_CONFIG] = f"config system ssh-config\n    set ssh-kex-algo {old}\nend\n"
    said = [lab.source("SSH access to the FortiGate supports ML-KEM key exchange starting with FortiOS 8.0.0.", PAGE)]
    finding = lab.ssh(FW, evidence=[{"file": SSH_CONFIG, "text": f"set ssh-kex-algo {old}"}],
                      support={**sup(FW), "running": {"answer": "yes", "sources": said}})
    submit = one_end(make(fw_01=files), "SSH", finding, {"device": FW, "first_release": "nothing found", "pages_checked": [PAGE]})
    assert submit.first["methods"][0]["ends"][0]["ssh_methods_today"] == old.split()
    doc = json.loads(json.dumps(ssh_plan()).replace(lab.HW, FW))
    doc["action"][0].update(commands=["config system ssh-config", line.format(old), "end"], sources=[])
    code, got = submit(doc)
    assert ("every older SSH method" in why(got)) if bad else code == 0, got


def test_a_plan_for_web_admin_needs_a_check_of_every_client_first(one_end, tmp_path):
    files = lab.hardware("26.1.1")
    files[CFG] += "ip http secure-server\n"
    yes = {"answer": "yes", "sources": [lab.source("PQC is not enabled by default and must be explicitly enabled.", lab.SSH_PAGE)]}
    web = {**lab.ssh(lab.HW, support=lab.support("26.1.1", running=yes)), "use": "web_admin",
           "evidence": [{"file": CFG, "text": "ip http secure-server"}]}
    submit = one_end(lab.network(tmp_path, {lab.HW: files}, only=()), "Web admin", web, ROUTER)
    doc = {**ssh_plan(), "action": [{"device": lab.HW, "do": "Offer ML-KEM.", "commands": ["made up command"]}]}
    code, got = submit(doc)
    assert code == 0 and "Remove the older ones in a later change" in words(page_of(got)), got
    code, got = submit(doc, change=drop("pre_check", "clients"))
    assert code == 1 and "with check \"clients\"" in why(got)
