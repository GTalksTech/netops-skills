# Tests for the first full path of the post-quantum readiness audit (issue #109): SSH on one Cisco
# IOS XE device, from a saved snapshot to a report. Seam: the skill's own command (pqc_lab.command).
# Offline: vendor pages are saved copies, the clock is pinned.
from pathlib import Path

import pytest
import yaml

import pqc_lab as lab
from pqc_lab import BLOG, HW, KEX, LAB, NOTES, ONLY_26_1, SSH_PAGE, source


@pytest.fixture
def pages(monkeypatch):
    return lab.serve(monkeypatch)


@pytest.fixture
def audit(monkeypatch, capsys):
    return lambda repo, *f, **kw: lab.audit(monkeypatch, capsys, repo, *f, **kw)


@pytest.fixture
def command(monkeypatch, capsys):
    return lambda *argv: lab.command(monkeypatch, capsys, *argv)


def ssh_of(got, device=LAB):
    return next(f for f in got["findings"] if (f["device"], f["use"]) == (device, "ssh"))


# ---------- the first pass ----------
def test_the_first_pass_lists_devices_uses_and_snapshot_age_as_one_document(tmp_path, pages, command):
    repo = lab.network(tmp_path)
    code, got, err = command("--repo", repo, "--folder", tmp_path / "pqc")
    assert code == 0 and got["status"] == "judge"
    d, = got["devices"]
    assert (d["name"], d["release"]) == (LAB, "17.16.1a")
    look = next(a["look_in"] for a in d["answer_for"] if a["use"] == "ssh")
    assert {"command": "show ip ssh", "file": "show-ip-ssh.txt", "saved": True} in look
    assert got["uses"]["ssh"]["title"] == "SSH"
    assert got["snapshot"]["age_hours"] == 72 and got["snapshot"]["text"].startswith("3 days old")
    assert Path(got["findings_format"]).is_file()
    assert all(Path(p["notes"]).is_file() for p in got["platforms"].values())
    assert pages == []                                  # nothing is looked up before the model answers


def test_a_snapshot_with_no_recorded_time_is_never_called_fresh(tmp_path, pages, command):
    repo = lab.network(tmp_path)
    (repo / ".snapshot" / "last-report.json").unlink()
    _, got, _ = command("--repo", repo, "--folder", tmp_path / "pqc")
    assert got["snapshot"]["age_hours"] is None and "unknown" in got["snapshot"]["text"]
    assert LAB in got["snapshot"]["no_time_recorded"]


def test_platforms_without_support_are_listed_as_not_covered_yet(tmp_path, pages, command, audit):
    classic = {"show-version.txt": "Cisco IOS Software, C2960X Software, Version 15.2(7)E3, RELEASE SOFTWARE (fc3)\n"}
    repo = lab.network(tmp_path, {"old-sw-01": classic})
    with open(repo / "inventory.yaml", "a", encoding="utf-8") as f:
        f.write("fmc:\n  - {name: hq-fmc, host: 192.0.2.9, site: hq, username: ro}\n")
    code, got = audit(repo, lab.ssh())
    assert code == 0
    why = {d["name"]: d["why"] for d in got["not_covered"]}
    assert set(why) == {"srx-01", "old-sw-01", "hq-fmc"} and "juniper_junos is not covered yet" in why["srx-01"]
    page = Path(got["report"]["html"]).read_text(encoding="utf-8")
    assert "srx-01: juniper_junos is not covered yet" in page and "hq-fmc" in page
    # with nothing covered, the run says so instead of passing
    code, got, _ = command("--repo", repo, "--device", "srx-01")
    assert code == 0 and got["verdict"] == "Nothing was checked: no device in this run is covered yet."


# ---------- the folder and the snapshot repo ----------
def test_the_first_run_suggests_its_own_folder_and_saves_the_answer(tmp_path, pages, command):
    repo = lab.network(tmp_path)
    where = tmp_path / "network-pqc-readiness"
    before = (repo / "inventory.yaml").read_text(encoding="utf-8")
    code, ask, _ = command("--repo", repo)
    assert code == 0 and ask["status"] == "question" and str(where) in ask["question"]
    assert ask["answers"]["keep"] == f'--folder "{where}"'
    assert not where.exists() and (repo / "inventory.yaml").read_text(encoding="utf-8") == before
    _, got, _ = command("--repo", repo, "--folder", where)
    text = (repo / "inventory.yaml").read_text(encoding="utf-8")
    assert text.startswith(before) and yaml.safe_load(text)["pqc_readiness"] == {"folder": str(where)}
    _, again, _ = command("--repo", repo)               # asked once
    assert again["status"] == "judge" and again["folder"] == str(where)


def test_a_folder_inside_the_snapshot_repo_is_refused(tmp_path, pages, command):
    repo = lab.network(tmp_path)
    code, got, err = command("--repo", repo, "--folder", repo / "pqc")
    assert code == 2 and got is None and "inside the snapshot repo" in err
    assert "pqc_readiness" not in (repo / "inventory.yaml").read_text(encoding="utf-8")


def test_no_snapshot_repo_gives_the_existing_error(command):
    code, got, err = command()
    assert code == 3 and got is None and '"error": "no_snapshot_repo"' in err


def test_no_inventory_and_no_snapshot_yet_each_stop_with_what_to_do(command, tmp_path):
    repo = tmp_path / "new"
    repo.mkdir()
    code, got, err = command("--repo", repo)
    assert code == 3 and got is None and '"error": "no_inventory"' in err and "/network-ops:network-setup" in err
    (repo / "inventory.yaml").write_text("devices:\n  - {name: r1, site: hq, device_type: cisco_ios}\n", encoding="utf-8")
    code, got, err = command("--repo", repo)
    assert code == 3 and got is None and '"error": "no_snapshot"' in err and "Take one with network-snapshot" in err


# ---------- the second pass: a report ----------
def test_a_checked_answer_becomes_a_one_page_report(tmp_path, pages, audit):
    repo = lab.network(tmp_path)
    code, got = audit(repo, lab.ssh())
    assert code == 0 and got["status"] == "done"
    f = ssh_of(got)
    assert f["status"] == "Not supported here"
    assert f["evidence"] == [{"file": "show-ip-ssh.txt", "line": 7, "text": KEX}]
    assert [f["support"][p]["answer"] for p in ("running", "first_release", "planned")] == ["no", "26.1", "27.1.1"]
    assert got["verdict"].startswith("Not ready yet")
    assert got["uses_not_covered"] == {"Cisco IOS XE": []}
    html = Path(got["report"]["html"])
    assert html == tmp_path / "network-pqc-readiness" / "reports" / "2026-12-23.html"
    page = html.read_text(encoding="utf-8")
    for text in ("Not supported here", KEX, SSH_PAGE, BLOG, "3 days old", "VPN", "can miss something that uses encryption"):
        assert text in page
    assert "src=" not in page and "<script" not in page
    assert Path(got["report"]["json"]).is_file()
    assert sorted(set(pages)) == sorted(pages)                      # each page opened once


@pytest.mark.parametrize("running, quote, url, status", [
    ("yes", "PQC is not enabled by default and must be explicitly enabled.", SSH_PAGE, "Supported, not configured"),
    ("nothing found", None, None, "Unconfirmed"),
])
def test_the_status_follows_the_support_answer(tmp_path, pages, audit, running, quote, url, status):
    repo = lab.network(tmp_path)
    nothing = {"answer": "nothing found", "pages_checked": [SSH_PAGE]}
    part = {"answer": running, "sources": [source(quote, url)]} if quote else nothing
    code, got = audit(repo, lab.ssh(support=lab.support(running=part, first_release=nothing)))
    assert code == 0 and ssh_of(got)["status"] == status


def test_a_device_that_offers_ml_kem_is_configured_but_never_confirmed_from_ssh_settings(tmp_path, pages, audit):
    files = lab.hardware("26.1.1")
    kex = "KEX Algorithms:mlkem768nistp256-sha256,curve25519-sha256"
    files["show-ip-ssh.txt"] = files["show-ip-ssh.txt"].replace(KEX, kex)
    repo = lab.network(tmp_path, {HW: files}, only=())
    rel = {"device": HW, "first_release": "26.1.1",
           "sources": [source("The Cisco C8999 Secure Router is supported starting with Cisco IOS XE 26.1.1.", NOTES)]}
    yes = lab.support("26.1.1", running={"answer": "yes", "sources": [source(ONLY_26_1, SSH_PAGE)]})
    answer = lab.ssh(HW, post_quantum="configured", evidence=[{"file": "show-ip-ssh.txt", "text": kex}], support=yes)
    code, got = audit(repo, answer, releases=[rel])
    assert code == 0 and got["wrong_pairs"] == [] and ssh_of(got, HW)["status"] == "Configured, not confirmed"
    # nothing has to change, so the page says how to see it and offers no change plan
    assert "only the proof is missing" in ssh_of(got, HW)["next_step"] and "`ssh -v`" in ssh_of(got, HW)["next_step"]
    html = Path(got["report"]["html"]).read_text(encoding="utf-8")
    assert "<code>ssh -v</code>" in html and "Change plan key" not in html and "ask Claude for a change plan" not in html
    assert got["verdict"].startswith("Not proven ready yet, and nothing checked is known to need a change. ")
    code, got = audit(repo, {**answer, "post_quantum": "in use"}, releases=[rel])
    assert code == 1 and "what a live session negotiated" in lab.reasons(got, HW, "ssh")


def test_ssh_that_is_off_is_reported_as_not_in_use_only_with_proof(tmp_path, pages, audit):
    files = lab.hardware("17.12.1")
    files["show-running-config-view-full.txt"] = "hostname x\nline vty 0 4\n transport input none\n"
    repo = lab.network(tmp_path, {HW: files}, only=())
    rel = {"device": HW, "first_release": "nothing found", "pages_checked": [NOTES]}
    off = {"device": HW, "use": "ssh", "answer": "not in use", "reasoning": "No line lets SSH in."}
    run_cfg = "show-running-config-view-full.txt"
    code, got = audit(repo, {**off, "absent": [{"file": run_cfg, "text": "transport input ssh"}]}, releases=[rel])
    assert code == 0 and ssh_of(got, HW)["status"] is None
    html = Path(got["report"]["html"]).read_text(encoding="utf-8")
    assert "Not configured on these devices:" in html and f"{HW}:</strong> SSH." in html and "Running without protection" not in html
    for proof, why in (({}, "needs proof"),
                       ({"absent": [{"file": run_cfg, "text": "transport input none"}]}, "not absent"),
                       ({"absent": [{"file": "show-version.txt", "text": "ssh"}]}, "can't show that this use is off")):
        code, got = audit(repo, {**off, **proof}, releases=[rel])
        assert code == 1 and why in lab.reasons(got, HW, "ssh")


# ---------- the second pass: rejections ----------
def test_a_missing_answer_is_rejected_and_named_and_no_report_is_written(tmp_path, pages, audit):
    repo = lab.network(tmp_path)
    code, got = audit(repo, leave_out=[(LAB, "ssh")])
    assert code == 1 and got["status"] == "rejected"
    assert got["rejected"] == [{"device": LAB, "use": "ssh",
                                "reason": "no answer: say found, not in use or unconfirmed"}]
    assert not (tmp_path / "network-pqc-readiness" / "reports").exists()


def missing(part):
    s = lab.support()
    del s[part]
    return s


@pytest.mark.parametrize("change, why", [
    # a config quote that is not in the saved output, or is only part of a line
    ({"evidence": [{"file": "show-ip-ssh.txt", "text": "KEX Algorithms:mlkem768x25519-sha256"}]}, "not a whole line"),
    ({"evidence": [{"file": "show-running-config-view-full.txt", "text": "ip http server"}]}, "not a whole line"),
    ({"evidence": [{"file": "../../inventory.yaml", "text": "devices:"}]}, "no saved file named"),
    ({"evidence": []}, "at least one saved line"),
    # a vendor quote that is not on the page, or leaves out part of its sentence, or sits in a script
    ({"support": lab.support(running={"answer": "no", "sources": [source("ML-KEM is supported on all of our routers.",
                                                                         SSH_PAGE)]})}, "is not on " + SSH_PAGE),
    ({"support": lab.support(running={"answer": "no", "sources": [
        source("PQC can be configured only on these platforms", SSH_PAGE)]})}, "whole sentence"),
    ({"support": lab.support(running={"answer": "no", "sources": [
        source("Every router supports post-quantum SSH in all releases.", SSH_PAGE)]})}, "is not on " + SSH_PAGE),
    # a page outside the vendor's domains, however it is dressed up
    *[({"support": lab.support(planned={"answer": "27.1.1", "sources": [source(lab.PLANNED, u)]})}, "known vendor site")
      for u in ("https://example.com/cisco.com", "https://cisco.com.example.com/a", "https://notcisco.com/a",
                "http://www.cisco.com/a", "https://www.cisco.com@example.com/a")],
    ({"support": lab.support(planned={"answer": "nothing found", "pages_checked": ["https://example.com/a"]})},
     "known vendor site"),
    # a support answer without one of its three parts
    *[({"support": missing(p)}, f"missing one of its three parts: {p}") for p in ("running", "first_release", "planned")],
    ({"support": lab.support(planned={"answer": "nothing found"})}, "must list the pages checked"),
    *[({"support": lab.support(planned={"answer": "nothing found", "pages_checked": [u]})}, "must list a page read on blogs.cisco.com")
      for u in (SSH_PAGE, "https://www.cisco.com/blogs.cisco.com/x", "https://blogs.cisco.com.www.cisco.com/x")],
    ({"support": None}, "no support answer"),
    # an answer for another release, or one that contradicts itself
    ({"support": lab.support("17.12.4")}, "this device runs 17.16.1a"),
    ({"support": lab.support(first_release={"answer": "26.2", "sources": [source(ONLY_26_1, SSH_PAGE)]})},
     "no quote names the release 26.2"),
    ({"support": lab.support(running={"answer": "yes", "sources": [source(ONLY_26_1, SSH_PAGE)]})},
     "the first release that adds it is 26.1"),
    ({"post_quantum": "not needed"}, "has to change"),
    ({"answer": "maybe"}, "is not one of"),
    ({"answer": "unconfirmed"}, "what settles it"),
    ({"reasoning": ""}, "no reasoning"),
])
def test_an_answer_that_fails_a_check_is_rejected_with_its_device_use_and_reason(tmp_path, pages, audit, change, why):
    repo = lab.network(tmp_path)
    code, got = audit(repo, lab.ssh(**change))
    assert code == 1 and got["status"] == "rejected"
    assert {(r["device"], r["use"]) for r in got["rejected"]} == {(LAB, "ssh")}
    assert why in lab.reasons(got, LAB, "ssh")
    assert not any("example.com" in p for p in pages)       # a page off the vendor's site is never opened


def test_answers_for_devices_the_audit_does_not_cover_are_rejected(tmp_path, pages, audit):
    repo = lab.network(tmp_path)
    code, got = audit(repo, lab.ssh(), lab.ssh("srx-01"), lab.ssh("ghost"), {**lab.ssh(), "name": None})
    assert code == 1
    assert "not covered yet" in lab.reasons(got, "srx-01", "ssh")
    assert "no device of this name" in lab.reasons(got, "ghost", "ssh")
    assert "answered twice" in lab.reasons(got, LAB, "ssh")


@pytest.mark.parametrize("text, why", [(None, "no findings file"), ("{not json", "could not be read"),
                                       ("[]", "must be a mapping"), ('{"findings": [1, {"device": [], "use": {}}]}', "")])
def test_a_findings_file_that_is_missing_or_broken_is_rejected_not_a_crash(tmp_path, pages, command, text, why):
    repo = lab.network(tmp_path)
    _, first, _ = command("--repo", repo, "--folder", tmp_path / "pqc")
    if text is not None:
        Path(first["findings_file"]).write_text(text, encoding="utf-8")
    code, got, _ = command("--repo", repo, "--judged")
    assert code == 1 and got["status"] == "rejected"
    assert (LAB, "ssh") in {(r["device"], r["use"]) for r in got["rejected"]}
    assert why in got.get("problem", "") + " ".join(r["reason"] for r in got["rejected"])


# ---------- a page that can't be opened ----------
def test_a_page_that_refuses_the_script_leaves_the_answer_standing_and_says_so(tmp_path, monkeypatch, audit):
    lab.serve(monkeypatch, blocked=["www.cisco.com"])
    repo = lab.network(tmp_path)
    code, got = audit(repo, lab.ssh())
    assert code == 0 and got["status"] == "done"
    f = ssh_of(got)
    assert (f["status"], f["lead"], f["settled_by"]) == ("Not supported here", None, None)
    assert f["support"]["running"] == {"answer": "no", "checked": False, "pages_checked": [], "pages_not_read": [], "sources": [
        {"url": SSH_PAGE, "quote": ONLY_26_1, "page_date": None, "checked": False, "copy": None, "note": None}]}
    assert f["support"]["planned"]["checked"] is True               # Cisco's blog did open
    closed, = got["pages_not_opened"]
    assert (closed["url"], closed["why"], closed["needed_for"]) == (SSH_PAGE, "HTTP 403", [f"{LAB}: ssh"])
    page = Path(got["report"]["html"]).read_text(encoding="utf-8")
    assert "could not be opened (HTTP 403)" in page and "The script could not open the vendor's page itself" in page


def test_a_quote_from_a_page_that_did_open_is_still_rejected_when_others_are_blocked(tmp_path, monkeypatch, audit):
    lab.serve(monkeypatch, blocked=["www.cisco.com"])
    repo = lab.network(tmp_path)
    bad = {"answer": "27.1.1", "sources": [source("ML-KEM comes to every router in 27.1.1.", BLOG)]}
    code, got = audit(repo, lab.ssh(support=lab.support(planned=bad)))
    assert code == 1 and "is not on " + BLOG in lab.reasons(got, LAB, "ssh")


# ---------- model and release ----------
def first_release(**kw):
    return {"device": HW, "first_release": "26.1.1", "sources": [
        source("The Cisco C8999 Secure Router is supported starting with Cisco IOS XE 26.1.1.", NOTES)], **kw}


def test_an_impossible_model_and_release_pair_is_reported_and_stops_the_answer(tmp_path, pages, audit):
    repo = lab.network(tmp_path, {HW: lab.hardware("17.09.04a")}, only=())
    code, got = audit(repo, lab.ssh(HW, support=None), releases=[first_release()])
    assert code == 0
    w, = got["wrong_pairs"]
    assert (w["device"], w["model"], w["release"], w["first_release"], w["checked"]) == (
        HW, "C8999", "17.09.04a", "26.1.1", True)
    f = ssh_of(got, HW)
    assert f["status"] == "Unconfirmed" and "model or release" in f["settled_by"]
    page = Path(got["report"]["html"]).read_text(encoding="utf-8")
    assert "Check the inventory" in page and "first release for that model is 26.1.1" in page


def test_an_impossible_pair_on_a_blocked_page_is_reported_as_not_checked(tmp_path, monkeypatch, audit):
    lab.serve(monkeypatch, blocked=["www.cisco.com"])
    repo = lab.network(tmp_path, {HW: lab.hardware("17.09.04a")}, only=())
    code, got = audit(repo, lab.ssh(HW, support=None), releases=[first_release()])
    assert code == 0 and got["wrong_pairs"][0]["checked"] is False
    assert "could not be opened" in got["wrong_pairs"][0]["text"]


def test_a_model_and_release_answer_is_required_and_checked(tmp_path, pages, audit):
    repo = lab.network(tmp_path, {HW: lab.hardware("26.1.1")}, only=())
    good = lab.ssh(HW, support=lab.support("26.1.1", running={"answer": "nothing found", "pages_checked": [BLOG]}))
    assert audit(repo, good, releases=[first_release()])[0] == 0
    for rel, why in (([], "no answer"), ([first_release(first_release="17.1.1")], "no quote names the release 17.1.1"),
                     ([first_release(sources=[source("The Cisco C8999 Secure Router runs any 26.1.1 release.", NOTES)])],
                      "is not on " + NOTES)):
        code, got = audit(repo, good, releases=rel)
        assert code == 1 and why in lab.reasons(got, HW, "model and release")


def test_a_virtual_lab_image_is_labeled_and_never_called_a_wrong_pair(tmp_path, pages, audit):
    repo = lab.network(tmp_path)
    impossible = first_release(device=LAB)
    code, got = audit(repo, lab.ssh(), releases=[impossible])
    assert code == 0 and got["wrong_pairs"] == []
    assert got["virtual_images"] == [{"device": LAB, "image": "IOL (Cisco Modeling Labs)"}]
    assert f"{LAB}: no hardware model" in Path(got["report"]["html"]).read_text(encoding="utf-8")


def test_a_device_with_no_saved_output_is_still_answered_for(tmp_path, pages, audit):
    repo = lab.network(tmp_path, {"new-rtr-01": {}})
    code, got = audit(repo, lab.ssh(), leave_out=[("new-rtr-01", "ssh")])
    assert code == 1 and "no answer" in lab.reasons(got, "new-rtr-01", "ssh")
    code, got = audit(repo, lab.ssh(), {"device": "new-rtr-01", "use": "ssh", "answer": "unconfirmed",
                                        "reasoning": "Nothing is saved for it.", "settled_by": "Take a snapshot."})
    assert code == 0 and ssh_of(got, "new-rtr-01")["status"] == "Unconfirmed"


def test_one_device_can_be_audited_with_the_whole_networks_findings_file(tmp_path, pages, audit):
    repo = lab.network(tmp_path, {HW: lab.hardware("26.1.1")})
    code, got = audit(repo, lab.ssh(), lab.ssh(HW), argv=["--device", LAB])
    assert code == 0 and {f["device"] for f in got["findings"]} == {LAB}


def test_text_from_devices_and_the_model_is_escaped_in_the_report(tmp_path, pages, audit):
    repo = lab.network(tmp_path)
    code, got = audit(repo, lab.ssh(reasoning="<img src=x onerror=alert(1)>"))
    assert code == 0 and "<img" not in Path(got["report"]["html"]).read_text(encoding="utf-8")


@pytest.mark.parametrize("answer, why", [
    ((SSH_PAGE, "application/pdf", b"%PDF"), "not a web page"),
    ((SSH_PAGE, "text/html", b"<html><body><div id=app></div></body></html>"), "almost no text"),
    (("https://login.example.com/", "text/html", b"<p>Sign in to go on.</p>" * 50), "outside the vendor's site"),
    (TimeoutError("timed out"), "timed out"),
])
def test_a_page_that_opens_but_cannot_be_read_counts_as_not_opened(tmp_path, monkeypatch, audit, answer, why):
    lab.serve(monkeypatch)
    saved = lab.vendorpages.http_get

    def get(url):
        if url != SSH_PAGE:
            return saved(url)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(lab.vendorpages, "http_get", get)
    repo = lab.network(tmp_path)
    code, got = audit(repo, lab.ssh())
    assert code == 0 and ssh_of(got)["support"]["running"]["checked"] is False
    assert why in got["pages_not_opened"][0]["why"]


def test_a_secret_in_an_old_snapshot_never_reaches_the_report(tmp_path, pages, audit):
    files = lab.hardware("17.12.1")
    files["show-running-config-view-full.txt"] += "username ops secret 0 Planted99\n"
    repo = lab.network(tmp_path, {HW: files}, only=())
    rel = {"device": HW, "first_release": "nothing found", "pages_checked": [NOTES]}
    quoted = [{"file": "show-running-config-view-full.txt", "text": "username ops secret 0 Planted99"}]
    code, got = audit(repo, lab.ssh(HW, support=lab.support("17.12.1"), evidence=quoted), releases=[rel])
    assert code == 0 and "<hidden>" in ssh_of(got, HW)["evidence"][0]["text"]
    assert "Planted99" not in str(got) + lab.report_text(got)
