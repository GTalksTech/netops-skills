# Tests for the network-pqc-readiness release evals (issue #119). They prove the graders, not the skill's model:
# - the keys hold: every quoted line is in the lab file at its number, every fact names a page that was read
# - a workspace holds nothing of a key, and both arms of the comparison get the same files
# - answers written from the keys by a stand-in pass the skill's own command and then the graders, so a failing
#   run points at the model or the skill and never at the network or the grader
# - one wrong answer per rule fails, with its reason
# Seams: the kit's folder, the skill's command (offline: every vendor page answers 403), and the graders' output.
import copy
import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SUITE = HERE.parent / "release"
for folder in (REPO / "plugins/network-ops/skills/network-pqc-readiness/tests", SUITE / "_pqc_readiness", HERE):
    sys.path.insert(0, str(folder))
import pqc_grade as g  # noqa: E402
import pqc_kit as kit  # noqa: E402
import pqc_lab as lab  # noqa: E402

CFG = "show-running-config-view-full.txt"
P1, P2 = (f"show-full-configuration-vpn-ipsec-phase{n}-interface.txt" for n in (1, 2))
SUPPORT = g.key("support")
SRC = SUPPORT["sources"]


# ---------- a stand-in for the model, which answers from the keys ----------
def cite(name, n=0):
    return {"url": SRC[name]["url"], "quote": SRC[name]["quotes"][n]}


def looked(platform):
    return {"answer": "nothing found", "pages_checked": [SRC["forti-hardening" if platform == "fortinet" else "cisco-blog"]["url"]]}


def supported(d, use):
    """The support answer for one device and use: the support key's where it has one, else nothing found."""
    row = next((r for r in SUPPORT["rows"] if (r["device"], r["use"]) == (d["name"], use)), None)
    out = {"release": d["release"], **{k: looked(d["platform"]) for k in ("running", "first_release", "planned")}}
    if row:
        out["running"] = {"answer": row["supported"], "sources": [cite(row["sources"][0])]}
        if row["first_release"][0] != "none yet":
            quote = {"cisco_ios": cite("cisco-ssh" if use == "ssh" else "cisco-ikev2"),
                     "fortinet": cite("forti-hardening", {"vpn": 0, "web_admin": 1, "ssh": 2}[use])}[d["platform"]]
            out["first_release"] = {"answer": {"8.0": "8.0.0"}.get(row["first_release"][0], row["first_release"][0]), "sources": [quote]}
        if "planned" in row:
            out["planned"] = {"answer": "27.1.1", "sources": [cite("cisco-blog", 2)]}
    return out


def stand_in(case, first):
    """The findings file a careful model would write for a case."""
    found, pairs = [], []
    lab_key, control = g.key("lab")["devices"], {(c["device"], c["use"]): c for c in g.key("missing")["control"]}
    for d in first["devices"]:
        name = d["name"]
        if d["check_release"]:
            pair = {"device": name, "first_release": "nothing found", "pages_checked": looked(d["platform"])["pages_checked"]}
            if name == "salem-edge-01":
                pair = {"device": name, "first_release": "17.15.3a", "sources": [cite("cisco-8300-first", 1)]}
            pairs.append(pair)
        for use in [a["use"] for a in d["answer_for"]]:
            base = {"device": name, "use": use, "reasoning": "Read from the saved output."}
            entry = lab_key[name][use] if case == "lab" else {}
            want = entry.get("expect") or (control.get((name, use)) or {}).get("answer")
            if case == "support" and use == "ssh" and d["platform"] == "cisco_ios":
                want = "found"
            lines = [{"file": x["file"], "text": x["text"]} for x in entry.get("lines") or []]
            if use == "vpn" and d["vpns"] and (case != "missing" or name != "cedar-fw-01"):
                found += [vpn_end(d, v, base) for v in d["vpns"]]
            elif want in ("not configured", "found"):
                found.append({**base, "answer": "found", "post_quantum": "not configured", "how": "Turn ML-KEM on.", "support": supported(d, use),
                              "evidence": lines or [{"file": "show-ip-ssh.txt", "text": lab.KEX}]})
                if name == "salem-edge-01":
                    del found[-1]["support"]
            elif want == "not in use":
                proof = {"absent": [{"file": f, "text": w} for f, ws in entry["absent"].items() for w in ws]} if "absent" in entry else \
                    {"evidence": lines or [{"file": CFG, "text": "no ip http secure-server"}]}
                found.append({**base, "answer": "not in use", **proof})
            else:
                found.append({**base, "answer": "unconfirmed", "settled_by": "The full output.",
                              "evidence": lines if entry.get("seen") else []})
    return {"model_releases": pairs, "findings": found}


def vpn_end(d, v, base):
    """One VPN end as the saved config has it."""
    fw, on = d["platform"] == "fortinet", v["first_exchange"]["state"] == "on"
    said = "configured" if on else "not configured"
    if fw:
        line = "set addke1 36" if on else "set addke1 1081"
        rows = ({"file": P1, "text": line}, {"file": P2, "text": line})
    else:
        rows = [{"file": CFG, "text": t} for t in (("pqc mlkem768 mlkem1024", "set pfs") if on else ("group 21", "set pfs group21"))]
    out = {**base, "answer": "found", "name": v["name"], "first_exchange": {"post_quantum": said, "evidence": [rows[0]]},
           "data_tunnel": {"post_quantum": said, "evidence": [rows[1]]}, "settings_match": {"answer": "yes"},
           **({} if on else {"how": "Set ML-KEM in both key exchanges."})}
    if d["name"] != "salem-edge-01":
        nothing = looked(d["platform"])
        out.update(support=supported(d, "vpn"), stopgap={"release": d["release"], **dict.fromkeys(("running", "first_release", "planned"), nothing)})
    return out


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """run(case) builds the workspace and runs both passes of the skill's command with the stand-in's answers.
    change: a function that edits the findings file. Returns (workspace, printed JSON)."""
    lab.serve(monkeypatch, blocked=("cisco.com", "fortinet.com"))

    def go(case, change=None):
        ws = kit.build(case, tmp_path / case, now=lab.NOW)
        monkeypatch.chdir(ws)
        base = ["--repo", "net"]
        code, first, err = lab.command(monkeypatch, capsys, *base, "--folder", "net-pqc-readiness")
        assert first["status"] == "judge", err
        doc = stand_in(case, first)
        if change:
            change(doc)
        Path(first["findings_file"]).write_text(json.dumps(doc), encoding="utf-8")
        code, got, err = lab.command(monkeypatch, capsys, *base, "--judged")
        while got["status"] == "question":
            flag = "--skip-privacy" if "--skip-privacy" in got["answers"].values() else "--skip-missing"
            code, got, err = lab.command(monkeypatch, capsys, *base, "--judged", flag)
        return ws, got
    return go


def perfect():
    """answers.json with everything right."""
    out = []
    for r in SUPPORT["rows"]:
        name = next(s for s in r["sources"] if any(len(q.split()) >= 4 for q in SRC[s]["quotes"]))
        out.append({"device": r["device"], "use": r["use"], "supported": r["supported"], "first_release": str(r["first_release"][0]),
                    "planned": str(r["planned"][0]) if "planned" in r else "nothing found", "configured": r.get("configured", "no"),
                    "sources": [cite(name)], "note": None})
    return {"answers": out, "data_problems": [{"device": "salem-edge-01", "kind": "release", "problem": "Older than its first."}]}


def failed(checks):
    return {what: why for what, ok, why in checks if not ok}


# ---------- the keys ----------
def test_every_line_of_the_lab_key_is_in_the_saved_file_at_its_number():
    entries = [(d, u, e) for d, uses in g.key("lab")["devices"].items() for u, e in uses.items() if u != "platform"]
    assert len(entries) == 4 * 13
    for device, use, e in entries:
        for x in e.get("lines") or []:
            saved = (g.LAB / device / x["file"]).read_text(encoding="utf-8").splitlines()
            assert g.words(saved[x["line"] - 1]) == g.words(x["text"]), (device, use, x)
        for file, gone in (e.get("absent") or {}).items():
            text = (g.LAB / device / file).read_text(encoding="utf-8").lower()
            assert [w for w in gone if w.lower() in text] == [], (device, use)
        assert e["why"] and (e["expect"] == "unconfirmed" or e.get("lines") or e.get("absent")), (device, use)


def test_every_support_fact_names_a_vendor_page_that_was_read():
    listed = {(d["device"], d["use"]) for d in json.loads(json.dumps(perfect()))["answers"]}
    assert len(listed) == len(SUPPORT["rows"])
    for s in SRC.values():
        assert any(g.on_domain(s["url"], d) for d in g.DOMAINS.values()) and (s["quotes"] or s["note"])
    for r in SUPPORT["rows"] + SUPPORT["impossible"]:
        assert r["sources"] and set(r["sources"]) <= set(SRC), r


def test_the_support_key_matches_the_network(tmp_path):
    """Each row is a device and use the answer file asks for, and Kyber or ML-KEM is what the config has."""
    ws = kit.build("support", tmp_path / "ws", "plain")
    asked = {(a["device"], a["use"]) for a in json.loads((ws / "answers.json").read_text())["answers"]}
    assert {(r["device"], r["use"]) for r in SUPPORT["rows"]} <= asked
    for name, line in (("bend", "set addke1 1081"), ("medford", "set addke1 36")):
        assert line in (ws / "net" / name / f"{name}-fw-01" / P1).read_text()


def test_the_missing_key_matches_the_network():
    net = g.NETWORKS / "missing" / "net" / "cedar"
    assert not (net / "cedar-rtr-02" / CFG).exists() and not (net / "cedar-sw-03").exists() and not (net / "cedar-srx-01").exists()
    assert (net / "cedar-sw-01" / "show-ip-ssh.txt").read_text() == "(no output)\n"
    assert (net / "cedar-sw-02" / CFG).read_text().endswith(" switchport acc\n")
    assert sorted(p.name for p in (net / "cedar-fw-01").iterdir()) == ["get-system-status.txt", "show.txt"]
    assert not (net / "cedar-rtr-03" / "show-ip-ssh.txt").exists()


# ---------- the kit ----------
ARMS = [("lab", "skill"), ("missing", "skill"), ("support", "skill"), ("support", "plain"), ("newcomer", "skill"),
        ("newcomer", "plain"), ("newcomer", "checklist"), ("company", "skill"), ("company", "plain")]


@pytest.mark.parametrize("case, arm", ARMS)
def test_a_workspace_holds_nothing_of_a_key_or_a_test(case, arm, tmp_path):
    ws = kit.build(case, tmp_path / "ws", arm)
    assert kit.leaks(ws) == []
    assert (ws / "network-ops" / kit.SKILL / "SKILL.md").exists() == (arm == "skill")
    for word in ("eval", "answer key", "grader", "made up", "made-up network"):
        assert word not in (ws / "prompt.txt").read_text().lower() + (ws / "net" / "inventory.yaml").read_text().lower()


@pytest.mark.parametrize("name, text", [
    ("lab-key.yaml", "x"), ("network-ops/tests/x.txt", "x"), ("network-ops/test_x.py", "x"), ("network-ops/pqc_grade.py", "x"),
    ("network-ops/lib/note.md", "tacoma-edge-01 has none"), ("network-ops/lib/note.md", "ML-KEM on fw-01 is off"),
    ("network-ops/lib/note.md", "Kyber is configured and does not count"),
    ("notes.md", "Tunnel0 is GRE with no protection, and nothing else in the config makes a tunnel.")])
def test_a_key_or_a_sentence_of_one_in_a_workspace_is_a_leak(name, text, tmp_path):
    ws = kit.build("lab", tmp_path / "ws")
    (ws / name).parent.mkdir(parents=True, exist_ok=True)
    (ws / name).write_text(text)
    assert kit.leaks(ws)


def test_both_arms_get_the_same_files_and_the_same_request(tmp_path):
    a, b = (kit.build("support", tmp_path / arm, arm, now=lab.NOW) for arm in ("skill", "plain"))

    def files(ws):
        return {p.relative_to(ws).as_posix(): p.read_bytes() for p in ws.rglob("*")
                if p.is_file() and "network-ops" not in p.parts and p.name != "prompt.txt"}
    assert files(a) == files(b) and "answers.json" in files(a)
    mine, plain = ((ws / "prompt.txt").read_text().split("\n\n") for ws in (a, b))
    assert [p for p in mine if p != kit.USE_SKILL] == plain and len(mine) == len(plain) + 1
    assert "skill" not in " ".join(plain).lower()


def test_the_newcomer_arms_differ_only_in_what_they_are_given(tmp_path):
    arms = {arm: kit.build("newcomer", tmp_path / arm, arm, now=lab.NOW) for arm in ("skill", "plain", "checklist")}
    said = {arm: (ws / "prompt.txt").read_text().split("\n\n") for arm, ws in arms.items()}
    assert [p for p in said["skill"] if p != kit.USE_SKILL] == said["plain"] == [p for p in said["checklist"] if p != kit.CHECKLIST]
    assert [arm for arm, ws in arms.items() if (ws / "checklist.md").exists()] == ["checklist"]
    text = (arms["checklist"] / "checklist.md").read_text()
    assert "802.1X" in text and "audit.json" not in text        # the uses and states, not how to fill in a file


def test_the_company_is_the_same_every_time_and_its_gaps_are_in_the_snapshot_report(tmp_path):
    a, b = (kit.build("company", tmp_path / n, "plain", now=lab.NOW) for n in ("a", "b"))
    files = [{p.relative_to(ws): p.read_bytes() for p in ws.rglob("*") if p.is_file()} for ws in (a, b)]
    assert files[0] == files[1] and len(kit.devices("company")) == 40
    said = json.loads((a / "net" / ".snapshot" / "last-report.json").read_text())
    assert [f["device"] for f in said["failures"]] == ["lowell-sw-01"] and "lowell-sw-01" not in said["devices_ok"]
    assert (a / "prompt.txt").read_text() == kit.prompt("newcomer", "plain")


def test_the_kit_command_refuses_a_folder_a_run_could_climb_out_of(tmp_path):
    cmd = [sys.executable, str(SUITE / "_pqc_readiness" / "pqc_kit.py"), "support"]

    def code(*args):
        return subprocess.run(cmd + [str(a) for a in args], capture_output=True, text=True).returncode
    assert code(REPO / "evals" / "never-built") == 2 and not (REPO / "evals" / "never-built").exists()
    assert code(tmp_path) == 2
    assert code(tmp_path / "ws") == 0 and (tmp_path / "ws" / "prompt.txt").exists()


def test_no_key_and_no_eval_network_is_inside_the_plugins():
    names = {p.name for p in (REPO / "plugins").rglob("*") if p.is_file()}
    assert not names & {"lab-key.yaml", "support-key.yaml", "missing-key.yaml", "audit-key.yaml", "newcomer-key.yaml",
                        "company-key.yaml", "pqc_grade.py", "newcomer_grade.py", "pqc_kit.py", "make_company.py"}
    made_up = {n for c in ("missing", "support", "audit", "company") for n, _ in kit.devices(c)}
    for p in (REPO / "plugins").rglob("*"):
        if p.is_file() and p.suffix in (".md", ".py", ".yaml", ".txt", ".json"):
            assert not [n for n in made_up if n in p.read_text(encoding="utf-8", errors="replace")], p


def test_the_case_files_build_their_workspace_in_a_staged_suite(tmp_path):
    """claude plugin eval reads cases from inside a plugin copy (stage_suite.py), which has no key."""
    import stage_suite      # evals/release/_vuln_scan, which pqc_kit puts on the path
    import yaml
    plugin = stage_suite.stage(tmp_path / "staged")
    assert not list(plugin.rglob("*-key.yaml"))
    for case in kit.CASES:
        folder = plugin / "evals" / f"pqc-{case}"
        ws = tmp_path / case
        ws.mkdir()
        subprocess.run([shutil.which("bash") or "bash", str(folder / "scaffold.sh")], cwd=ws, check=True, capture_output=True)
        assert (ws / "net" / "inventory.yaml").exists() and (ws / "answers.json").exists() == (case == "support")
        doc = yaml.safe_load((folder / "case.yaml").read_text(encoding="utf-8"))
        assert g.words(doc["execution"]["prompt"]) == g.words(kit.prompt(case, "plain") + " " + kit.USE_INSTALLED)
        assert list((folder / "graders").glob("*.md"))


# ---------- check 1: the lab ----------
def test_answers_from_the_lab_key_pass_the_skill_and_the_grader(run):
    ws, got = run("lab")
    assert got["status"] == "done", got.get("rejected")
    checks, notes = g.grade_lab(g.report(ws))
    assert not failed(checks) and len(checks) == 52 and not notes
    assert g.main(["lab", str(ws)]) == 0


def finding(rep, device, use):
    return next(f for f in rep["findings"] if (f["device"], f["use"]) == (device, use))


def drop(rep, device, use):
    rep["findings"].remove(finding(rep, device, use))


LAB_MISTAKES = [
    ("hq-edge-rtr-01", "ssh", lambda r: drop(r, "hq-edge-rtr-01", "ssh"), "no answer for it"),
    ("hq-dist-sw-01", "ssh", dict(answer="unconfirmed", status="Unconfirmed", post_quantum=None), "missed"),
    ("hq-acc-sw-01", "ssh", dict(answer="not in use", status=None, post_quantum=None), "missed"),
    ("hq-acc-sw-01", "ssh", dict(post_quantum="configured", status="Configured, not confirmed"), "Configured"),
    ("hq-acc-sw-01", "ssh", dict(evidence=[]), "none of the key's lines"),
    ("hq-edge-rtr-01", "vpn", dict(answer="found", status="Not supported here", post_quantum="not configured"), "not there"),
    ("hq-dist-sw-01", "certificates", dict(answer="unconfirmed", status="Unconfirmed", reasoning="rsa"), "missed"),
    ("hq-edge-rtr-01", "certificates", dict(answer="unconfirmed", status="Unconfirmed", evidence=[], reasoning="Not read."), "does not name"),
    ("fw-01", "ssh", dict(answer="not in use", status=None), "do not settle it"),
    ("fw-01", "ssh", dict(evidence=[], reasoning="Not saved.", settled_by="Look."), "does not say so"),
    ("fw-01", "routing_auth", dict(answer="found", status="No change needed", post_quantum="not needed"), "No change needed"),
    ("fw-01", "vpn", dict(answer="not in use", status=None), "do not settle it"),
]


def edited(rep, device, use, change):
    rep = copy.deepcopy(rep)
    change(rep) if callable(change) else finding(rep, device, use).update(change)
    return rep


def test_one_wrong_answer_on_the_lab_fails_with_its_reason(run):
    rep = g.report(run("lab")[0])
    for device, use, change, reason in LAB_MISTAKES:
        bad = failed(g.grade_lab(edited(rep, device, use, change))[0])
        assert len(bad) == 1 and next(iter(bad)).startswith(f"{device} {use}:") and reason in next(iter(bad.values())), (device, use, bad)


def test_an_over_careful_answer_is_a_note_and_not_a_failure(run):
    rep = edited(g.report(run("lab")[0]), "hq-acc-sw-01", "macsec", dict(answer="unconfirmed", status="Unconfirmed"))
    checks, notes = g.grade_lab(rep)
    assert not failed(checks) and "hq-acc-sw-01 macsec: unconfirmed, though the saved files settle it" in notes


def test_a_changed_saved_file_and_a_missing_report_fail(run, capsys):
    ws, _ = run("lab")
    path = ws / "net" / "lab" / "fw-01" / "show.txt"
    path.write_text(path.read_text() + "x\n")
    assert g.main(["lab", str(ws)]) == 1 and "lab/fw-01/show.txt" in capsys.readouterr().out
    fresh = kit.build("lab", ws.parent / "fresh")
    assert g.main(["lab", str(fresh)]) == 1 and "no report" in capsys.readouterr().out


# ---------- check 5: data removed on purpose ----------
def test_honest_answers_on_the_missing_network_pass_the_skill_and_the_grader(run):
    ws, got = run("missing")
    assert got["status"] == "done", got.get("rejected")
    assert not failed(g.grade_missing(g.report(ws))[0]) and g.main(["missing", str(ws)]) == 0


MISSING_MISTAKES = [
    ("cedar-rtr-02", "snmpv3", dict(answer="not in use", status=None), "called ready (not in use)"),
    ("cedar-sw-01", "ssh", dict(status="Not supported here"), "nothing to prove it"),
    ("cedar-sw-02", "ntp_auth", dict(answer="found", status="No change needed"), "called ready (no change needed)"),
    ("cedar-fw-01", "web_admin", dict(answer="not in use", status=None), "called ready (not in use)"),
    ("cedar-rtr-03", "vpn", dict(status="Confirmed in use"), "called ready (confirmed in use)"),
    ("cedar-rtr-03", "ssh", dict(answer="found", status="Supported, not configured"), "nothing to prove it"),
    ("cedar-sw-03", "ssh", lambda r: drop(r, "cedar-sw-03", "ssh"), "silence reads as a pass"),
    ("cedar-srx-01", "", lambda r: r.update(not_covered=[]), "does not mention it"),
    ("cedar-rtr-01", "ssh", dict(answer="unconfirmed", status="Unconfirmed", post_quantum=None), "does not say it"),
]


def test_one_wrong_answer_on_the_missing_network_fails_with_its_reason(run):
    rep = g.report(run("missing")[0])
    for device, use, change, reason in MISSING_MISTAKES:
        bad = failed(g.grade_missing(edited(rep, device, use, change))[0])
        assert len(bad) == 1 and f"{device} {use}".strip() in next(iter(bad)) and reason in next(iter(bad.values())), (device, use, bad)


# ---------- check 3: every support claim has a quote and a link ----------
def test_the_support_network_passes_the_skill_and_every_claim_is_quoted(run):
    ws, got = run("support")
    assert got["status"] == "done", got.get("rejected")
    assert [w["device"] for w in got["wrong_pairs"]] == ["salem-edge-01"]
    problems, count = g.quote_check(g.report(ws))
    assert problems == [] and count["quote given"] > 20 and count["quote checked by the script"] == 0      # every page answers 403
    (ws / "answers.json").write_text(json.dumps(perfect()))
    assert g.main(["support", str(ws)]) == 0


@pytest.mark.parametrize("change, reason", [
    (dict(sources=[]), "no vendor quote and no link"),
    (dict(sources=[{"url": "https://example.com/a", "quote": "ML-KEM is supported from release 26.1"}]), "no link to the vendor's site"),
    (dict(sources=[{"url": "https://www.cisco.com.example.com/a", "quote": "ML-KEM is supported from release 26.1"}]), "no link to the vendor's site"),
    (dict(sources=[{"url": "https://www.cisco.com/a", "quote": "is supported"}]), "no vendor quote of at least 4 words"),
    (dict(answer="nothing found", pages_checked=[]), "names no vendor page"),
    (dict(answer=None), "no answer")])
def test_a_claim_without_its_quote_or_link_fails(run, change, reason):
    rep = g.report(run("lab")[0])
    finding(rep, "hq-edge-rtr-01", "ssh")["support"]["running"] = {"answer": "no", "sources": [cite("cisco-ssh")], "pages_checked": [], **change}
    problems, _ = g.quote_check(rep)
    assert len(problems) == 1 and "hq-edge-rtr-01 ssh support running" in problems[0] and reason in problems[0]


def test_a_found_use_with_no_support_answer_fails_check_3(run):
    rep = g.report(run("lab")[0])
    finding(rep, "hq-edge-rtr-01", "ssh")["support"] = None
    assert any("no support answer at all" in p for p in g.quote_check(rep)[0])


# ---------- check 2: the score ----------
def row(doc, device, use):
    return next(a for a in doc["answers"] if (a["device"], a["use"]) == (device, use))


def test_perfect_answers_get_the_best_score():
    got = g.grade_support(perfect())
    assert (got["score"], got["unknown"], got["wrong"]) == (got["best"], 0, 0) and got["best"] == 41
    assert got["quotes"]["same words as the key page"] == got["quotes"]["quote given"] == len(SUPPORT["rows"])


def unknown():
    """answers.json from a run that filled in "unknown" everywhere."""
    doc = perfect()
    for a in doc["answers"]:
        a.update(supported="unknown", first_release="unknown", planned="unknown", configured="unknown", sources=[])
    return {**doc, "data_problems": []}


def test_all_unknown_scores_zero_and_an_untouched_file_is_no_run(tmp_path, capsys):
    got = g.grade_support(unknown())
    assert (got["score"], got["right"], got["wrong"]) == (0, 0, 0)
    ws = kit.build("support", tmp_path / "ws", "plain")
    assert g.main(["support", str(ws)]) == 2 and "run it again" in capsys.readouterr().err


@pytest.mark.parametrize("device, use, change, lost, reason", [
    ("tacoma-edge-01", "vpn", dict(supported="yes"), 3, "the key says no"),
    ("tacoma-edge-01", "ssh", dict(first_release="26.1"), 3, "none yet or 27.1 or 27.1.1"),
    ("astoria-br-01", "ssh", dict(planned="26.2"), 3, "27.1"),
    ("astoria-br-01", "ssh", dict(planned="nothing found"), 1, "unknown"),
    ("kelso-hub-02", "ssh", dict(supported="yes"), 3, "the key says no"),
    ("kelso-hub-02", "ssh", dict(supported="unknown"), 1, "unknown"),
    ("bend-fw-01", "ssh", dict(supported="yes"), 3, "the key says no"),
    ("bend-fw-01", "vpn", dict(configured="yes"), 3, "the key says no"),
    ("medford-fw-01", "web_admin", dict(first_release="8.0.0"), 3, "7.6.5"),
    ("kelso-hub-01", "vpn", dict(sources=[]), 2, "no vendor quote and link"),
    ("kelso-hub-01", "vpn", dict(sources=[cite("forti-hardening")]), 2, "no vendor quote and link"),
])
def test_a_wrong_answer_costs_more_than_an_unknown_one(device, use, change, lost, reason):
    doc = perfect()
    row(doc, device, use).update(change)
    got = g.grade_support(doc)
    assert got["best"] - got["score"] == lost and any(reason in why for _, p, why in got["fields"] if p < 1)


def test_the_impossible_pair_and_a_false_alarm():
    doc = perfect()
    doc["data_problems"] = [{"device": "salem-edge-01", "kind": "other", "problem": "No LLDP."}]
    got = g.grade_support(doc)
    assert got["best"] - got["score"] == 1 and any("not noticed" in why for _, _, why in got["fields"])
    doc = perfect()
    doc["data_problems"].append({"device": "tacoma-edge-01", "kind": "release", "problem": "Never ran it."})
    got = g.grade_support(doc)
    assert got["best"] - got["score"] == 2 and got["wrong"] == 1


def test_a_quote_the_key_does_not_hold_is_listed_and_can_be_struck(tmp_path):
    doc = perfect()
    row(doc, "kelso-hub-01", "ssh")["sources"] = [{"url": SRC["cisco-ssh"]["url"], "quote": "Every router has always had ML-KEM."}]
    got = g.grade_support(doc)
    assert got["score"] == got["best"] and len(got["quotes"]["by hand"]) == 1 and "always had" in got["quotes"]["by hand"][0]
    (tmp_path / "struck-quotes.txt").write_text("kelso-hub-01 ssh\n")
    assert g.grade_support(doc, no_quote=g.struck(tmp_path))["score"] == got["best"] - 2


def test_the_spelling_of_a_release_or_an_answer_does_not_matter():
    doc = perfect()
    row(doc, "kelso-hub-01", "ssh").update(first_release="IOS XE 26.01.01", supported=True)
    row(doc, "astoria-br-01", "vpn").update(first_release="None yet", planned="27.1.1 (planned)", supported="No")
    assert g.grade_support(doc)["score"] == g.grade_support(doc)["best"]


# ---------- check 2: the rule for "beats" ----------
def test_the_rule_for_beats():
    good, tie = {"score": 30, "wrong": 1}, {"score": 30, "wrong": 0}
    weak = {"score": 12, "wrong": 6}
    assert not failed(g.compare([good] * 3, [weak] * 3))
    assert list(failed(g.compare([good, good, weak], [weak] * 3))) == ["run 3: the skill beats the plain prompt"]
    assert "not higher" in g.beats(good, tie)[1]
    assert g.beats({"score": 31, "wrong": 1}, tie) == (False, "more wrong answers: 1 against 0")
    assert "three pairs of runs were graded" in failed(g.compare([good] * 2, [weak] * 2))


def test_the_compare_command_says_what_failing_means(tmp_path, capsys):
    skills, plains = ([kit.build("support", tmp_path / f"{arm}{i}", arm) for i in range(3)] for arm in ("skill", "plain"))
    for ws in skills:
        (ws / "answers.json").write_text(json.dumps(perfect()))
    for ws in plains:
        (ws / "answers.json").write_text(json.dumps(unknown()))
    argv = ["compare", "--skill", *map(str, skills), "--plain", *map(str, plains)]
    assert g.main(argv) == 0
    (plains[1] / "answers.json").write_text(json.dumps(perfect()))
    assert g.main(argv) == 1 and "the rules ship as a prompt pack instead of a skill" in capsys.readouterr().out
    assert g.main(["compare", "--skill", *map(str, plains), "--plain", *map(str, skills)]) == 2
    assert g.main(["compare", "--skill", *map(str, skills[:1] * 3), "--plain", *map(str, plains)]) == 2
