# Tests for snapshot freshness and unattended mode (issue #26, spec #16 stories 1-3, 5-8): every run
# refreshes the advisory data (offline: it uses the cache and says how old it is); when the saved
# snapshot is older than the network's limit (default one day) the scan prints the exact question for
# the model to ask, and runs network-snapshot itself only when the answer is yes; the unattended mode
# asks nothing, refreshes a stale snapshot itself and leads its report with what changed since the
# last run.
# Seams: the 'run' command (argv in; the printed JSON, the report files and the history out). Two
# outside boundaries are replaced: the advisory fetch (internet) and network-snapshot's script (SSH
# to devices), by a stand-in script that writes the report network-snapshot would.
import datetime as dt
import json
import shutil
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

FX = HERE / "fixtures"
NAMES = [d["name"] for d in yaml.safe_load((FX / "snapshots" / "inventory.yaml").read_text(encoding="utf-8"))["devices"]]


def last_markdown(net):
    """The last run's report as text (a run writes JSON, HTML and a workbook: issue #64)."""
    rep = json.loads((net.out / "reports" / "last-report.json").read_text(encoding="utf-8"))
    return vulnscan.report.markdown(rep, vulnscan.load_checks())


def ago(**kw):
    return (dt.datetime.now() - dt.timedelta(**kw)).strftime("%Y-%m-%d %H:%M")


@pytest.fixture
def net(tmp_path, monkeypatch):
    """The sample network's snapshots and advisory cache in a temp folder; no internet, no devices."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    # the model's recorded reads of the end-of-life pages this network asks about (issue #62), so a
    # run has nothing to hand to the model
    (out / "calls").mkdir()
    shutil.copy(FX / "model-calls" / "support-dates-sample.json", out / "calls" / "support-dates.json")
    monkeypatch.setattr(vulnscan, "_today", lambda: dt.date(2026, 12, 10))    # those reads are dated
    calls = {"fetch": 0, "snapshot": []}

    def offline(*a, **k):
        calls["fetch"] += 1
        raise RuntimeError("https://www.cisa.gov/...: URLError: no internet (after 4 tries)")
    monkeypatch.setattr(vulnscan.advisories, "fetch", offline)
    fake_model.judge_all(repo, out)     # the model's calls are saved: nothing waits for the model
    return type("Net", (), {"repo": repo, "out": out, "calls": calls, "tmp": tmp_path})


def snapshot_taken(net, taken, ok=None):
    (net.repo / ".snapshot").mkdir(exist_ok=True)
    rep = {"taken": taken, "target": "all", "commit": "abc1234", "devices_ok": NAMES if ok is None else ok,
           "failures": [], "unsupported_commands": {}, "command_errors": {}}
    (net.repo / ".snapshot" / "last-report.json").write_text(json.dumps(rep), encoding="utf-8")


def fake_snapshot(net, monkeypatch, fail=False):
    """A stand-in for network-snapshot's script: records its arguments, tries to read a prompt (it
    must get no terminal), then writes the report of a run taken now, as the real one does."""
    script = net.tmp / "fake_snapshot.py"
    log = net.tmp / "snapshot-calls.json"
    script.write_text(textwrap.dedent(f"""
        import datetime, json, sys
        from pathlib import Path
        args = sys.argv[1:]
        try:
            input("Password: ")
            prompted = "answered"
        except EOFError:
            prompted = "no terminal"
        calls = json.loads(Path({str(log)!r}).read_text()) if Path({str(log)!r}).exists() else []
        Path({str(log)!r}).write_text(json.dumps(calls + [{{"args": args, "prompt": prompted}}]))
        if {fail!r}:
            sys.exit("no inventory at ...")
        repo = Path(args[args.index("--repo") + 1])
        (repo / ".snapshot").mkdir(exist_ok=True)
        rep = {{"taken": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "target": "all", "commit": "def5678",
               "devices_ok": {NAMES!r}, "failures": [], "unsupported_commands": {{}}, "command_errors": {{}}}}
        (repo / ".snapshot" / "last-report.json").write_text(json.dumps(rep))
        print(json.dumps(rep))
    """), encoding="utf-8")
    monkeypatch.setattr(vulnscan, "SNAPSHOT_SCRIPT", script)
    return lambda: json.loads(log.read_text()) if log.exists() else []


def run(net, monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(net.repo), "--out", str(net.out), *argv])
    monkeypatch.setattr(sys, "stdin", None)      # nothing may wait for an answer on the terminal
    code = vulnscan.main()
    return code, json.loads(capsys.readouterr().out)


def report(net):
    return json.loads((net.out / "reports" / "last-report.json").read_text(encoding="utf-8"))


# ---------- the freshness question ----------
def test_a_snapshot_older_than_a_day_prints_the_question_and_scans_nothing(net, monkeypatch, capsys):
    snapshot_taken(net, ago(days=3))
    code, out = run(net, monkeypatch, capsys)
    assert not code and out["status"] == "question"
    assert out["question"].startswith("The saved snapshot is 3 days old")
    assert "older than this network's limit of 1 day" in out["question"]
    assert out["question"].endswith("Take a fresh snapshot now (read-only, network-snapshot) before the scan?")
    assert out["answers"] == {"yes": "--refresh-snapshot", "no": "--keep-snapshot"}
    assert not (net.out / "reports").exists()


def test_a_fresh_snapshot_is_scanned_without_a_question(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=2))
    code, out = run(net, monkeypatch, capsys)
    assert not code and "status" not in out and out["snapshot"]["decision"] == "fresh"
    assert report(net)["snapshot_freshness"]["is_stale"] is False


def test_an_unread_end_of_life_page_waits_for_the_model(net, monkeypatch, capsys):
    """Issue #62: with no read of Juniper's or Cisco's end-of-life page yet, an interactive run hands
    them to the model in the same judge pass; --judged with nothing read leaves coverage gaps."""
    (net.out / "calls" / "support-dates.json").unlink()
    (net.out / "calls" / "saved-support-dates.json").unlink()     # and the copy the scan saved (issue #65)
    snapshot_taken(net, ago(hours=1))
    _, out = run(net, monkeypatch, capsys)
    mc = out["model_calls"]
    assert out["status"] == "judge" and mc["end_of_support_to_read"] == 2 and "vendor_page" in mc["end_of_support_how"]
    doc = json.loads((net.out / "calls" / "to-judge.json").read_text(encoding="utf-8"))
    assert {a["platform"] for a in doc["end_of_support"]["to_read"]} == {"Cisco ASA", "Juniper Junos"}
    _, out = run(net, monkeypatch, capsys, "--judged")
    assert "status" not in out
    gaps = {g["devices"][0] for g in report(net)["coverage"]["gaps"] if g["kind"] == "support"}
    assert {"asa-01", "srx-01"} <= gaps
    # an unattended run never waits: the same pages are coverage gaps at once
    _, out = run(net, monkeypatch, capsys, "--unattended")
    assert "status" not in out


def test_the_limit_is_set_per_network_in_the_inventory(net, monkeypatch, capsys):
    inv = net.repo / "inventory.yaml"
    inv.write_text(inv.read_text(encoding="utf-8") + "vuln_scan:\n  snapshot_max_age_hours: 96\n", encoding="utf-8")
    snapshot_taken(net, ago(days=3))
    code, out = run(net, monkeypatch, capsys)
    assert out["snapshot"]["decision"] == "fresh" and out["snapshot"]["max_age_hours"] == 96
    inv.write_text(inv.read_text(encoding="utf-8").replace("96", "6"), encoding="utf-8")
    snapshot_taken(net, ago(hours=8))
    code, out = run(net, monkeypatch, capsys)
    assert out["status"] == "question" and "older than this network's limit of 6 hours" in out["question"]


def test_a_limit_that_is_not_a_number_of_hours_stops_the_run(net, monkeypatch, capsys):
    inv = net.repo / "inventory.yaml"
    inv.write_text(inv.read_text(encoding="utf-8") + "vuln_scan:\n  snapshot_max_age_hours: a day\n", encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        run(net, monkeypatch, capsys)
    assert "snapshot_max_age_hours" in str(e.value.code)


def test_devices_with_no_recorded_snapshot_time_are_asked_about(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1), ok=[n for n in NAMES if n != "asa-01"])
    code, out = run(net, monkeypatch, capsys)
    assert out["status"] == "question"
    assert out["question"] == ("No snapshot time is recorded for asa-01, so its age is unknown. Take a fresh "
                               "snapshot now (read-only, network-snapshot) before the scan?")


def test_only_the_scanned_devices_count(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1), ok=[n for n in NAMES if n != "asa-01"])
    code, out = run(net, monkeypatch, capsys, "--site", "hq")
    assert out["snapshot"]["decision"] == "fresh"


def test_no_keeps_the_saved_snapshot_and_says_so_in_the_report(net, monkeypatch, capsys):
    calls = fake_snapshot(net, monkeypatch)
    snapshot_taken(net, ago(days=3))
    code, out = run(net, monkeypatch, capsys, "--keep-snapshot")
    assert not code and out["snapshot"]["decision"] == "kept" and calls() == []
    assert any("scanned as saved (--keep-snapshot)" in n for n in report(net)["notes"])


def test_keeping_a_snapshot_with_no_recorded_time_names_those_devices_not_an_age(net, monkeypatch, capsys):
    """Found by the release evals (#40): asa-01 never snapshotted, the rest taken an hour ago. The
    note said 'older than this network's limit of 1 day: 1 hour old'."""
    snapshot_taken(net, ago(hours=1), ok=[n for n in NAMES if n != "asa-01"])
    code, out = run(net, monkeypatch, capsys, "--keep-snapshot")
    assert out["snapshot"]["decision"] == "kept"
    notes = [n for n in report(net)["notes"] if "--keep-snapshot" in n]
    assert notes == ["no snapshot time is recorded for asa-01; scanned as saved (--keep-snapshot)"]


def test_keeping_a_stale_snapshot_with_an_unknown_device_says_both(net, monkeypatch, capsys):
    snapshot_taken(net, ago(days=3), ok=[n for n in NAMES if n != "asa-01"])
    run(net, monkeypatch, capsys, "--keep-snapshot")
    notes = [n for n in report(net)["notes"] if "--keep-snapshot" in n]
    assert len(notes) == 1 and notes[0].startswith("the snapshot is older than this network's limit of 1 day: 3 days")
    assert "no snapshot time is recorded for asa-01" in notes[0]


def test_yes_runs_network_snapshot_for_the_same_scope_with_no_terminal(net, monkeypatch, capsys):
    calls = fake_snapshot(net, monkeypatch)
    snapshot_taken(net, ago(days=3))
    code, out = run(net, monkeypatch, capsys, "--refresh-snapshot", "--site", "hq")
    assert not code and out["snapshot"]["decision"] == "refreshed"
    (call,) = calls()
    assert call["args"] == ["--repo", str(net.repo), "--site", "hq"] and call["prompt"] == "no terminal"
    fr = report(net)["snapshot_freshness"]
    assert fr["is_stale"] is False and fr["before"]["age_hours"] >= 72


# ---------- advisory data: refreshed every run, the cache when offline ----------
def test_every_run_refreshes_the_advisories_and_offline_says_how_old_the_cache_is(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1))
    code, out = run(net, monkeypatch, capsys)
    assert net.calls["fetch"] == 1 and not code
    adv = report(net)["advisory_cache"]
    assert adv["refreshed"] is False and "no internet" in adv["refresh_error"] and adv["age_days"] >= 19
    note = next(n for n in out["notes"] if n.startswith("advisory refresh failed"))
    assert f"used the cache fetched 2026-11-07, {adv['age_days']} day(s) old" in note
    md = last_markdown(net)
    assert f"fetched 2026-11-07 ({adv['age_days']} days old, not refreshed this run" in md


def test_a_refreshed_cache_is_marked_refreshed(net, monkeypatch, capsys):
    monkeypatch.setattr(vulnscan.advisories, "fetch", lambda *a, **k: {})
    snapshot_taken(net, ago(hours=1))
    run(net, monkeypatch, capsys)
    assert report(net)["advisory_cache"]["refreshed"] is True


def test_the_snapshot_time_comes_from_the_snapshot_repo_history(net, monkeypatch, capsys):
    """No last-report.json: the last commit that changed each device's folder dates its output."""
    import subprocess
    old = (dt.datetime.now() - dt.timedelta(days=5)).astimezone().isoformat(timespec="seconds")
    env = {**__import__("os").environ, "GIT_AUTHOR_DATE": old, "GIT_COMMITTER_DATE": old}
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-q", "-m", "snapshot"]):
        subprocess.run(["git", "-C", str(net.repo), *cmd], check=True, env=env, capture_output=True)
    code, out = run(net, monkeypatch, capsys)
    assert out["status"] == "question" and out["question"].startswith("The saved snapshot is 5 days old")


# ---------- unattended mode ----------
def test_unattended_never_asks_and_refreshes_a_stale_snapshot_itself(net, monkeypatch, capsys):
    calls = fake_snapshot(net, monkeypatch)
    snapshot_taken(net, ago(days=3))
    code, out = run(net, monkeypatch, capsys, "--unattended")
    assert not code and "status" not in out and out["mode"] == "unattended"
    assert out["snapshot"]["decision"] == "refreshed"
    (call,) = calls()
    assert call["prompt"] == "no terminal"


def test_unattended_scans_the_saved_output_when_network_snapshot_fails(net, monkeypatch, capsys):
    calls = fake_snapshot(net, monkeypatch, fail=True)
    snapshot_taken(net, ago(days=3))
    code, out = run(net, monkeypatch, capsys, "--unattended")
    assert not code and out["snapshot"]["decision"] == "refresh failed" and len(calls()) == 1
    assert any(n.startswith("network-snapshot could not refresh the snapshot (network-snapshot stopped: no "
                            "inventory at ...)") for n in out["notes"])


def test_unattended_leads_with_what_changed_since_the_last_run(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1))
    code, first = run(net, monkeypatch, capsys, "--unattended")
    assert first["changes"]["previous_run"] is None and list(first)[0] == "changes"
    assert first["changes"]["lines"] == ["First run: nothing to compare with yet."]
    # The last run, as if it had been different: one CVE not affecting its device yet, one since fixed,
    # a priority since raised, another software version.
    rep = report(net)
    gone = rep["findings"][0]
    gone_dev = gone["devices"][0]
    moved = next(f for f in rep["findings"][1:] if f["type"] == "cve" and f["devices"][0]["priority"] != "P4"
                 and f["devices"][0]["device"] != gone_dev["device"])
    moved_dev = moved["devices"][0]
    hist_file = net.out / "history" / "last-calls.json"
    hist = json.loads(hist_file.read_text(encoding="utf-8"))
    last = hist["devices"]
    del last[gone_dev["device"]]["calls"][gone["id"]]
    last[moved_dev["device"]]["calls"][moved["id"]]["priority"] = "P4"
    edge_now = last["hq-edge-rtr-01"]["version"]
    last["hq-edge-rtr-01"]["version"] = "15.0(1)M"
    last["hq-edge-rtr-01"]["calls"]["CVE-2000-0001"] = {"status": "affected", "priority": "P2", "title": "Old bug"}
    hist_file.write_text(json.dumps(hist), encoding="utf-8")

    code, out = run(net, monkeypatch, capsys, "--unattended")
    ch = out["changes"]
    assert list(out)[0] == "changes" and ch["previous_run"] == rep["generated"]
    assert {"id": gone["id"], "device": gone_dev["device"], "priority": gone_dev["priority"]} in \
        [{k: x[k] for k in ("id", "device", "priority")} for x in ch["new"]]
    assert [{k: x[k] for k in ("id", "device")} for x in ch["resolved"]] == \
        [{"id": "CVE-2000-0001", "device": "hq-edge-rtr-01"}]
    assert [{k: x[k] for k in ("id", "device", "from", "to")} for x in ch["priority_changed"]] == \
        [{"id": moved["id"], "device": moved_dev["device"], "from": "P4", "to": moved_dev["priority"]}]
    assert ch["versions"] == [{"device": "hq-edge-rtr-01", "from": "15.0(1)M", "to": edge_now}]
    md = last_markdown(net)
    assert md.index("## Changed since the last run") < md.index("## Coverage gaps") < md.index("## Summary")
    assert "CVE-2000-0001" in md and "15.0(1)M" in md
    html = sorted((net.out / "reports").glob("*.html"))[-1].read_text(encoding="utf-8")
    assert html.index("Changed since the last run") < html.index("Coverage gaps")


def test_an_interactive_report_keeps_the_coverage_gaps_first(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1))
    run(net, monkeypatch, capsys)
    run(net, monkeypatch, capsys)
    md = last_markdown(net)
    assert md.index("## Coverage gaps") < md.index("## Changed since the last run")
    assert "Nothing changed since the last run" in md


def test_a_site_or_device_run_between_two_full_runs_hides_nothing_from_the_next(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1))
    run(net, monkeypatch, capsys, "--unattended")
    run(net, monkeypatch, capsys, "--unattended", "--device", "asa-01")
    code, out = run(net, monkeypatch, capsys, "--unattended")
    ch = out["changes"]
    assert ch["devices_added"] == [] and set(ch["compared"]) == {d["name"] for d in report(net)["devices"]
                                                                 if d.get("version")}
    assert not any(x.startswith("Not scanned before") for x in ch["lines"])


def test_a_refresh_that_leaves_devices_stale_says_so(net, monkeypatch, capsys):
    snapshot_taken(net, ago(days=3))
    monkeypatch.setattr(vulnscan.freshness, "run_snapshot", lambda *a, **k: {"ok": True, "command": "x", "error": None})
    code, out = run(net, monkeypatch, capsys, "--unattended")
    assert out["snapshot"]["decision"] == "refreshed"
    assert any(n.startswith("network-snapshot ran, but the saved output of") and "limit of 1 day" in n
               for n in out["notes"])


def test_an_unexpected_advisory_error_does_not_stop_an_unattended_run(net, monkeypatch, capsys):
    def broken(*a, **k):
        raise KeyError("vulnerabilities")
    monkeypatch.setattr(vulnscan.advisories, "fetch", broken)
    snapshot_taken(net, ago(hours=1))
    code, out = run(net, monkeypatch, capsys, "--unattended")
    assert not code and out["advisories"]["refresh_error"].startswith("KeyError")


def test_offline_skips_the_refresh(net, monkeypatch, capsys):
    snapshot_taken(net, ago(hours=1))
    code, out = run(net, monkeypatch, capsys, "--offline")
    assert net.calls["fetch"] == 0 and any(n.startswith("advisories not refreshed (--offline)") for n in out["notes"])


# ---------- something the scan needs is missing (issue #101) ----------
def stopped(net, monkeypatch, capsys, *argv):
    with pytest.raises(SystemExit) as e:
        run(net, monkeypatch, capsys, *argv)
    cap = capsys.readouterr()
    assert e.value.code == 3 and cap.out == ""
    return json.loads(cap.err.splitlines()[-1])


@pytest.fixture
def new(net, monkeypatch):
    """Setup is done but nothing is collected: an inventory and no device output. The real
    network-snapshot script is what a refresh runs, with no password to be found."""
    for d in net.repo.iterdir():
        if d.is_dir():
            shutil.rmtree(d)
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    return net


def test_no_inventory_stops_before_any_question(net, monkeypatch, capsys):
    (net.repo / "inventory.yaml").unlink()
    err = stopped(net, monkeypatch, capsys)
    assert (err["error"], err["skill"]) == ("no_inventory", "network-vuln-scan")
    assert "/network-ops:network-setup" in err["message"]


def test_nothing_collected_yet_offers_a_snapshot_not_setup(new, monkeypatch, capsys):
    code, out = run(new, monkeypatch, capsys)       # asked: take one now?
    assert code == 0 and out["status"] == "question" and "Take a fresh snapshot now" in out["question"]
    err = stopped(new, monkeypatch, capsys, "--keep-snapshot")
    assert err["error"] == "no_snapshot" and "network-snapshot" in err["message"]
    assert "network-setup" not in err["message"]


def test_a_scheduled_scan_passes_on_what_the_first_snapshot_lacked(new, monkeypatch, capsys):
    err = stopped(new, monkeypatch, capsys, "--unattended")
    assert err["error"] == "no_password" and "/network-ops:network-setup" in err["message"]


def test_an_old_snapshot_is_still_scanned_when_the_refresh_lacks_something(net, monkeypatch, capsys):
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    snapshot_taken(net, ago(days=3))
    code, _ = run(net, monkeypatch, capsys, "--unattended")
    [note] = [n for n in report(net)["notes"] if "could not refresh the snapshot" in n]
    assert code == 0 and "needs a read-only login" in note and "/network-ops:network-setup" in note
    assert '{"error"' not in note and "stopped" not in report(net)["snapshot_freshness"]["refresh"]
