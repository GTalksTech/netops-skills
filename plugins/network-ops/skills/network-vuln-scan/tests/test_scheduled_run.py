# Tests for the scheduled run as a plain script and the model's saved calls (issue #65, spec #16
# stories 56, 57 and "User data"): a call that passed the check is saved, keyed by the advisory's
# revision and the evidence, and reused by later runs (a script-only one too) until either changes;
# a script-only run with no model gives the full report with new matches not judged yet at their
# worst-case priority, and leads with them; a later harness run judges them; the scan data lives in a
# folder next to the snapshot repo, outside git, chosen on the first run.
# Seam: the 'run' command (argv in; the printed JSON, the report and the scan folder out), on the
# small IOS XE network of modelcalls_lab. Offline (the advisory refresh is a stand-in); the clock
# is pinned.
import datetime as dt
import json
import sys

import pytest
import yaml

import fake_model
import modelcalls_lab as lab
from modelcalls_lab import CONFIG, SNMP, WEBUI, WEBUI_2

import fixoptions  # noqa: E402  (on the path through modelcalls_lab)
import scanfolder  # noqa: E402
import vulnscan  # noqa: E402


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    lab.pin_clock(monkeypatch)
    monkeypatch.setattr(vulnscan.advisories, "fetch", lambda *a, **k: {})


def run(repo, monkeypatch, capsys, *argv, out=None):
    """One 'run' (--keep-snapshot: the snapshot's age is not the subject). out: --out, when given.
    Returns the printed JSON."""
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--keep-snapshot",
                                      *(["--out", str(out)] if out else []), *argv])
    monkeypatch.setattr(sys, "stdin", None)
    assert vulnscan.main() == 0
    return json.loads(capsys.readouterr().out)


def saved(out):
    return {(c["cve"], c["device"]): c for c in lab.load(out / "calls" / "saved-calls.json")["calls"]}


def report(out):
    return lab.load(out / "reports" / "last-report.json")


def bump_revision(out, cid, revision="9.9.9"):
    """The vendor revised its advisory since the call was made (a later fetch wrote the new record)."""
    path = out / "advisories" / "cve" / f"{cid}.json"
    rec = lab.load(path)
    rec["advisory"]["revision"] = revision
    path.write_text(json.dumps(rec), encoding="utf-8")


# ---------- saved calls ----------
def test_a_call_that_passed_the_check_is_saved_with_its_advisory_revision_and_evidence(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls())
    got = run(repo, monkeypatch, capsys, "--unattended", out=out)
    assert got["model_calls"]["accepted"] == 10
    keep = saved(out)
    assert len(keep) == 10
    webui = keep[(WEBUI, "rtr-01")]
    assert webui["advisory"] == {"id": "cisco-sa-iosxe-webui-privesc-j22SaA4z", "revision": "2.6.0"}
    assert webui["evidence_id"] == lab.entry(report(out), WEBUI, "rtr-01")[1]["proof"]["evidence_id"]
    assert webui["status"] == "affected" and webui["vendor_quote"]


def test_a_script_only_run_reuses_saved_calls_even_when_the_calls_file_is_gone(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls())
    run(repo, monkeypatch, capsys, "--unattended", out=out)
    (out / "calls" / "calls.json").unlink()             # the model's file is a scratch pad; the saved calls stay
    got = run(repo, monkeypatch, capsys, "--unattended", out=out)
    assert got["model_calls"]["accepted"] == 10 and got["model_calls"]["waiting"] == 0
    assert lab.entry(report(out), WEBUI, "rtr-02")[0] == "not_affected"
    assert got["changes"]["lines"][0].startswith("Nothing changed since the last run")


def test_a_saved_call_is_not_reused_once_the_advisory_revision_changes(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls())
    run(repo, monkeypatch, capsys, "--unattended", out=out)
    bump_revision(out, WEBUI)
    got = run(repo, monkeypatch, capsys, "--unattended", out=out)
    rep = report(out)
    for dev in ("rtr-01", "rtr-02"):
        sec, x = lab.entry(rep, WEBUI, dev)
        assert sec == "unconfirmed" and x["model_call"]["state"] == "stale"
        assert x["reason"]["code"] == "not judged"
    assert lab.entry(rep, WEBUI, "rtr-01")[1]["priority"] == "P1"      # its worst case: KEV, web UI on the internet
    assert lab.entry(rep, WEBUI_2, "rtr-01")[1]["model_call"] == {"state": "accepted"}    # its own record is unchanged
    assert got["model_calls"]["accepted"] == 8 and got["model_calls"]["stale"] == 2
    # no longer saved: the next harness run judges them again
    assert (WEBUI, "rtr-01") not in saved(out) and (WEBUI_2, "rtr-01") in saved(out)
    # and the scheduled run leads with them
    ch = got["changes"]
    assert list(got)[0] == "changes"
    assert [(x["id"], x["device"], x["priority"], x["was"]) for x in ch["not_judged"]] == [
        (WEBUI, "rtr-01", "P1", "affected"), (WEBUI, "rtr-02", "P1", "not affected")]
    line = next(x for x in ch["lines"] if x.startswith("New matches not judged yet (2)"))
    assert f"{WEBUI} (P1) on rtr-01, rtr-02" in line


def test_a_saved_call_is_not_reused_once_the_evidence_changes(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls())
    run(repo, monkeypatch, capsys, "--unattended", out=out)
    (out / "calls" / "calls.json").unlink()
    cfg = repo / "lab" / "rtr-02" / CONFIG                  # the web UI was turned on since the call
    cfg.write_text(lab.WEB_OFF.replace("no ip http server", "ip http server"), encoding="utf-8")
    run(repo, monkeypatch, capsys, "--unattended", out=out)
    rep = report(out)
    sec, x = lab.entry(rep, WEBUI, "rtr-02")
    assert sec == "unconfirmed" and x["model_call"]["state"] == "stale" and x["reason"]["code"] == "not judged"
    assert lab.entry(rep, SNMP, "rtr-02")[1]["model_call"] == {"state": "accepted"}       # its evidence is unchanged


def test_a_bad_new_call_never_removes_a_saved_call_on_the_same_evidence(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls())
    run(repo, monkeypatch, capsys, "--unattended", out=out)
    bad = [{**c, "vendor_quote": "The web UI feature is disabled on this device."}
           if (c["cve"], c["device"]) == (WEBUI, "rtr-02") else c for c in lab.recorded_calls()]
    lab.write_calls(out, bad)
    got = run(repo, monkeypatch, capsys, "--unattended", out=out)
    # the model's newest call counts, so its failed check is reported (and asked to be corrected)
    assert got["model_calls"]["accepted"] == 9 and got["model_calls"]["rejected"] == 1
    assert lab.entry(report(out), WEBUI, "rtr-02")[1]["reason"]["code"] == "proof not verified"
    # but the saved call stays, and stands again once the bad call is gone
    assert (WEBUI, "rtr-02") in saved(out)
    (out / "calls" / "calls.json").unlink()
    got = run(repo, monkeypatch, capsys, "--unattended", out=out)
    assert got["model_calls"]["accepted"] == 10 and lab.entry(report(out), WEBUI, "rtr-02")[0] == "not_affected"


def test_a_saved_calls_file_that_cannot_be_read_is_said_and_never_overwritten(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    lab.write_calls(out, lab.recorded_calls())
    (out / "calls" / "saved-calls.json").write_text("{not json", encoding="utf-8")
    got = run(repo, monkeypatch, capsys, "--unattended", out=out)
    assert got["model_calls"]["accepted"] == 10
    assert any("saved calls file" in n and "could not be read" in n for n in got["notes"])
    assert (out / "calls" / "saved-calls.json").read_text(encoding="utf-8") == "{not json"


def test_a_script_only_run_then_a_harness_run_then_the_script_reuses_its_calls(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    # 1. the scheduled script, no model anywhere: a full report, every match unconfirmed, not judged yet
    first = run(repo, monkeypatch, capsys, "--unattended", out=out)
    assert "status" not in first and first["model_calls"]["waiting"] == 10
    rep = report(out)
    assert rep["model_calls"]["pass"] == "final" and rep["counts"] and rep["upgrade_plan"] is not None
    sec, x = lab.entry(rep, WEBUI, "rtr-01")
    assert sec == "unconfirmed" and x["reason"]["code"] == "not judged" and x["priority"] == "P1"
    assert "AI harness" in x["reason"]["closes"]
    # even the first run leads with what waits for the model
    assert first["changes"]["lines"][0] == "First run: nothing to compare with yet."
    assert first["changes"]["lines"][1].startswith("New matches not judged yet (10)")
    for pattern in ("*.html", "*.json"):
        assert any((out / "reports").glob(pattern))
    assert any((out / "reports").glob("*.xlsx")) or any((out / "reports").glob("*.csv"))     # issue #64
    # 2. the skill in a harness: it waits for the model, the model judges and writes the fix
    #    options (issue #63), --judged checks; a --judged pass may wait once more for fix options
    second = run(repo, monkeypatch, capsys, "--skip-missing", out=out)   # #66's question: answered no
    assert second["status"] == "judge" and second["model_calls"]["to_judge"] == 10
    lab.write_calls(out, lab.recorded_calls())
    got = second
    for _ in range(2):
        fake_model.fix_options(lab.load(got["model_calls"]["to_judge_file"]), out, lab.NOW.date())
        got = run(repo, monkeypatch, capsys, "--judged", "--skip-missing", out=out)
        if "status" not in got:
            break
    assert "status" not in got and got["model_calls"]["accepted"] == 10
    judged = report(out)["model_calls"]
    assert judged["trade_offs_accepted"] > 0 and judged["trade_offs_to_write"] == 0
    # 3. the next scheduled run reuses the calls, the trade-offs and the upgrade-path reads, even with
    #    the model's files gone: nothing waits
    for name in ("calls.json", "trade-offs.json", "upgrade-paths.json"):
        (out / "calls" / name).unlink(missing_ok=True)
    third = run(repo, monkeypatch, capsys, "--unattended", out=out)
    assert third["model_calls"]["accepted"] == 10 and third["model_calls"]["waiting"] == 0
    mc = report(out)["model_calls"]
    assert (mc["trade_offs_accepted"], mc["trade_offs_to_write"], mc["upgrade_paths_to_read"]) == (
        judged["trade_offs_accepted"], 0, 0)
    assert lab.entry(report(out), WEBUI, "rtr-01")[0] == "findings"
    assert not third["changes"].get("not_judged")
    # a later harness run has nothing to ask either
    assert "status" not in run(repo, monkeypatch, capsys, "--skip-missing", out=out)


def test_the_models_upgrade_path_reads_are_saved_and_reused(tmp_path):
    """Issue #63's upgrade-path reads are saved by the script like the calls and the support dates,
    reused until they are too old, and never written over a saved file that cannot be read."""
    read = {"platform": "Cisco IOS XE", "from": "17.09.04", "to": "17.09.06", "path": "direct",
            "quote": "Upgrades within a release train are supported directly.",
            "source_url": "https://www.example.com/upgrade-guide", "read": "2026-12-01"}
    calls = tmp_path / "calls"
    calls.mkdir()
    (calls / fixoptions.PATHS_FILE).write_text(json.dumps([read]), encoding="utf-8")
    today = lab.NOW.date()
    fixoptions.UpgradePaths(tmp_path, today)
    (calls / fixoptions.PATHS_FILE).unlink()
    again = fixoptions.UpgradePaths(tmp_path, today)
    assert list(again.saved) == [("Cisco IOS XE", "17.09.04", "17.09.06")] and again.problems == []
    later = today + dt.timedelta(days=fixoptions.MODEL_MAX_AGE_DAYS + 7)
    assert fixoptions.UpgradePaths(tmp_path, later).saved == {}
    (calls / fixoptions.SAVED_PATHS).write_text("{not json", encoding="utf-8")
    (calls / fixoptions.PATHS_FILE).write_text(json.dumps([read]), encoding="utf-8")
    bad = fixoptions.UpgradePaths(tmp_path, today)
    assert any("saved upgrade-paths" in p for p in bad.problems)
    assert (calls / fixoptions.SAVED_PATHS).read_text(encoding="utf-8") == "{not json"


# ---------- the scan folder ----------
def test_the_scan_folder_sits_next_to_the_snapshot_repo(tmp_path):
    assert scanfolder.default(tmp_path / "network-snapshots") == tmp_path / "network-security"
    assert scanfolder.default(tmp_path / "acme") == tmp_path / "acme-security"
    assert scanfolder.default(tmp_path / "acme-snapshots") == tmp_path / "acme-security"


def test_the_first_run_says_where_the_scan_data_goes_and_lets_the_user_choose(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    ask = run(repo, monkeypatch, capsys)
    where = tmp_path / "repo-security"
    assert ask["status"] == "question" and str(where) in ask["question"]
    assert "outside git" in ask["question"]
    assert ask["answers"]["keep"] == f'--scan-folder "{where}"'
    assert not where.exists() and not (out / "reports").exists()        # nothing scanned, nothing written
    # the user chose another folder (here: the one holding the advisory cache)
    got = run(repo, monkeypatch, capsys, "--scan-folder", str(out))
    assert got["scan_folder"] == str(out) and (out / "reports" / "last-report.json").exists()
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    assert inv["vuln_scan"]["scan_folder"] == str(out)
    assert inv["devices"][0]["name"] == "rtr-01"                         # the rest of the inventory as it was
    # every later run finds it, interactive or scheduled, and says where
    again = run(repo, monkeypatch, capsys, "--offline")
    assert again.get("status") != "question" and again["scan_folder"] == str(out)
    assert report(out)["scan_folder"]["chosen_by"].startswith("inventory")


def test_a_scheduled_run_never_asks_where_and_uses_the_folder_next_to_the_repo(tmp_path, monkeypatch, capsys):
    repo, _ = lab.network(tmp_path)
    got = run(repo, monkeypatch, capsys, "--unattended", "--offline")
    where = tmp_path / "repo-security"
    assert got["scan_folder"] == str(where) and (where / "reports" / "last-report.json").exists()
    # once it holds scan data, an interactive run uses it without asking
    assert run(repo, monkeypatch, capsys, "--offline")["scan_folder"] == str(where)


def test_a_scan_folder_inside_the_snapshot_repo_is_refused(tmp_path, monkeypatch, capsys):
    repo, _ = lab.network(tmp_path)
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--keep-snapshot",
                                      "--scan-folder", str(repo / "scans")])
    with pytest.raises(SystemExit) as e:
        vulnscan.main()
    assert e.value.code == 2 and "inside the snapshot repo" in capsys.readouterr().err
    assert "vuln_scan" not in (repo / "inventory.yaml").read_text(encoding="utf-8")


def test_fetch_asks_too_and_the_answer_is_never_mixed_with_out(tmp_path, monkeypatch, capsys):
    repo, out = lab.network(tmp_path)
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "fetch", "--repo", str(repo)])
    assert vulnscan.main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "question"
    assert not (tmp_path / "repo-security").exists()
    for extra in (["--out", str(out)], ["--unattended"]):
        monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--scan-folder", str(out),
                                          *extra])
        with pytest.raises(SystemExit) as e:
            vulnscan.main()
        assert e.value.code == 2 and "first-run question" in capsys.readouterr().err


def test_the_choice_is_saved_in_the_inventory_keeping_its_comments(tmp_path):
    inv = tmp_path / "inventory.yaml"
    inv.write_text("# my network\nvuln_scan:\n    snapshot_max_age_hours: 12   # twice a day\n"
                   "devices:\n  - {name: r1, site: hq}\n", encoding="utf-8")
    assert scanfolder.save(inv, tmp_path / "scans") == (True, None)
    text = inv.read_text(encoding="utf-8")
    assert text.startswith("# my network\nvuln_scan:\n") and "# twice a day" in text
    assert yaml.safe_load(text)["vuln_scan"] == {"snapshot_max_age_hours": 12,
                                                 "scan_folder": str((tmp_path / "scans").absolute())}
    # a layout the edit does not know: nothing written, and what to add by hand
    inv.write_text("vuln_scan: {snapshot_max_age_hours: 12}\ndevices: []\n", encoding="utf-8")
    written, note = scanfolder.save(inv, tmp_path / "scans")
    assert not written and "by hand" in note and "scan_folder" in note
    assert inv.read_text(encoding="utf-8") == "vuln_scan: {snapshot_max_age_hours: 12}\ndevices: []\n"
