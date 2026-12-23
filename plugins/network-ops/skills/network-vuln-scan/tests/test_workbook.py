# Tests for the report files of a run (issue #64): every run writes the JSON, a self-contained
# HTML report and an Excel workbook (summary, findings with one row per CVE on each device, upgrade
# plan, unconfirmed; filters and clickable source links), all from the same data and at no model
# cost; without the openpyxl package it writes the same rows as a CSV and says how to get the
# workbook. No markdown file. The model answers follow-ups from the printed summary and one finding
# pulled by ID ('vulnscan.py finding'). The optional keys (Cisco PSIRT, NVD) close the report and
# reach the chat once.
# Seam: the 'run' and 'finding' commands (argv in; the printed JSON and the report files out). The
# advisory fetch is never called (--offline) and the snapshot is fresh, so network-snapshot never runs.
# The workbook tests need openpyxl (skipped without it); the CSV tests hide it, as a machine without
# the package would.
import csv
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import vulnscan  # noqa: E402
import workbook  # noqa: E402
import fake_model  # noqa: E402

FX = HERE / "fixtures"
NAMES = [d["name"] for d in yaml.safe_load((FX / "snapshots" / "inventory.yaml").read_text(encoding="utf-8"))["devices"]]
TODAY = dt.date(2026, 12, 9)      # the recorded endoflife.date answers are read against this date


@pytest.fixture
def net(tmp_path, monkeypatch):
    """The sample network in a temp folder, its snapshot taken now, the model's calls saved; no
    internet, no devices. The recorded cache says its refresh ran without an NVD API key."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    idx = out / "advisories" / "index.json"
    idx.write_text(json.dumps({**json.loads(idx.read_text(encoding="utf-8")), "nvd_key": False}), encoding="utf-8")
    (repo / ".snapshot").mkdir()
    (repo / ".snapshot" / "last-report.json").write_text(json.dumps(
        {"taken": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "target": "all", "commit": "abc1234",
         "devices_ok": NAMES, "failures": [], "unsupported_commands": {}, "command_errors": {}}), encoding="utf-8")
    monkeypatch.setattr(vulnscan, "_today", lambda: TODAY)

    def no_fetch(*a, **k):
        raise AssertionError("an --offline run fetched advisories")
    monkeypatch.setattr(vulnscan.advisories, "fetch", no_fetch)
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                          "bucket_minutes": 60, "no_cves": False})()
    vulnscan.build(args)
    fake_model.judge(args.to_judge, out, fake_model.SAMPLE)
    return type("Net", (), {"repo": repo, "out": out})


@pytest.fixture
def no_openpyxl(monkeypatch):
    """A machine without the Excel package: importing openpyxl fails."""
    monkeypatch.setitem(sys.modules, "openpyxl", None)


def run(net, monkeypatch, capsys, *argv):
    """One scan; returns (printed summary, JSON report as written)."""
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(net.repo), "--out", str(net.out),
                                      "--offline", *argv])
    monkeypatch.setattr(sys, "stdin", None)
    assert vulnscan.main() == 0
    printed = json.loads(capsys.readouterr().out)
    return printed, json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))


def lookup(net, monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "finding", "--out", str(net.out), *argv])
    code = vulnscan.main()
    return code, json.loads(capsys.readouterr().out)


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def row(rows, cve, device):
    return next(r for r in rows if r["CVE or finding"] == cve and r["Device"] == device)


# ---------- the files of a run ----------
def test_a_run_writes_json_html_and_a_csv_without_the_excel_package(net, monkeypatch, capsys, no_openpyxl):
    printed, rep = run(net, monkeypatch, capsys)
    files = {p.suffix for p in (net.out / "reports").iterdir()}
    assert files == {".json", ".html", ".csv"}             # the markdown file is gone
    assert "report_md" not in printed and "report_xlsx" not in printed
    assert Path(printed["report_html"]).exists() and Path(printed["report_csv"]).exists()
    assert "openpyxl" in printed["workbook"] and "pip install openpyxl" in printed["workbook"]
    rows = read_csv(printed["report_csv"])
    assert list(rows[0]) == list(workbook.COLUMNS)
    # the same data as the JSON: one row per CVE on each device, affected and unconfirmed
    affected = [(f["id"], x["device"]) for f in rep["findings"] if f["type"] == "cve" for x in f["devices"]]
    unconfirmed = [(f["id"], x["device"]) for f in rep["unconfirmed"] for x in f["devices"]]
    assert [(r["CVE or finding"], r["Device"]) for r in rows if r["Call"] == "affected"] == affected
    assert [(r["CVE or finding"], r["Device"]) for r in rows if r["Call"] == "unconfirmed"] == unconfirmed
    assert printed["unconfirmed"] == len(rep["unconfirmed"])


def test_a_finding_row_carries_the_call_its_proof_and_the_fix(net, monkeypatch, capsys, no_openpyxl):
    printed, rep = run(net, monkeypatch, capsys)
    r = row(read_csv(printed["report_csv"]), "CVE-2023-20198", "hq-edge-rtr-01")
    assert r["Call"] == "affected" and r["Priority"] == "P1" and r["Version"] == "17.09.04"
    assert r["Advisory"].startswith("https://sec.cloudapps.cisco.com/") and "cisco-sa-iosxe-webui-privesc" in r["Advisory"]
    # why, with the cited lines (file and line number)
    assert "show-running-config-view-full.txt:32: ip http server" in r["Why (cited lines)"]
    assert "web UI feature is enabled" in r["Why (cited lines)"]
    assert r["Why (cited lines)"].count(":32: ip http server") == 1          # each cited line once
    # priority with its rule and drivers
    assert "actively exploited and reachable from the internet" in r["Priority rule and drivers"]
    assert "drivers:" in r["Priority rule and drivers"]
    f = next(f for f in rep["findings"] if f["id"] == "CVE-2023-20198")
    assert f["fix_options"]["statement"] in r["Fix options"]
    plan = next(p for p in rep["upgrade_plan"] if p["device"] == "hq-edge-rtr-01")
    assert r["Upgrade target"] == plan["upgrade_to"]
    assert "CISA KEV" in r["Sources"] and "version match: Cisco CSAF" in r["Sources"]
    assert r["CISA KEV"] == "yes" and r["Internet-facing"] == "yes"


def test_an_unconfirmed_row_says_why_and_what_closes_it(net, monkeypatch, capsys, no_openpyxl):
    printed, rep = run(net, monkeypatch, capsys)
    rows = read_csv(printed["report_csv"])
    u = next(f for f in rep["unconfirmed"] if f["id"] == "CVE-2024-3400")
    x = u["devices"][0]
    r = row(rows, "CVE-2024-3400", x["device"])
    assert r["Call"] == "unconfirmed"
    assert x["reason"]["text"] in r["Why (cited lines)"] and r["What closes it"] == x["reason"]["closes"]
    assert x["check_commands"][0] in r["Check commands"]
    # the upgrade plan does not count unconfirmed calls: a row never borrows the device's target
    plan = {p["device"]: p for p in rep["upgrade_plan"]}
    for r in rows:
        p = plan.get(r["Device"])
        if r["Call"] == "unconfirmed" and p and p.get("upgrade_to") and r["Upgrade target"] == p["upgrade_to"]:
            pytest.fail(f"{r['CVE or finding']} on {r['Device']}: unconfirmed row given the device's target")


def test_a_workbook_that_cannot_be_written_does_not_stop_the_run(net, monkeypatch, capsys, no_openpyxl):
    def locked(rep, path):
        raise PermissionError(13, "Permission denied", str(path))      # the file still open in Excel
    monkeypatch.setattr(workbook, "write_csv", locked)
    printed, rep = run(net, monkeypatch, capsys)
    assert "could not be written" in printed["workbook"] and "close it" in printed["workbook"]
    assert Path(printed["report_json"]).exists() and Path(printed["report_html"]).exists()


def test_csv_cells_never_start_a_formula():
    assert workbook.csv_safe("=HYPERLINK(\"https://evil\")") == "'=HYPERLINK(\"https://evil\")"
    assert workbook.csv_safe("+1") == "'+1" and workbook.csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert workbook.csv_safe("-2+3") == "'-2+3" and workbook.csv_safe("  =1+1") == "'  =1+1"
    assert workbook.csv_safe("Cisco IOS XE") == "Cisco IOS XE" and workbook.csv_safe(7) == 7


def test_a_hostile_title_stays_text_in_the_csv(tmp_path):
    rep = {"findings": [{"type": "cve", "id": "CVE-2099-0001", "title": "=cmd|' /C calc'!A0", "priority": "P1",
                         "score": 99, "links": {"advisory": "javascript:alert(1)"},
                         "devices": [{"device": "r1", "version": "1.0", "priority": "P1", "score": 99,
                                      "status": "affected", "proof": {"condition": "x", "lines": ["@bad"]}}]}],
           "devices": [{"name": "r1"}]}
    rows = read_csv(workbook.write_csv(rep, tmp_path / "x.csv"))
    assert rows[0]["Title"].startswith("'=")
    assert "config: @bad" in rows[0]["Why (cited lines)"]


# ---------- the workbook (needs openpyxl) ----------
def test_the_workbook_has_its_sheets_filters_and_links(net, monkeypatch, capsys):
    openpyxl = pytest.importorskip("openpyxl")
    printed, rep = run(net, monkeypatch, capsys)
    assert "workbook" not in printed and "report_csv" not in printed
    assert {p.suffix for p in (net.out / "reports").iterdir()} == {".json", ".html", ".xlsx"}
    wb = openpyxl.load_workbook(printed["report_xlsx"])
    assert wb.sheetnames == ["Summary", "Findings", "Upgrade plan", "Unconfirmed"]
    ws = wb["Findings"]
    head = [c.value for c in ws[1]]
    assert head == list(workbook.COLUMNS)
    assert ws.auto_filter.ref and ws.auto_filter.ref.startswith("A1:") and ws.freeze_panes == "A2"
    rows = [dict(zip(head, (c.value for c in r))) for r in ws.iter_rows(min_row=2)]
    n = sum(len(f["devices"]) for f in rep["findings"] if f["type"] == "cve")
    assert len(rows) == n
    i = next(i for i, r in enumerate(rows, 2) if r["CVE or finding"] == "CVE-2023-20198")
    cell = ws.cell(row=i, column=head.index("Advisory") + 1)
    assert cell.hyperlink is not None and cell.hyperlink.target.startswith("https://sec.cloudapps.cisco.com/")
    rec = ws.cell(row=i, column=head.index("CVE record") + 1)
    assert rec.hyperlink is not None and rec.hyperlink.target == "https://www.cve.org/CVERecord?id=CVE-2023-20198"
    un = wb["Unconfirmed"]
    assert un.max_row - 1 == sum(len(f["devices"]) for f in rep["unconfirmed"]) and un.auto_filter.ref
    plan = [dict(zip([c.value for c in wb["Upgrade plan"][1]], (c.value for c in r)))
            for r in wb["Upgrade plan"].iter_rows(min_row=2)]
    assert [(p["Device"], p["Upgrade to"]) for p in plan][0] == ("hq-edge-rtr-01", "17.15.2")
    summary = {r[0].value: r[1].value for r in wb["Summary"].iter_rows(min_row=2) if r[0].value}
    assert summary["P1 findings"] == rep["counts_unique"]["P1"]
    assert any(k.startswith("Ways to improve this scan") for k in summary)


def test_workbook_text_that_looks_like_a_formula_stays_text(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    rep = {"findings": [{"type": "cve", "id": "CVE-2099-0001", "title": "=1+1", "priority": "P1", "score": 99,
                         "links": {"advisory": "http://not-https.example"},
                         "devices": [{"device": "r1", "status": "affected", "proof": {"condition": "x\x01y"}}]}],
           "devices": [{"name": "r1"}], "generated": "2026-12-09T10:00:00"}
    path = workbook.write_xlsx(rep, tmp_path / "x.xlsx", openpyxl)
    ws = openpyxl.load_workbook(path)["Findings"]
    head = [c.value for c in ws[1]]
    title = ws.cell(row=2, column=head.index("Title") + 1)
    assert title.value == "=1+1" and title.data_type == "s"
    link = ws.cell(row=2, column=head.index("Advisory") + 1)
    assert link.hyperlink is None                       # https only
    assert "\x01" not in ws.cell(row=2, column=head.index("Why (cited lines)") + 1).value


# ---------- follow-ups: one finding on demand ----------
def test_one_finding_is_pulled_by_id_and_device(net, monkeypatch, capsys, no_openpyxl):
    run(net, monkeypatch, capsys)
    code, out = lookup(net, monkeypatch, capsys, "--id", "cve-2025-20352")
    assert code == 0 and {m["section"] for m in out["matches"]} == {"findings"}
    assert sorted(x["device"] for m in out["matches"] for x in m["finding"]["devices"]) == \
        ["hq-acc-sw-01", "hq-core-sw-01", "hq-edge-rtr-01"]
    code, out = lookup(net, monkeypatch, capsys, "--id", "CVE-2025-20352", "--device", "hq-core-sw-01")
    assert [x["device"] for m in out["matches"] for x in m["finding"]["devices"]] == ["hq-core-sw-01"]
    assert out["matches"][0]["finding"]["devices"][0]["proof"]          # the proof comes with it
    # an unconfirmed and a not-affected call are found the same way
    code, out = lookup(net, monkeypatch, capsys, "--id", "CVE-2024-3400")
    assert [m["section"] for m in out["matches"]] == ["unconfirmed"]
    code, out = lookup(net, monkeypatch, capsys, "--id", "CVE-2025-20221")
    assert [m["section"] for m in out["matches"]] == ["not_affected"]


def test_without_out_the_files_and_the_lookup_use_the_scan_folder(net, monkeypatch, capsys, no_openpyxl):
    """No --out: the reports, the workbook (here its CSV) and 'finding' all use the scan folder beside the
    snapshot repo (scanfolder.py, issue #65), not a fixed path."""
    folder = net.repo.parent / "security"                   # snapshots -> security, beside the repo
    shutil.copytree(net.out, folder)
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(net.repo), "--offline", "--unattended"])
    assert vulnscan.main() == 0
    printed = json.loads(capsys.readouterr().out)
    assert Path(printed["report_csv"]).parent == folder / "reports"
    assert Path(printed["report_html"]).parent == folder / "reports"
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "finding", "--repo", str(net.repo), "--id", "CVE-2023-20198"])
    assert vulnscan.main() == 0
    out = json.loads(capsys.readouterr().out)
    assert Path(out["report"]) == folder / "reports" / "last-report.json" and out["matches"]


def test_no_repo_flag_uses_the_snapshot_repo_chosen_on_first_use(net, monkeypatch, capsys, no_openpyxl):
    """No --repo: the scan reads the snapshot repo network-snapshot uses (lib/snapshotrepo, ADR 0003),
    names it on stderr, and its scan folder sits beside that repo."""
    import snapshotrepo
    snapshotrepo.set_repo(net.repo, "lab")
    folder = net.repo.parent / "security"
    shutil.copytree(net.out, folder)
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--offline", "--unattended"])
    assert vulnscan.main() == 0
    cap = capsys.readouterr()
    assert Path(json.loads(cap.out)["report_html"]).parent == folder / "reports"
    assert f"Snapshot repo: {net.repo} (network: lab)" in cap.err


def test_no_snapshot_repo_set_up_stops_with_the_shared_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--offline", "--unattended"])
    with pytest.raises(SystemExit) as e:
        vulnscan.main()
    err = json.loads(capsys.readouterr().err)
    assert e.value.code == 3 and err["error"] == "no_snapshot_repo" and "settings" in err
    assert err["message"].startswith("network-vuln-scan needs") and "/network-ops:network-setup" in err["message"]


def test_an_id_not_in_the_report_says_so(net, monkeypatch, capsys, no_openpyxl):
    run(net, monkeypatch, capsys)
    code, out = lookup(net, monkeypatch, capsys, "--id", "CVE-1999-0001")
    assert code == 0 and out["matches"] == [] and "not in this report" in out["note"]


def test_finding_before_any_run_is_an_error(tmp_path, monkeypatch, capsys):
    net = type("Net", (), {"out": tmp_path / "nothing"})
    code, out = lookup(net, monkeypatch, capsys, "--id", "CVE-2023-20198")
    assert code == 1 and "run the scan first" in out["error"]


def test_a_version_ruled_out_cve_is_found_per_device():
    import lookup as lk
    rep = {"not_affected_by_version": [{"device": "r1", "version": "1.0", "count": 1,
                                        "cves": [{"id": "CVE-2099-0002", "affected": "2.0 to 2.3"}]}]}
    hits = lk.find(rep, "CVE-2099-0002", "r1")
    assert hits == [{"section": "not_affected_by_version",
                     "finding": {"device": "r1", "version": "1.0", "count": 1,
                                 "cve": {"id": "CVE-2099-0002", "affected": "2.0 to 2.3"}}}]
    assert lk.find(rep, "CVE-2099-0002", "r2") == []


# ---------- optional keys: the report's closing section, the chat once ----------
def test_key_tips_close_the_report_and_reach_the_chat_once(net, monkeypatch, capsys, no_openpyxl):
    first, rep = run(net, monkeypatch, capsys)
    assert first.get("status") == "judge" and "setup_tips" not in first    # mid-run: not yet
    assert [t["id"] for t in rep["setup_tips"]] == ["cisco-psirt-key", "nvd-api-key"]
    page = Path(first["report_html"]).read_text(encoding="utf-8")
    assert page.rindex("<h2>") == page.index("<h2>Ways to improve this scan (2)</h2>")
    assert "NVD_API_KEY" in page and "apiconsole.cisco.com" in page
    run(net, monkeypatch, capsys, "--judged")
    final, rep = run(net, monkeypatch, capsys, "--judged")
    assert "status" not in final
    assert [t["id"] for t in final["setup_tips"]] == ["cisco-psirt-key", "nvd-api-key"]
    assert list(final)[-1] == "setup_tips"            # after the summary, not at the top
    again, rep = run(net, monkeypatch, capsys, "--judged")
    assert "status" not in again and "setup_tips" not in again           # shown once
    assert [t["id"] for t in rep["setup_tips"]] == ["cisco-psirt-key", "nvd-api-key"]   # still in the report


def test_an_unattended_run_never_uses_up_the_chat_tip(net, monkeypatch, capsys, no_openpyxl):
    printed, rep = run(net, monkeypatch, capsys, "--unattended")
    assert "setup_tips" not in printed and rep["setup_tips"]
    assert not (net.out / "history" / "tips-shown.json").exists()


def test_a_failing_psirt_key_is_a_tip_of_its_own(tmp_path):
    import coverage
    cisco = [{"name": "r1", "platform": "cisco_ios"}]
    assert [t["id"] for t in coverage.tips_once(tmp_path, coverage.setup_tips(cisco, {}))] == ["cisco-psirt-key"]
    assert coverage.tips_once(tmp_path, coverage.setup_tips(cisco, {})) == []
    failed = coverage.setup_tips(cisco, {"cisco_psirt": {"status": "failed", "why": "401"}})
    assert [t["variant"] for t in coverage.tips_once(tmp_path, failed)] == ["failed"]
    assert coverage.tips_once(tmp_path, failed) == []


def test_the_nvd_tip_needs_a_refresh_that_ran_without_the_key():
    import coverage
    assert coverage.nvd_tip(None) == [] and coverage.nvd_tip({}) == []      # an older cache says nothing
    assert coverage.nvd_tip({"nvd_key": True}) == []
    tip = coverage.nvd_tip({"nvd_key": False})[0]
    assert tip["id"] == "nvd-api-key" and "NVD_API_KEY" in tip["fix"] and "never stores it" in tip["fix"]
