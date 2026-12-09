# Tests for the final report layout and accepted risk (issue #37, spec #16 stories 13-15, 24, 28,
# 32-35, 40-42, 45, 51-55). The report runs in the agreed order in the HTML, the JSON and the
# markdown the sanitize export renders: coverage gaps, summary by priority, upgrade targets, P1 to P4
# findings, unconfirmed, then not affected, and the ways to improve the scan last (issue #64); accepted risk comes from vuln-exceptions.yaml in the snapshot repo (CVE, device, reason
# and a required expiry) and stays listed in its own section.
# Seam: the 'run' command (argv in; the report files out). The advisory fetch is never called
# (--offline) and the snapshot is fresh, so network-snapshot never runs.
import datetime as dt
import json
import re
import shutil
import sys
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

# Each section's heading in the markdown and HTML reports and its key in the JSON report.
SECTIONS = {"changes": "Changed since the last run", "setup_tips": "Ways to improve this scan", "coverage": "Coverage gaps",
            "summary": "Summary", "upgrade_plan": "Upgrade plan", "findings": "Findings by priority",
            "accepted_risk": "Accepted risk", "unconfirmed": "Unconfirmed", "lab_tested": "Lab-tested platforms", "untagged": "Untagged devices",
            "notes": "What the scan could not see", "not_affected": "Appendix: not affected"}
# The agreed order (story 52). Accepted risk sits right after the findings it was taken from,
# untagged devices and the scan's limits before the appendix. Interactive runs give what changed
# after the coverage gaps; unattended runs lead with it (story 56). The optional keys close it (#64).
INTERACTIVE = ["coverage", "changes", "summary", "upgrade_plan", "findings", "accepted_risk",
               "unconfirmed", "lab_tested", "untagged", "notes", "not_affected", "setup_tips"]
UNATTENDED = ["changes"] + [s for s in INTERACTIVE if s != "changes"]

# An affected call (the model's, made by the stand-in model: fake_model.SAMPLE) on one device only.
ACTIVE = """\
- cve: CVE-2023-20273
  device: hq-edge-rtr-01
  reason: Lab switch, replaced in Q1.
  expires: 2999-01-01
  owner: network team
"""


@pytest.fixture
def net(tmp_path, monkeypatch):
    """The sample network in a temp folder, its snapshot taken now; no internet, no devices."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    (repo / ".snapshot").mkdir()
    (repo / ".snapshot" / "last-report.json").write_text(json.dumps(
        {"taken": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "target": "all", "commit": "abc1234",
         "devices_ok": NAMES, "failures": [], "unsupported_commands": {}, "command_errors": {}}), encoding="utf-8")

    def no_fetch(*a, **k):
        raise AssertionError("an --offline run fetched advisories")
    monkeypatch.setattr(vulnscan.advisories, "fetch", no_fetch)
    # the model's calls, saved where the scan reads them (fake_model.SAMPLE)
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                          "bucket_minutes": 60, "no_cves": False})()
    vulnscan.build(args)
    fake_model.judge(args.to_judge, out, fake_model.SAMPLE)
    return type("Net", (), {"repo": repo, "out": out})


def run(net, monkeypatch, capsys, *argv, exceptions=None):
    """One scan; returns (printed summary, JSON report as written, its markdown, HTML)."""
    if exceptions is not None:
        (net.repo / "vuln-exceptions.yaml").write_text(exceptions, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(net.repo), "--out", str(net.out),
                                      "--offline", *argv])
    monkeypatch.setattr(sys, "stdin", None)
    assert vulnscan.main() == 0
    printed = json.loads(capsys.readouterr().out)
    rep = json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))
    return (printed, rep, vulnscan.report.markdown(rep, vulnscan.load_checks()),
            Path(printed["report_html"]).read_text(encoding="utf-8"))


def order(headings):
    """The sections in the order their headings appear."""
    out = []
    for h in headings:
        key = next((k for k, title in SECTIONS.items() if h.startswith(title)), None)
        assert key, f"heading not in the agreed layout: {h}"
        out.append(key)
    return out


def json_order(rep):
    return [k for k in rep if k in SECTIONS]


def calls_on(findings, cid):
    return [x["device"] for f in findings if f["id"] == cid for x in f["devices"]]


# ---------- section order ----------
@pytest.mark.parametrize("argv,expected", [((), INTERACTIVE), (("--unattended",), UNATTENDED)])
def test_the_three_formats_follow_the_agreed_order(net, monkeypatch, capsys, argv, expected):
    _, rep, md, page = run(net, monkeypatch, capsys, *argv, exceptions=ACTIVE)
    assert order(re.findall(r"^## (.+)$", md, re.M)) == expected
    assert order(re.findall(r"<h2>(.*?)</h2>", page)) == expected
    assert json_order(rep) == expected
    # the run's own facts come first, the per-device detail after the appendix
    keys = list(rep)
    assert keys[:3] == ["kind", "ranking", "generated"]
    assert keys.index("not_affected") < keys.index("devices")
    last = json.loads((net.out / "reports" / "last-report.json").read_text(encoding="utf-8"))
    assert list(last) == keys


def test_findings_run_from_p1_to_p4(net, monkeypatch, capsys):
    _, rep, md, page = run(net, monkeypatch, capsys)
    found = md[md.index("## Findings by priority"):md.index("## Unconfirmed")]
    bands = re.findall(r"^### (P\d),", found, re.M)
    assert bands == sorted(bands) and bands[0] == "P1"
    assert [f["priority"] for f in rep["findings"]] == sorted(f["priority"] for f in rep["findings"])


def test_no_config_check_leftovers_in_a_scan_report(net, monkeypatch, capsys):
    _, rep, md, page = run(net, monkeypatch, capsys)
    for text in (md, page):
        assert "devices[].results" not in text and "(config)" not in text
        assert "What the check could not see" not in text


# ---------- accepted risk ----------
def test_an_accepted_cve_moves_to_its_own_section_and_out_of_the_counts(net, monkeypatch, capsys):
    _, before, _, _ = run(net, monkeypatch, capsys)
    assert calls_on(before["findings"], "CVE-2023-20273") == ["hq-edge-rtr-01"]
    printed, rep, md, page = run(net, monkeypatch, capsys, exceptions=ACTIVE + """\
- cve: CVE-2025-20352
  device: hq-core-sw-01
  reason: SNMP only from the management subnet <MGMT-ONLY>.
  expires: 2999-01-01
""")
    assert not calls_on(rep["findings"], "CVE-2023-20273") and rep["counts"]["P1"] == before["counts"]["P1"] - 1
    # one device of a CVE on three: the other two stay findings
    assert calls_on(rep["findings"], "CVE-2025-20352") == ["hq-edge-rtr-01", "hq-acc-sw-01"]
    acc = {(f["id"], f["device"]): f for f in rep["accepted_risk"]}
    assert set(acc) == {("CVE-2023-20273", "hq-edge-rtr-01"), ("CVE-2025-20352", "hq-core-sw-01")}
    sw = acc[("CVE-2023-20273", "hq-edge-rtr-01")]
    assert sw["accepted"] == {"reason": "Lab switch, replaced in Q1.", "expires": "2999-01-01",
                                "owner": "network team"}
    assert sw["priority"] == "P1" and sw["devices"][0]["proof"]       # the call, with its proof
    assert rep["summary"]["accepted"] == 2
    assert not rep["exceptions"]["rejected"] and not rep["exceptions"]["expired"]
    sec = md[md.index("## Accepted risk"):md.index("## Unconfirmed")]
    assert "## Accepted risk (2)" in sec and "CVE-2023-20273 on hq-edge-rtr-01" in sec
    assert "Lab switch, replaced in Q1." in sec and "Expires 2999-01-01" in sec and "network team" in sec
    assert "Accepted risk (2)" in page and "&lt;MGMT-ONLY&gt;" in page
    assert "2 accepted as risk" in md
    assert sorted(printed["accepted_risk"]) == ["CVE-2023-20273 on hq-edge-rtr-01 until 2999-01-01",
                                                "CVE-2025-20352 on hq-core-sw-01 until 2999-01-01"]
    # still affected: the next run's changes do not call them resolved
    assert not [r for r in rep["changes"].get("resolved") or [] if r["id"] in ("CVE-2023-20273", "CVE-2025-20352")]


def test_an_exception_without_an_expiry_is_rejected(net, monkeypatch, capsys):
    printed, rep, md, page = run(net, monkeypatch, capsys, exceptions="""\
- cve: CVE-2023-20198
  device: hq-edge-rtr-01
  reason: We will get to it.
- cve: CVE-2024-21762
  device: fw-01
  reason: Bad date.
  expires: next year
""")
    assert calls_on(rep["findings"], "CVE-2023-20198") == ["hq-edge-rtr-01"]
    assert calls_on(rep["findings"], "CVE-2024-21762") == ["fw-01"]
    assert not rep["accepted_risk"]
    rejected = {(x["cve"], x["device"]): x["problem"] for x in rep["exceptions"]["rejected"]}
    assert set(rejected) == {("CVE-2023-20198", "hq-edge-rtr-01"), ("CVE-2024-21762", "fw-01")}
    assert "expires" in rejected[("CVE-2023-20198", "hq-edge-rtr-01")]
    assert "YYYY-MM-DD" in rejected[("CVE-2024-21762", "fw-01")]
    for text in (md, page):
        assert "Accepted risk (0)" in text
        assert "CVE-2023-20198 on hq-edge-rtr-01" in text and "rejected" in text
    assert any("CVE-2023-20198 on hq-edge-rtr-01" in n and "rejected" in n for n in printed["notes"])


def test_an_expired_exception_stops_applying_and_is_reported(net, monkeypatch, capsys):
    printed, rep, md, page = run(net, monkeypatch, capsys, exceptions=ACTIVE + """\
- cve: CVE-2024-21762
  device: fw-01
  reason: Waiting for the maintenance window.
  expires: 2020-01-01
- cve: CVE-1999-0001
  device: "*"
  reason: Matches nothing.
  expires: 2999-01-01
""")
    assert calls_on(rep["findings"], "CVE-2024-21762") == ["fw-01"]
    assert [(f["id"], f["device"]) for f in rep["accepted_risk"]] == [("CVE-2023-20273", "hq-edge-rtr-01")]
    assert [(x["cve"], x["device"], x["expires"]) for x in rep["exceptions"]["expired"]] == \
        [("CVE-2024-21762", "fw-01", "2020-01-01")]
    assert [(x["cve"], x["device"]) for x in rep["exceptions"]["unused"]] == [("CVE-1999-0001", "*")]
    sec = md[md.index("## Accepted risk"):md.index("## Unconfirmed")]
    assert "CVE-2024-21762 on fw-01" in sec and "expired on 2020-01-01" in sec
    assert "CVE-1999-0001" in sec and "matches no affected CVE" in sec
    assert "expired on 2020-01-01" in page
    assert any("expired on 2020-01-01" in n for n in printed["notes"])


def test_a_timestamp_expiry_and_overlapping_entries_are_handled(net, monkeypatch, capsys):
    """A YAML timestamp is read as its date; two entries for the same call both count as used."""
    _, rep, md, _ = run(net, monkeypatch, capsys, exceptions="""\
- cve: CVE-2023-20273
  device: hq-edge-rtr-01
  reason: Lab switch
  expires: 2999-01-01 10:00:00
- cve: CVE-2023-20273
  device: "*"
  reason: Same, for every device
  expires: 2999-01-01
""")
    assert [(f["id"], f["accepted"]["expires"]) for f in rep["accepted_risk"]] == [("CVE-2023-20273", "2999-01-01")]
    assert not rep["exceptions"]["unused"] and not rep["exceptions"]["rejected"]
    assert "Reason: Lab switch. Expires 2999-01-01" in md


def test_a_wildcard_device_accepts_the_cve_on_every_device(net, monkeypatch, capsys):
    _, rep, _, _ = run(net, monkeypatch, capsys, exceptions="""\
- cve: CVE-2025-20352
  device: "*"
  reason: SNMP is limited to the management subnet everywhere.
  expires: 2999-01-01
""")
    assert not calls_on(rep["findings"], "CVE-2025-20352")
    assert sorted(f["device"] for f in rep["accepted_risk"]) == ["hq-acc-sw-01", "hq-core-sw-01", "hq-edge-rtr-01"]


def test_without_an_exceptions_file_there_is_no_accepted_risk_section(net, monkeypatch, capsys):
    _, rep, md, page = run(net, monkeypatch, capsys)
    assert rep["accepted_risk"] == [] and rep["exceptions"] is None
    assert "Accepted risk" not in md and "Accepted risk" not in page


def test_the_parked_config_waivers_file_is_not_read_by_the_scan(net, monkeypatch, capsys):
    """exceptions.yaml belongs to the parked config checks (seccheck.py): the scan never reads it."""
    (net.repo / "exceptions.yaml").write_text("- check: IOS-HTTP-SERVER\n  device: '*'\n  reason: x\n", encoding="utf-8")
    _, rep, md, _ = run(net, monkeypatch, capsys)
    assert rep["exceptions"] is None and not [n for n in rep["notes"] if "exceptions" in n]
