# Tests for targeted vulnerabilities from FortiGate threat logs (issue #36, spec #16 stories 36-41,
# 47-49): network-snapshot reads each FortiGate's IPS log from its REST API and keeps it in the
# snapshot repo (issue #67); the scan reads it from there, contacts nothing, keeps only entries on a
# CVE a device here is affected by, and raises those to P1 as targeted with the log evidence; what
# network-snapshot could not read is a coverage gap with its fix.
# Offline. The snapshot data is made by network-snapshot's own collector from the FortiGate answers in
# its tests (recorded from the lab FortiGate, or built: see network-snapshot/tests/api_fakes.py), with
# the clock pinned to the day after the built entries. The CVE records are the recorded advisory cache
# (fixtures/advisories, eval-lab/advisories).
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
import advisories  # noqa: E402
import coverage  # noqa: E402
import fgt_logs  # noqa: E402
import report  # noqa: E402
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

sys.path.append(str(SKILL.parent / "network-snapshot" / "tests"))   # network-snapshot's collector and fakes
from api_fakes import FGT_KEY as KEY, FGT_NOW, Creds, FakeFGT  # noqa: E402  (puts its scripts on the path)
import api_collectors  # noqa: E402
import fmc_api  # noqa: E402

FX = HERE / "fixtures"


def snapshot_log(repo, fake=None, creds=None, now=FGT_NOW):
    """network-snapshot's IPS log read of every FortiGate in the repo's inventory with an api_credential."""
    devices = vulnscan.load_devices(Path(repo))
    _, fgts, _ = api_collectors.targets({}, devices)
    return api_collectors.run([], fgts, repo, creds or Creds(), now=now, transport=fake or FakeFGT(),
                              sleep=lambda s: None)


def no_device_calls(monkeypatch):
    """The scan contacts nothing: any API call it made would fail the test."""
    def refuse(*a, **kw):
        raise AssertionError("the scan called a device API")
    monkeypatch.setattr(fmc_api, "urllib_transport", refuse)


# ---------- the CVE match ----------
def test_fortinet_names_the_ips_signature_for_a_cve():
    """FG-IR-24-015 (recorded CSAF) names the FortiGuard virtual patch for CVE-2024-21762."""
    csaf = json.loads((FX / "vendor-advisories" / "fortinet" / "FG-IR-24-015.csaf.json").read_text(encoding="utf-8"))
    rec = advisories.from_fortinet_csaf(csaf, "CVE-2024-21762", "^FortiOS$")
    assert advisories.sig_names(rec["workarounds"]) == ["http.chunk.length.invalid"]
    cache = advisories.load(FX / "advisories")
    ids, names = vulnscan.signature_maps(cache)
    assert names["http.chunk.length.invalid"] == {"CVE-2024-21762"}


@pytest.fixture
def saved_log(tmp_path):
    """The built IPS log as network-snapshot saved it for fw-01."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "inventory.yaml").write_text("devices:\n  - {name: fw-01, site: hq, host: fw.example.net, device_type: "
                                         "fortinet, api_credential: fortigate-api-fw-01}\n", encoding="utf-8")
    snapshot_log(repo)
    return fgt_logs.load(repo, {"name": "fw-01", "site": "hq"})


def test_saved_rows_read_as_entries(saved_log):
    found = fgt_logs.entries_of(saved_log)
    assert len(found) == 5
    e = found[0]
    assert e["attack"] == "HTTP.Chunk.Length.Invalid" and e["attackid"] == "99001"
    assert e["src"] == "198.51.100.23" and e["dst"] == "203.0.113.10" and e["action"] == "detected"
    assert e["when"] == "2026-11-27 09:40:00 -0500" and e["firewall"] == "fw-01" and e["source"] == "disk"
    assert not e["blocked"] and found[1]["blocked"]


def test_only_entries_on_affected_cves_are_kept(saved_log):
    found = fgt_logs.entries_of(saved_log)
    names = {"http.chunk.length.invalid": {"CVE-2024-21762"}}
    kept = fgt_logs.match(found, {}, names, {"CVE-2024-21762"})
    assert [(e["attack"], e["cves"]) for e in kept] == [("HTTP.Chunk.Length.Invalid", ["CVE-2024-21762"])] * 3
    assert fgt_logs.match(found, {}, names, {"CVE-2024-26010"})[0]["attack"] == "FortiOS.Example.Not.Affected"
    assert fgt_logs.match(found, {}, names, set()) == []


def test_a_log_never_read_has_no_entries(tmp_path):
    assert fgt_logs.load(tmp_path, {"name": "fw-01", "site": "hq"}) is None and fgt_logs.entries_of(None) == []


# ---------- the scan ----------
@pytest.fixture
def net(tmp_path, monkeypatch):
    """The sample network; fw-01 declares its REST API and network-snapshot has read its log. No
    advisory fetch, no snapshot refresh, and no device call from the scan."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    for d in inv["devices"]:
        if d["name"] == "fw-01":
            d.update(api_credential="fortigate-api-fw-01", ca_file=None, verify_tls=False)
    (repo / "inventory.yaml").write_text(yaml.safe_dump(inv), encoding="utf-8")
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    monkeypatch.setattr(vulnscan, "advisory_step", lambda args: (False, None))
    monkeypatch.setattr(vulnscan, "snapshot_step", lambda *a: ({"decision": "fresh", "max_age_hours": 24,
                                                                "is_stale": False}, None))
    monkeypatch.setattr(vulnscan.freshness, "age_text", lambda fr: "fresh")
    monkeypatch.setattr(vulnscan, "_now", lambda: FGT_NOW + dt.timedelta(hours=1))    # an hour after the read
    fake_model.judge_all(repo, out)     # the model's calls (fake_model.SAMPLE): CVE-2024-21762 affected on fw-01
    no_device_calls(monkeypatch)
    return type("Net", (), {"repo": repo, "out": out})


def run(net, monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(net.repo), "--out", str(net.out),
                                      "--device", "fw-01", *argv])
    assert vulnscan.main() == 0
    printed = json.loads(capsys.readouterr().out)
    rep = json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))
    return printed, rep, Path(printed["report_md"]).read_text(encoding="utf-8"), \
        Path(printed["report_html"]).read_text(encoding="utf-8")


def test_targeted_finding_is_p1_with_log_evidence(net, monkeypatch, capsys):
    snapshot_log(net.repo)
    printed, rep, md, page = run(net, monkeypatch, capsys)
    [ev] = [f for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"]
    assert ev["priority"] == "P1" and ev["cve"] == "CVE-2024-21762" and ev["inputs"]["targeted"]
    assert "3 attempt(s) at CVE-2024-21762 (HTTP.Chunk.Length.Invalid); affected: fw-01, aimed at fw-01 directly" \
        in ev["detail"] and "1 NOT blocked" in ev["detail"] and "fw-01 IPS log (REST API)" in ev["detail"]
    assert ev["evidence"][0] == ("2026-11-27 09:40:00 -0500 fw-01: HTTP.Chunk.Length.Invalid (attack ID 99001) "
                                 "from 198.51.100.23 to 203.0.113.10, action detected")
    assert len(ev["evidence"]) == 3
    [cve] = [f for f in rep["findings"] if f["id"] == "CVE-2024-21762"]
    assert cve["why"]["targeted"] == "attack attempts seen in your IPS events"
    # only the matches against affected CVEs are kept: the not-affected CVE and the noise are gone
    assert not [f for f in rep["findings"] if f["type"] == "event" and f["id"] != "EV-TARGETS-VULNERABLE"]
    assert "CVE-2024-26010" not in json.dumps(ev)
    [row] = rep["fortigate_logs"]
    assert (row["source"], row["rows"], row["matched"], row["evidence"]) == ("disk", 5, 3, 3)
    assert printed["fortigate_logs"][0]["last_read_ok"] and printed["fortigate_logs"][0]["matched"] == 3
    for text in (md, page):
        assert "HTTP.Chunk.Length.Invalid (attack ID 99001) from 198.51.100.23 to 203.0.113.10, action detected" in text
        assert "IPS log fw-01" in text and "5 entries read, 3 on a CVE a device here is affected by" in text
    assert "api_access:fgt-log:fw-01" not in {g["key"] for g in rep["coverage"]["gaps"]}
    assert not (net.out / "history" / "fortigate-logs.json").exists()     # the scan keeps no log of its own
    # the key is never written anywhere
    for p in list(net.out.rglob("*")) + list(net.repo.rglob("*")):
        if p.is_file():
            assert KEY not in p.read_text(encoding="utf-8", errors="replace"), p


def test_the_p1_stays_while_network_snapshot_keeps_the_attempts(net, monkeypatch, capsys):
    snapshot_log(net.repo)
    snapshot_log(net.repo, now=FGT_NOW.replace(hour=6))       # a later snapshot: nothing new
    _, rep, _, _ = run(net, monkeypatch, capsys)
    [row] = rep["fortigate_logs"]
    assert row["rows"] == 5 and row["evidence"] == 3
    assert [f["priority"] for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"] == ["P1"]
    _, rep, _, _ = run(net, monkeypatch, capsys, "--offline")       # the scan's own runs change nothing
    assert [f["priority"] for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"] == ["P1"]


def test_a_log_older_than_the_snapshot_limit_is_noted(net, monkeypatch, capsys):
    """The snapshot age check covers the SSH output only: an IPS log network-snapshot last read long
    ago is said so, with what reads it again."""
    snapshot_log(net.repo)
    _, rep, _, _ = run(net, monkeypatch, capsys)
    assert not [n for n in rep["notes"] if "last read by network-snapshot" in n]
    monkeypatch.setattr(vulnscan, "_now", lambda: FGT_NOW + dt.timedelta(days=3))
    _, rep, _, _ = run(net, monkeypatch, capsys)
    assert ("FortiGate fw-01 IPS log: last read by network-snapshot 2026-11-28 00:00, older than this network's "
            "limit of 1 day: run network-snapshot without --device to read it again") in rep["notes"]


def test_a_failed_read_is_a_gap_until_network_snapshot_reads_the_log(net, monkeypatch, capsys):
    snapshot_log(net.repo, FakeFGT(status=403))
    _, rep, md, _ = run(net, monkeypatch, capsys)
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == "api_access:fgt-log:fw-01"]
    assert "loggrp read" in gap["fix"] and gap["since"] == "new"
    assert "network-snapshot's last read failed" in md
    _, rep, _, _ = run(net, monkeypatch, capsys)
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == "api_access:fgt-log:fw-01"]
    assert gap["since"] == "still open"
    snapshot_log(net.repo)
    _, rep, _, _ = run(net, monkeypatch, capsys)
    assert "api_access:fgt-log:fw-01" in {g["key"] for g in rep["coverage"]["fixed"]}


@pytest.mark.parametrize("fake,creds,key,fix", [
    (FakeFGT(status=401), None, "api_access:fgt-log:fw-01", "trusthost"),
    (None, Creds({}), "key:fgt-log:fw-01", "--set-credential fortigate-api-fw-01"),
])
def test_gaps_name_the_fix(net, monkeypatch, capsys, fake, creds, key, fix):
    snapshot_log(net.repo, fake, creds)
    _, rep, _, _ = run(net, monkeypatch, capsys)
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == key]
    assert fix in gap["fix"] and gap["source"] == "fortigate_api"
    assert not [f for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"]


def test_a_log_never_read_is_a_gap_that_names_network_snapshot(net, monkeypatch, capsys):
    _, rep, md, _ = run(net, monkeypatch, capsys)
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == "no_snapshot:fgt-log:fw-01"]
    assert "network-snapshot" in gap["fix"]
    assert "never read: network-snapshot reads it over the REST API" in md


def test_fortigate_without_api_credential_is_a_gap():
    out = coverage._Gaps()
    coverage.fgt_gaps(out, [{"name": "fw-01", "configured": False}])
    [g] = out.sorted()
    assert g["key"] == "api_access:fgt-log:fw-01" and "api_credential: fortigate-api-fw-01" in g["fix"]
    out = coverage._Gaps()
    coverage.fgt_gaps(out, [{"name": "fw-01", "configured": True, "tried": True, "port": None, "host": "h",
                             "error": {"kind": "unreachable", "text": "h: timeout"}}])
    assert out.sorted()[0]["key"] == "unreachable:fgt-log:fw-01" and "TCP 443" in out.sorted()[0]["fix"]


def test_the_scan_holds_no_device_access():
    """network-snapshot holds all device access (issue #67): the scan has no API reader of its own."""
    for name in ("fmc_step", "fgt_step", "fmc_api"):
        assert not hasattr(vulnscan, name), name
    for name in ("Client", "collect", "api_key", "save_state"):
        assert not hasattr(fgt_logs, name), name
    assert not (SKILL / "scripts" / "fmc_api.py").exists()


# ---------- the lab FortiGate ----------
def test_lab_fortigate_only_affected_cves_count(tmp_path, monkeypatch):
    """The lab FortiGate (8.0.1): an attempt at CVE-2026-126256 (affected) raises it to P1 as targeted;
    one at CVE-2026-126253 (unconfirmed: OSPF hidden from the snapshot account) is dropped and leaves
    the unconfirmed call untargeted (built log entries read by network-snapshot's collector; the
    recorded eval cache; the model's calls made by the stand-in model)."""
    no_device_calls(monkeypatch)

    def scan(where, with_log):
        repo, out = where / "repo", where / "out"
        shutil.copytree(FX / "lab-v2" / "fw-01", repo / "lab" / "fw-01")
        api = ", host: 192.168.1.242, api_credential: fortigate-api-fw-01, verify_tls: false" if with_log else ""
        (repo / "inventory.yaml").write_text("defaults: {device_type: fortinet}\ndevices:\n"
                                             f"  - {{name: fw-01, site: lab{api}}}\n", encoding="utf-8")
        if with_log:
            snapshot_log(repo, FakeFGT("built/log-disk-ips-lab.json"))
        shutil.copytree(FX / "eval-lab" / "advisories", out / "advisories")
        args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                              "bucket_minutes": 60, "no_cves": False})()
        rep, _ = fake_model.scan_judged(args, {"CVE-2026-126256": "affected", "CVE-2026-126253": "unconfirmed"})
        return json.loads(json.dumps(rep, default=str))

    def calls(rep):
        return {f["id"]: (sec, x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
                if f.get("type", "cve") == "cve" for x in f["devices"]}
    before = calls(scan(tmp_path / "before", False))
    assert before["CVE-2026-126256"][1]["priority"] != "P1"
    rep = scan(tmp_path / "after", True)
    got = calls(rep)
    assert got["CVE-2026-126256"][1]["priority"] == "P1" and got["CVE-2026-126256"][1]["inputs"]["targeted"]
    assert not got["CVE-2026-126253"][1]["inputs"]["targeted"]
    [ev] = [f for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"]
    assert ev["cve"] == "CVE-2026-126256" and ev["priority"] == "P1"
    assert "FortiOS.Kernel.Crafted.Packet (attack ID 99011) from 198.51.100.77 to 198.51.100.10, action dropped" \
        in ev["evidence"][0]
    assert rep["fortigate_logs"][0]["matched"] == 1


def test_scope_line_reads_like_the_report():
    f = {"configured": True, "tried": True, "error": None, "source": "disk", "rows": 1, "matched": 0,
         "evidence": 0, "read_at": "2026-11-28T10:00:00+00:00", "window_from": "2026-11-27T10:00:00+00:00",
         "window_to": "2026-11-28T10:00:00+00:00"}
    assert report.fortigate_log_text(f) == ("disk log read by network-snapshot over the REST API, 2026-11-27 10:00 "
                                            "to 2026-11-28 10:00 UTC: 1 entry read, 0 on a CVE a device here is "
                                            "affected by")
    assert report.fortigate_log_text({**f, "error": {"text": "HTTP 403"}}).startswith(
        "network-snapshot's last read failed (HTTP 403); disk log read by")
    assert report.fortigate_log_text({"tried": False}) == "never read: network-snapshot reads it over the REST API"
