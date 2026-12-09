# Tests for targeted vulnerabilities from FortiGate threat logs (issue #36, spec #16 stories 36-41,
# 47-49): the scan reads a FortiGate's IPS log from its REST API (GET only) for the window since the
# last run, keeps only entries on a CVE a device here is affected by, and raises those to P1 as
# targeted with the log evidence; what it could not read is a coverage gap with its fix.
# Offline. FortiGate answers: tests/fixtures/fortigate-api/recorded/ is RECORDED from the lab
# FortiGate fw-01 (FortiOS 8.0.1, 2026-11-28; its IPS log was empty); .../built/ is BUILT from
# Fortinet's log reference (make_fortigate_logs.py says what is made up). The CVE records are the
# recorded advisory cache (fixtures/advisories, eval-lab/advisories).
import datetime as dt
import json
import shutil
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import advisories  # noqa: E402
import coverage  # noqa: E402
import fgt_logs  # noqa: E402
import fmc_api  # noqa: E402
import report  # noqa: E402
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

FX = HERE / "fixtures"
API = FX / "fortigate-api"
KEY = "test-fgt-api-key-0123456789abcdef"
ENTRY = {"name": "fw-01", "host": "fw.example.net", "port": None, "credential": "fortigate-api-fw-01",
         "ca_file": None, "verify_tls": None, "log_source": None, "vdom": None}


def body(name):
    return (API / name).read_bytes()


class FakeFGT:
    """A FortiGate serving recorded or built answers by path; records every request.
    ips: the IPS log answer (one file, paged by 'start'); status/ips_status: HTTP status overrides."""

    def __init__(self, ips="built/log-disk-ips-snapshots.json", status=None, ips_status=None,
                 system="recorded/system-status.json"):
        self.ips, self.status, self.ips_status, self.system = ips, status, ips_status, system
        self.requests = []

    def __call__(self, method, url, headers, context):
        assert method == "GET", "the collector only reads"
        self.requests.append((method, url, dict(headers)))
        assert headers["Authorization"] == f"Bearer {KEY}"
        u = urllib.parse.urlsplit(url)
        if self.status:
            return self.status, {}, b""
        if u.path == fgt_logs.STATUS_PATH:
            return 200, {}, body(self.system)
        if self.ips_status:
            return self.ips_status, {}, b""
        q = urllib.parse.parse_qs(u.query)
        data = json.loads(body(self.ips))
        start, rows = int(q["start"][0]), int(q["rows"][0])
        floor = int(q["filter"][0].split(">=")[1])
        kept = [r for r in data["results"] if r["_metadata"]["timestamp"] >= floor]
        page = kept[start:start + rows]
        return 200, {}, json.dumps({**data, "results": page, "total_lines": len(kept),
                                    "start": start + 1}).encode()


class Creds:
    def get(self, name):
        assert name == "fortigate-api-fw-01"
        return KEY


# ---------- the collector ----------
def test_reads_the_disk_log_since_the_window_with_get_only():
    fake = FakeFGT()
    read = fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=fake)
    assert read["source"] == "disk"          # recorded status: log_disk_status available
    assert read["rows"] == 5 and len(read["entries"]) == 5 and not read["truncated"]
    assert read["now_ms"] == json.loads(body("built/log-disk-ips-snapshots.json"))["now"]   # the device's clock
    paths = [urllib.parse.urlsplit(u).path for _, u, _ in fake.requests]
    assert paths == [fgt_logs.STATUS_PATH, "/api/v2/log/disk/ips"]
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(fake.requests[1][1]).query)
    assert q["filter"] == ["_metadata.timestamp>=0"] and q["start"] == ["0"]
    e = read["entries"][0]
    assert e["attack"] == "HTTP.Chunk.Length.Invalid" and e["attackid"] == "99001"
    assert e["src"] == "198.51.100.23" and e["dst"] == "203.0.113.10" and e["action"] == "detected"
    utc = dt.datetime(2026, 11, 27, 14, 40, tzinfo=dt.timezone.utc)
    assert e["when"] == "2026-11-27 09:40:00 -0500" and e["ts_ms"] == fgt_logs.epoch_ms(utc)
    assert not e["blocked"] and read["entries"][1]["blocked"]


def test_window_since_last_run_and_first_run_default():
    data = json.loads(body("built/log-disk-ips-snapshots.json"))
    stamps = sorted(r["_metadata"]["timestamp"] for r in data["results"])
    fake = FakeFGT()
    read = fgt_logs.collect(ENTRY, Creds(), since_ms=stamps[2], transport=fake)
    assert read["since_ms"] == stamps[2] and len(read["entries"]) == 3     # only the window
    now = dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc)
    first = fgt_logs.collect(ENTRY, Creds(), transport=FakeFGT(), now=now)
    assert first["since_ms"] == fgt_logs.epoch_ms(now - dt.timedelta(days=fgt_logs.FIRST_DAYS))


def test_pages_through_the_log(monkeypatch):
    monkeypatch.setattr(fgt_logs, "PAGE", 2)
    fake = FakeFGT()
    read = fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=fake)
    assert len(read["entries"]) == 5
    starts = [urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)["start"][0] for _, u, _ in fake.requests[1:]]
    assert starts == ["0", "2", "4"]
    monkeypatch.setattr(fgt_logs, "MAX_PAGES", 2)
    assert fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=FakeFGT())["truncated"]


def test_recorded_lab_answers():
    """The lab FortiGate's own answers: an empty IPS log, a FortiAnalyzer that is not set up, a path
    that does not exist."""
    read = fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=FakeFGT("recorded/log-disk-ips-empty.json"))
    assert read["entries"] == [] and read["rows"] == 0 and read["now_ms"] == 1795863022585
    with pytest.raises(fgt_logs.FGTError) as e:
        fgt_logs.collect({**ENTRY, "log_source": "fortianalyzer"}, Creds(), since_ms=0,
                         transport=FakeFGT("recorded/log-fortianalyzer-ips-not-ready.json"))
    assert e.value.kind == fgt_logs.SOURCE and "not ready" in str(e.value)
    assert json.loads(body("recorded/log-disk-utm-ips-404.json"))["http_status"] == 404
    with pytest.raises(fgt_logs.FGTError) as e:
        fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=FakeFGT(ips_status=404))
    assert e.value.kind == fgt_logs.SOURCE


@pytest.mark.parametrize("status,kind", [(401, "auth"), (403, "permission"), (500, "api")])
def test_refusals_name_the_kind_never_the_key(status, kind):
    with pytest.raises(fgt_logs.FGTError) as e:
        fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=FakeFGT(status=status))
    assert e.value.kind == kind and KEY not in str(e.value)


def test_unreachable_and_missing_key():
    def down(*a):
        raise fmc_api.FMCError("unreachable", "fw.example.net: ConnectionRefusedError")
    with pytest.raises(fgt_logs.FGTError) as e:
        fgt_logs.collect(ENTRY, Creds(), transport=down)
    assert e.value.kind == "unreachable"

    class NoCreds:
        def get(self, name):
            import credentials
            raise credentials.CredentialError(f"no password found for '{name}'")
    with pytest.raises(fgt_logs.FGTError) as e:
        fgt_logs.collect(ENTRY, NoCreds())
    assert e.value.kind == "key"


def test_only_reads_are_sent():
    c = fgt_logs.Client(ENTRY, KEY, FakeFGT())
    with pytest.raises(fgt_logs.FGTError, match="refused"):
        c.get("/api/v2/cmdb/system/admin")
    assert KEY not in repr(c)


def test_inventory_api_fields():
    devs = [{"name": "fw-01", "host": "192.0.2.1", "device_type": "fortinet", "api_credential": "fgt-key",
             "api_port": 8443, "verify_tls": False, "api_log_source": "memory"},
            {"name": "fw-02", "host": "192.0.2.2", "device_type": "fortinet"},
            {"name": "fw-03", "host": "192.0.2.3", "device_type": "fortinet", "api_credential": "k",
             "api_log_source": "syslog"},
            {"name": "r1", "host": "192.0.2.4", "device_type": "cisco_ios", "api_credential": "x"}]
    entries, problems = fgt_logs.entries(devs)
    assert [e["name"] for e in entries] == ["fw-01"]
    assert entries[0] == {"name": "fw-01", "host": "192.0.2.1", "port": 8443, "credential": "fgt-key",
                          "ca_file": None, "verify_tls": False, "log_source": "memory", "vdom": None}
    assert problems == ["FortiGate fw-03: api_log_source must be one of disk, memory, fortianalyzer, forticloud: "
                        "its IPS log is not read"]


def test_eventtime_units():
    for raw, ms in ((1795862813, 1795862813000), (1795862813891, 1795862813891),
                    (1795862813891483, 1795862813891), (1795862813891483522, 1795862813891)):
        assert fgt_logs._ts_ms({"eventtime": raw}) == ms


# ---------- the CVE match ----------
def test_fortinet_names_the_ips_signature_for_a_cve():
    """FG-IR-24-015 (recorded CSAF) names the FortiGuard virtual patch for CVE-2024-21762."""
    csaf = json.loads((FX / "vendor-advisories" / "fortinet" / "FG-IR-24-015.csaf.json").read_text(encoding="utf-8"))
    rec = advisories.from_fortinet_csaf(csaf, "CVE-2024-21762", "^FortiOS$")
    assert advisories.sig_names(rec["workarounds"]) == ["http.chunk.length.invalid"]
    cache = advisories.load(FX / "advisories")
    ids, names = vulnscan.signature_maps(cache)
    assert names["http.chunk.length.invalid"] == {"CVE-2024-21762"}


def test_only_entries_on_affected_cves_are_kept():
    read = fgt_logs.collect(ENTRY, Creds(), since_ms=0, transport=FakeFGT())
    names = {"http.chunk.length.invalid": {"CVE-2024-21762"}}
    kept = fgt_logs.match(read["entries"], {}, names, {"CVE-2024-21762"})
    assert [(e["attack"], e["cves"]) for e in kept] == [("HTTP.Chunk.Length.Invalid", ["CVE-2024-21762"])] * 3
    assert fgt_logs.match(read["entries"], {}, names, {"CVE-2024-26010"})[0]["attack"] == "FortiOS.Example.Not.Affected"
    assert fgt_logs.match(read["entries"], {}, names, set()) == []


# ---------- the scan ----------
def pin_clock(monkeypatch):
    """The sample logs are from 2026-11-27: pin the first read's clock to the recording day, or they
    fall out of the FIRST_DAYS window as the real date moves on (these tests failed from 2026-12-04)."""
    collect = fgt_logs.collect
    monkeypatch.setattr(fgt_logs, "collect", lambda *a, **kw: collect(
        *a, **{"now": dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc), **kw}))


@pytest.fixture
def net(tmp_path, monkeypatch):
    """The sample network; fw-01 declares its REST API. The FortiGate is FakeFGT, the key comes
    through the shared lookup (an environment variable here); no advisory fetch."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    for d in inv["devices"]:
        if d["name"] == "fw-01":
            d.update(api_credential="fortigate-api-fw-01", ca_file=None, verify_tls=False)
    (repo / "inventory.yaml").write_text(yaml.safe_dump(inv), encoding="utf-8")
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    monkeypatch.setenv("NETOPS_SECRET_FORTIGATE_API_FW_01", KEY)
    fake = FakeFGT()
    monkeypatch.setattr(fmc_api, "urllib_transport", fake)
    monkeypatch.setattr(vulnscan, "advisory_step", lambda args: (False, None))
    monkeypatch.setattr(vulnscan, "snapshot_step", lambda *a: ({"decision": "fresh", "max_age_hours": 24,
                                                                "is_stale": False}, None))
    monkeypatch.setattr(vulnscan.freshness, "age_text", lambda fr: "fresh")
    pin_clock(monkeypatch)
    fake_model.judge_all(repo, out)     # the model's calls (fake_model.SAMPLE): CVE-2024-21762 affected on fw-01
    return type("Net", (), {"repo": repo, "out": out, "fake": fake})


def run(net, monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(net.repo), "--out", str(net.out),
                                      "--device", "fw-01", *argv])
    assert vulnscan.main() == 0
    printed = json.loads(capsys.readouterr().out)
    rep = json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))
    return printed, rep, Path(printed["report_md"]).read_text(encoding="utf-8"), \
        Path(printed["report_html"]).read_text(encoding="utf-8")


def test_targeted_finding_is_p1_with_log_evidence(net, monkeypatch, capsys):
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
    assert printed["fortigate_logs"][0]["read_now"] and printed["fortigate_logs"][0]["matched"] == 3
    for text in (md, page):
        assert "HTTP.Chunk.Length.Invalid (attack ID 99001) from 198.51.100.23 to 203.0.113.10, action detected" in text
        assert "IPS log fw-01" in text and "5 entries read, 3 on a CVE a device here is affected by" in text
    assert "api_access:fgt-log:fw-01" not in {g["key"] for g in rep["coverage"]["gaps"]}
    # the key is never written anywhere
    for p in net.out.rglob("*"):
        if p.is_file():
            assert KEY not in p.read_text(encoding="utf-8", errors="replace"), p


def test_next_run_reads_only_since_the_last_and_keeps_the_evidence(net, monkeypatch, capsys):
    run(net, monkeypatch, capsys)
    state = json.loads((net.out / "history" / "fortigate-logs.json").read_text(encoding="utf-8"))
    through = state["devices"]["fw-01"]["read_through_ms"]
    assert through == json.loads(body("built/log-disk-ips-snapshots.json"))["now"]
    assert len(state["devices"]["fw-01"]["evidence"]) == 3
    net.fake.requests.clear()
    _, rep, _, _ = run(net, monkeypatch, capsys)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(net.fake.requests[-1][1]).query)
    assert q["filter"] == [f"_metadata.timestamp>={through}"]
    [row] = rep["fortigate_logs"]
    assert row["rows"] == 0 and row["evidence"] == 3        # nothing new; the P1 stays on its evidence
    assert [f["priority"] for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"] == ["P1"]


def test_an_unfinished_read_is_read_again_next_run():
    """FortiOS answered before it finished searching: the cursor stays where the read started."""
    read = fgt_logs.collect(ENTRY, Creds(), since_ms=1000, transport=FakeFGT())
    entry = {"entry": ENTRY, "name": "fw-01", "host": "h", "prev": {}}
    for partial, through in ((True, 1000), (False, read["now_ms"])):
        f = {**entry, "status": {"tried": True, "error": None, "read": {**read, "partial": partial}}}
        _, _, state = vulnscan.fortigate_evidence([f], {"devices": {}}, {}, ({}, {}))
        assert state["devices"]["fw-01"]["read_through_ms"] == through


def test_offline_reads_nothing_and_keeps_gaps_open(net, monkeypatch, capsys):
    net.fake.status = 403
    _, rep, _, _ = run(net, monkeypatch, capsys)
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == "api_access:fgt-log:fw-01"]
    assert "loggrp read" in gap["fix"] and gap["since"] == "new"
    net.fake.requests.clear()
    _, rep, _, _ = run(net, monkeypatch, capsys, "--offline")
    assert net.fake.requests == []
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == "api_access:fgt-log:fw-01"]
    assert gap["since"] == "still open" and "--offline" in gap["carried"]
    assert any("IPS log not read (--offline)" in n for n in rep["notes"])


@pytest.mark.parametrize("status,key,fix", [
    (401, "api_access:fgt-log:fw-01", "trusthost"),
    (None, "key:fgt-log:fw-01", "--set-credential fortigate-api-fw-01"),
])
def test_gaps_name_the_fix(net, monkeypatch, capsys, status, key, fix):
    if status:
        net.fake.status = status
    else:
        import credentials      # no environment variable, and an empty OS store (the real one may hold it)
        monkeypatch.delenv("NETOPS_SECRET_FORTIGATE_API_FW_01")
        monkeypatch.setattr(credentials.keyring, "get_password", lambda service, name: None)
    _, rep, _, _ = run(net, monkeypatch, capsys)
    [gap] = [g for g in rep["coverage"]["gaps"] if g["key"] == key]
    assert fix in gap["fix"] and gap["source"] == "fortigate_api"
    assert not [f for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"]


def test_fortigate_without_api_credential_is_a_gap():
    out = coverage._Gaps()
    coverage.fgt_gaps(out, [{"name": "fw-01", "configured": False}])
    [g] = out.sorted()
    assert g["key"] == "api_access:fgt-log:fw-01" and "api_credential: fortigate-api-fw-01" in g["fix"]
    out = coverage._Gaps()
    coverage.fgt_gaps(out, [{"name": "fw-01", "configured": True, "tried": True, "port": None, "host": "h",
                             "error": {"kind": "unreachable", "text": "h: timeout"}}])
    assert out.sorted()[0]["key"] == "unreachable:fgt-log:fw-01" and "TCP 443" in out.sorted()[0]["fix"]


# ---------- the lab FortiGate ----------
def test_lab_fortigate_only_affected_cves_count(tmp_path, monkeypatch):
    """The lab FortiGate (8.0.1): an attempt at CVE-2026-126256 (affected) raises it to P1 as targeted;
    one at CVE-2026-126253 (unconfirmed: OSPF hidden from the snapshot account) is dropped and leaves
    the unconfirmed call untargeted (built log entries; the recorded eval cache; the model's calls
    made by the stand-in model)."""
    monkeypatch.setenv("NETOPS_SECRET_FORTIGATE_API_FW_01", KEY)
    monkeypatch.setattr(fmc_api, "urllib_transport", FakeFGT("built/log-disk-ips-lab.json"))
    pin_clock(monkeypatch)

    class lab:      # the lab FortiGate, its calls judged once per scan folder
        @staticmethod
        def scan(where):
            repo, out = where / "repo", where / "out"
            shutil.copytree(FX / "lab-v2" / "fw-01", repo / "lab" / "fw-01")
            (repo / "inventory.yaml").write_text("defaults: {device_type: fortinet}\ndevices:\n"
                                                 "  - {name: fw-01, site: lab}\n", encoding="utf-8")
            shutil.copytree(FX / "eval-lab" / "advisories", out / "advisories")
            args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                                  "bucket_minutes": 60, "no_cves": False})()
            rep, _ = fake_model.scan_judged(args, {"CVE-2026-126256": "affected", "CVE-2026-126253": "unconfirmed"})
            return json.loads(json.dumps(rep, default=str))

        @staticmethod
        def calls(rep):
            return {f["id"]: (sec, x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
                    if f.get("type", "cve") == "cve" for x in f["devices"]}
    before = lab.calls(lab.scan(tmp_path / "before"))
    assert before["CVE-2026-126256"][1]["priority"] != "P1"

    real_build = vulnscan.build

    def build(args):
        (Path(args.repo) / "inventory.yaml").write_text(
            "defaults: {device_type: fortinet}\ndevices:\n  - {name: fw-01, site: lab, host: 192.168.1.242, "
            "api_credential: fortigate-api-fw-01, verify_tls: false}\n", encoding="utf-8")
        args.offline = False
        args.fgt_status = vulnscan.fgt_step(args, vulnscan.load_devices(Path(args.repo)), Path(args.repo))
        return real_build(args)
    monkeypatch.setattr(vulnscan, "build", build)
    rep = lab.scan(tmp_path / "after")
    got = lab.calls(rep)
    assert got["CVE-2026-126256"][1]["priority"] == "P1" and got["CVE-2026-126256"][1]["inputs"]["targeted"]
    assert not got["CVE-2026-126253"][1]["inputs"]["targeted"]
    [ev] = [f for f in rep["findings"] if f["id"] == "EV-TARGETS-VULNERABLE"]
    assert ev["cve"] == "CVE-2026-126256" and ev["priority"] == "P1"
    assert "FortiOS.Kernel.Crafted.Packet (attack ID 99011) from 198.51.100.77 to 198.51.100.10, action dropped" \
        in ev["evidence"][0]
    assert rep["fortigate_logs"][0]["matched"] == 1


def test_scope_line_reads_like_the_report():
    f = {"configured": True, "tried": True, "error": None, "source": "disk", "rows": 1, "matched": 0,
         "evidence": 2, "window_from": "2026-11-27T10:00:00+00:00", "window_to": "2026-11-28T10:00:00+00:00"}
    assert report.fortigate_log_text(f) == ("disk log over the REST API, 2026-11-27 10:00 to 2026-11-28 10:00 UTC: "
                                            "1 entry read, 0 on a CVE a device here is affected by; 2 entries kept "
                                            "as evidence")
