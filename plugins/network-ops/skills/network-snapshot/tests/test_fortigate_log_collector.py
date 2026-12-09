# Tests for network-snapshot's FortiGate IPS log collector (issues #36, #67): the log is read from
# the FortiGate's REST API (GET only) for the window since the last read and kept KEEP_DAYS outside
# git (<repo>/.snapshot/api/<site>/<name>/fortigate-ips-log.json), with the read cursor and the last
# error. Offline: recorded and built FortiGate answers (api_fakes.py says which); the clock is pinned.
import datetime as dt
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import api_collectors  # noqa: E402
import fmc_api  # noqa: E402
import fortigate_logs  # noqa: E402
import snapshotfiles  # noqa: E402
import devicefacts  # noqa: E402
from api_fakes import FGT_KEY as KEY, FGT_NOW as NOW, Creds, FakeFGT, body  # noqa: E402

ENTRY = {"name": "fw-01", "site": "hq", "host": "fw.example.net", "port": None, "credential": "fortigate-api-fw-01",
         "ca_file": None, "verify_tls": None, "log_source": None, "vdom": None}


def collect(fake=None, since_ms=0, entry=ENTRY, creds=None, now=NOW):
    return fortigate_logs.collect(entry, creds or Creds(), since_ms=since_ms, transport=fake or FakeFGT(), now=now)


# ---------- the reader ----------
def test_reads_the_disk_log_since_the_window_with_get_only():
    fake = FakeFGT()
    read = collect(fake)
    assert read["source"] == "disk"          # recorded status: log_disk_status available
    assert read["count"] == 5 and len(read["rows"]) == 5 and not read["truncated"]
    assert read["now_ms"] == json.loads(body("built/log-disk-ips-snapshots.json"))["now"]   # the device's clock
    paths = [urllib.parse.urlsplit(u).path for _, u, _ in fake.requests]
    assert paths == [fortigate_logs.STATUS_PATH, "/api/v2/log/disk/ips"]
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(fake.requests[1][1]).query)
    assert q["filter"] == ["_metadata.timestamp>=0"] and q["start"] == ["0"]
    row = read["rows"][0]
    assert row["attack"] == "HTTP.Chunk.Length.Invalid" and row["attackid"] == 99001     # as the FortiGate gave it
    assert row["srcip"] == "198.51.100.23" and row["dstip"] == "203.0.113.10" and row["action"] == "detected"
    utc = dt.datetime(2026, 11, 27, 14, 40, tzinfo=dt.timezone.utc)
    assert fortigate_logs.ts_ms(row) == fortigate_logs.epoch_ms(utc)
    assert "_raw_values" not in row and set(row["_metadata"]) == {"timestamp"}      # nested blocks dropped


def test_window_since_last_read_and_first_read_default():
    data = json.loads(body("built/log-disk-ips-snapshots.json"))
    stamps = sorted(r["_metadata"]["timestamp"] for r in data["results"])
    read = collect(since_ms=stamps[2])
    assert read["since_ms"] == stamps[2] and len(read["rows"]) == 3     # only the window
    first = collect(since_ms=None)
    assert first["since_ms"] == fortigate_logs.epoch_ms(NOW - dt.timedelta(days=fortigate_logs.FIRST_DAYS))


def test_pages_through_the_log(monkeypatch):
    monkeypatch.setattr(fortigate_logs, "PAGE", 2)
    fake = FakeFGT()
    read = collect(fake)
    assert len(read["rows"]) == 5
    starts = [urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)["start"][0] for _, u, _ in fake.requests[1:]]
    assert starts == ["0", "2", "4"]
    monkeypatch.setattr(fortigate_logs, "MAX_PAGES", 2)
    assert collect()["truncated"]


def test_recorded_lab_answers():
    """The lab FortiGate's own answers: an empty IPS log, a FortiAnalyzer that is not set up, a path
    that does not exist."""
    read = collect(FakeFGT("recorded/log-disk-ips-empty.json"))
    assert read["rows"] == [] and read["count"] == 0 and read["now_ms"] == 1795863022585
    with pytest.raises(fortigate_logs.FGTError) as e:
        collect(FakeFGT("recorded/log-fortianalyzer-ips-not-ready.json"), entry={**ENTRY, "log_source": "fortianalyzer"})
    assert e.value.kind == fortigate_logs.SOURCE and "not ready" in str(e.value)
    assert json.loads(body("recorded/log-disk-utm-ips-404.json"))["http_status"] == 404
    with pytest.raises(fortigate_logs.FGTError) as e:
        collect(FakeFGT(ips_status=404))
    assert e.value.kind == fortigate_logs.SOURCE


@pytest.mark.parametrize("status,kind", [(401, "auth"), (403, "permission"), (500, "api")])
def test_refusals_name_the_kind_never_the_key(status, kind):
    with pytest.raises(fortigate_logs.FGTError) as e:
        collect(FakeFGT(status=status))
    assert e.value.kind == kind and KEY not in str(e.value)


def test_unreachable_and_missing_key():
    def down(*a):
        raise fmc_api.FMCError("unreachable", "fw.example.net: ConnectionRefusedError")
    with pytest.raises(fortigate_logs.FGTError) as e:
        collect(down)
    assert e.value.kind == "unreachable"
    with pytest.raises(fortigate_logs.FGTError) as e:
        collect(creds=Creds({}))
    assert e.value.kind == "key"


def test_only_reads_are_sent():
    c = fortigate_logs.Client(ENTRY, KEY, FakeFGT())
    with pytest.raises(fortigate_logs.FGTError, match="refused"):
        c.get("/api/v2/cmdb/system/admin")
    assert KEY not in repr(c)


def test_inventory_api_fields():
    devs = [{"name": "fw-01", "host": "192.0.2.1", "site": "hq", "device_type": "fortinet", "api_credential": "fgt-key",
             "api_port": 8443, "verify_tls": False, "api_log_source": "memory"},
            {"name": "fw-02", "host": "192.0.2.2", "device_type": "fortinet"},
            {"name": "fw-03", "host": "192.0.2.3", "device_type": "fortinet", "api_credential": "k",
             "api_log_source": "syslog"},
            {"name": "r1", "host": "192.0.2.4", "device_type": "cisco_ios", "api_credential": "x"}]
    entries, problems = devicefacts.fortigate_api.entries(devs)
    assert entries == [{"name": "fw-01", "site": "hq", "host": "192.0.2.1", "port": 8443, "credential": "fgt-key",
                        "ca_file": None, "verify_tls": False, "log_source": "memory", "vdom": None}]
    assert problems == ["FortiGate fw-03: api_log_source must be one of disk, memory, fortianalyzer, forticloud: "
                        "its IPS log is not read"]
    assert api_collectors.targets({}, devs)[1] == entries


def test_eventtime_units():
    for raw, ms in ((1795862813, 1795862813000), (1795862813891, 1795862813891),
                    (1795862813891483, 1795862813891), (1795862813891483522, 1795862813891)):
        assert fortigate_logs.ts_ms({"eventtime": raw}) == ms


# ---------- the snapshot layout: kept rows, the cursor, the last error ----------
def read_log(repo, fake=None, creds=None, now=NOW):
    return api_collectors.read_fortigate_log(ENTRY, repo, creds or Creds(), now, transport=fake or FakeFGT(),
                                             sleep=lambda s: None)


def saved(repo):
    return snapshotfiles.read_json(snapshotfiles.api_state_path(repo, "hq", "fw-01", snapshotfiles.FORTIGATE_IPS_LOG))


def test_the_log_is_kept_outside_git_with_its_cursor(tmp_path):
    st = read_log(tmp_path)
    path = tmp_path / ".snapshot" / "api" / "hq" / "fw-01" / snapshotfiles.FORTIGATE_IPS_LOG
    assert path.exists() and saved(tmp_path) == st
    dev_now = json.loads(body("built/log-disk-ips-snapshots.json"))["now"]
    first = fortigate_logs.epoch_ms(NOW - dt.timedelta(days=fortigate_logs.FIRST_DAYS))
    assert st["read_through_ms"] == dev_now and st["source"] == "disk" and st["error"] is None
    assert st["window_from_ms"] == first and len(st["rows"]) == 5
    assert st["last_read"] == {"since_ms": first, "now_ms": dev_now, "count": 5, "total": 5, "truncated": False,
                               "partial": False}
    assert KEY not in path.read_text(encoding="utf-8")


def test_the_next_read_starts_where_the_last_ended_and_drops_repeats(tmp_path):
    read_log(tmp_path)
    through = saved(tmp_path)["read_through_ms"]
    fake = FakeFGT()
    st = read_log(tmp_path, fake, now=NOW + dt.timedelta(hours=1))
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(fake.requests[-1][1]).query)
    assert q["filter"] == [f"_metadata.timestamp>={through}"]
    assert st["last_read"]["count"] == 0 and len(st["rows"]) == 5       # nothing new; the kept rows stay


def test_an_unfinished_read_is_read_again_and_a_failed_one_keeps_the_rows(tmp_path, monkeypatch):
    """FortiOS answered before it finished searching: the cursor stays where the read started, and the
    rows read twice are kept once."""
    real = fortigate_logs.collect
    monkeypatch.setattr(fortigate_logs, "collect", lambda *a, **kw: {**real(*a, **kw), "partial": True})
    st = read_log(tmp_path)
    assert st["read_through_ms"] == st["last_read"]["since_ms"]
    st = read_log(tmp_path)
    assert len(st["rows"]) == 5
    monkeypatch.setattr(fortigate_logs, "collect", real)
    later = NOW + dt.timedelta(hours=2)
    st = read_log(tmp_path, FakeFGT(status=403), now=later)
    assert st["error"]["kind"] == "permission" and len(st["rows"]) == 5
    assert st["attempted_at"] == later.isoformat(timespec="seconds") and st["read_at"] == NOW.isoformat()


def test_rows_older_than_the_keep_days_are_dropped(tmp_path):
    read_log(tmp_path)
    dev_now = json.loads(body("built/log-disk-ips-snapshots.json"))["now"]
    rows = saved(tmp_path)["rows"]
    kept = fortigate_logs.merge(rows, [], dev_now + (fortigate_logs.KEEP_DAYS + 1) * 86_400_000)
    assert kept == []
    assert fortigate_logs.merge(rows, rows, dev_now) == rows       # a re-read row is kept once


def test_run_reports_one_line_per_collector_and_the_failures(tmp_path):
    from api_fakes import FMC_ENTRY, Router, FakeFMC
    rep = api_collectors.run([FMC_ENTRY], [ENTRY], tmp_path, Creds(), now=NOW,
                             transport=Router(FakeFMC(token_status=401)), sleep=lambda s: None)
    assert rep["fmc"] == [{"name": "hq-fmc", "ok": False, "ftd_devices": None, "read_at": None,
                           "error": "/api/fmc_platform/v1/auth/generatetoken: HTTP 401 (FMC refused the user or "
                                    "password)"}]
    [f] = rep["fortigate_logs"]
    assert f["ok"] and f["source"] == "disk" and f["new_rows"] == 5 and f["kept_rows"] == 5
    assert rep["failures"] == [{"device": "hq-fmc", "collector": "fmc", "error": rep["fmc"][0]["error"]}]
