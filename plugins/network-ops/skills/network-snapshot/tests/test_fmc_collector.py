# Tests for network-snapshot's FMC collector (issues #30, #67): the FTD devices an FMC manages are
# read from its REST API (a token, then GETs only) and saved in the snapshot layout: the device
# records committed under <site>/<fmc>/, when they were read and the last error outside git.
# Offline: FMC answers are SYNTHETIC (api_fakes.py says where they come from); the clock is pinned.
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import api_collectors  # noqa: E402
import fmc_api  # noqa: E402
import snapshotfiles  # noqa: E402
from api_fakes import FMC_ENTRY as ENTRY, FMC_SECRET as SECRET, Creds, FakeFMC, TOKEN  # noqa: E402

NOW = dt.datetime(2026, 11, 26, 10, 0, tzinfo=dt.timezone.utc)


def collect(fake=None, entry=ENTRY):
    fake = fake or FakeFMC()
    return fmc_api.collect(entry, Creds(), transport=fake, now=NOW, sleep=lambda s: None), fake


# ---------- the reader: read-only, recorded answers ----------
def test_collector_reads_every_domain_and_page_and_keeps_each_device_once():
    saved, _ = collect()
    assert [(d["name"], d["sw_version"], d["domain"]) for d in saved["devices"]] == [
        ("dc-ftd-01", "7.4.2", "Global"), ("east-ftd-01", "7.0.6.1", "East"), ("hq-ftd-01", "7.2.5", "Global")]
    assert saved["domains"] == ["Global", "Global/East"]
    assert saved["server_version"] == "7.4.2 (build 172)"
    assert saved["devices"][2]["model"] == "Cisco Secure Firewall 3110 Threat Defense"
    assert set(saved["devices"][0]) == {"id", "name", "domain", "sw_version", "model", "model_number", "ftd_mode"}
    assert saved["collected"] == "2026-11-26T10:00:00+00:00"


def test_collector_only_posts_for_the_token_and_never_keeps_the_password():
    saved, fake = collect()
    methods = [(m, u.split("fmc.example.net", 1)[1].split("?", 1)[0]) for m, u, _ in fake.requests]
    assert methods[0] == ("POST", fmc_api.TOKEN_PATH)
    assert all(m == "GET" for m, _ in methods[1:]) and len(methods) == 5
    assert "Authorization" in fake.requests[0][2]
    assert all("Authorization" not in h for _, _, h in fake.requests[1:])     # basic auth only for the token
    text = json.dumps(saved)
    assert SECRET not in text and TOKEN not in text and "192.0.2." not in text


def test_the_client_refuses_anything_but_get_after_the_token():
    c = fmc_api.Client(ENTRY, SECRET, transport=FakeFMC())
    for method, path in (("POST", "/api/fmc_config/v1/domain/x/devices/devicerecords"), ("PUT", "/x"),
                         ("DELETE", "/x"), ("POST", "/api/fmc_platform/v1/auth/revokeaccess")):
        with pytest.raises(fmc_api.FMCError, match="refused"):
            c._call(method, path, {})
    assert SECRET not in repr(c)


def test_rate_limited_requests_are_retried():
    answers = iter([(429, {"Retry-After": "1"}, b""), (200, {}, b'{"items": []}')])
    waits = []
    c = fmc_api.Client(ENTRY, SECRET, transport=lambda *a: next(answers), sleep=waits.append)
    c.token = "t"
    assert c.get(fmc_api.VERSION_PATH) == {"items": []} and waits == [1.0]


@pytest.mark.parametrize("fake, kind", [(FakeFMC(token_status=401), "auth"), (FakeFMC(records_status=403), "permission"),
                                        (FakeFMC(records_status=500), "api")])
def test_fmc_refusals_are_named_by_kind(fake, kind):
    with pytest.raises(fmc_api.FMCError) as e:
        collect(fake)
    assert e.value.kind == kind and SECRET not in str(e.value)


def test_a_missing_password_is_a_key_error_and_nothing_is_sent():
    fake = FakeFMC()
    with pytest.raises(fmc_api.FMCError) as e:
        fmc_api.collect(ENTRY, Creds({}), transport=fake)
    assert e.value.kind == "key" and "NETOPS_SECRET_FMC_RO" in str(e.value) and not fake.requests


def test_host_must_be_https():
    with pytest.raises(fmc_api.FMCError):
        fmc_api.base_url({**ENTRY, "host": "http://fmc.example.net"})
    assert fmc_api.base_url({**ENTRY, "port": 8443}) == "https://fmc.example.net:8443"


def test_a_bare_ipv6_address_is_a_host():
    assert fmc_api.base_url({**ENTRY, "host": "2001:db8::4", "port": 8443}) == "https://[2001:db8::4]:8443"
    assert fmc_api.base_url({**ENTRY, "host": "https://[2001:db8::4]"}) == "https://[2001:db8::4]"


@pytest.mark.parametrize("sent", [b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort", b"not http at all\r\n\r\n"])
def test_an_answer_that_breaks_off_is_an_error_of_that_server_only(sent):
    import socket
    import threading
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            with listener.accept()[0] as s:
                s.recv(4096)
                s.sendall(sent)
        threading.Thread(target=serve, daemon=True).start()
        with pytest.raises(fmc_api.FMCError) as e:
            fmc_api.urllib_transport("GET", f"http://127.0.0.1:{listener.getsockname()[1]}/", {}, None)
    assert e.value.kind == "unreachable"


def test_a_redirect_is_never_followed_and_fails_the_token_request():
    assert fmc_api._NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://evil.example") is None
    with pytest.raises(fmc_api.FMCError) as e:
        collect(FakeFMC(token_status=302))
    assert e.value.kind == "api"


@pytest.mark.parametrize("entry", [{**ENTRY, "port": "abc"}, {**ENTRY, "host": "https://fmc.example.net:abc"},
                                   {**ENTRY, "port": 70000}])
def test_a_bad_host_or_port_is_an_fmc_error_not_a_crash(entry):
    with pytest.raises(fmc_api.FMCError):
        fmc_api.base_url(entry)


def test_the_saved_records_hold_no_fmc_address():
    saved, _ = collect()
    assert "host" not in saved and "fmc.example.net" not in json.dumps(saved)


# ---------- the snapshot layout ----------
def read_fmc(repo, fake=None, creds=None, when=NOW):
    return api_collectors.read_fmc(ENTRY, repo, creds or Creds(), when, transport=fake or FakeFMC(),
                                   sleep=lambda s: None)


def test_records_are_committed_without_the_read_time_and_the_status_says_when(tmp_path):
    st = read_fmc(tmp_path)
    records = tmp_path / "hq" / "hq-fmc" / snapshotfiles.FMC_RECORDS
    assert records == snapshotfiles.fmc_records_path(tmp_path, "hq", "hq-fmc")
    saved = json.loads(records.read_text(encoding="utf-8"))
    assert "collected" not in saved and len(saved["devices"]) == 3 and saved["fmc"] == "hq-fmc"
    status = snapshotfiles.read_json(snapshotfiles.api_state_path(tmp_path, "hq", "hq-fmc", snapshotfiles.FMC_STATUS))
    assert status == st == {"fmc": "hq-fmc", "attempted_at": "2026-11-26T10:00:00+00:00",
                            "read_at": "2026-11-26T10:00:00+00:00", "devices": 3, "error": None}
    # a quiet FMC read again later: the committed file does not change, only the status
    first = records.read_bytes()
    read_fmc(tmp_path, when=NOW + dt.timedelta(days=1))
    assert records.read_bytes() == first


def test_a_failed_read_keeps_the_last_records_and_records_the_error(tmp_path):
    read_fmc(tmp_path)
    records = snapshotfiles.fmc_records_path(tmp_path, "hq", "hq-fmc").read_bytes()
    later = NOW + dt.timedelta(days=1)
    st = read_fmc(tmp_path, FakeFMC(token_status=401), when=later)
    assert st["error"]["kind"] == "auth" and st["read_at"] == "2026-11-26T10:00:00+00:00"
    assert st["attempted_at"] == later.isoformat(timespec="seconds") and st["devices"] == 3
    assert snapshotfiles.fmc_records_path(tmp_path, "hq", "hq-fmc").read_bytes() == records
    st = read_fmc(tmp_path / "other", creds=Creds({}))
    assert st["error"]["kind"] == "key" and st["read_at"] is None
    assert not snapshotfiles.fmc_records_path(tmp_path / "other", "hq", "hq-fmc").exists()
    for p in tmp_path.rglob("*"):
        if p.is_file():
            assert SECRET not in p.read_text(encoding="utf-8") and TOKEN not in p.read_text(encoding="utf-8")


def test_fmc_scope_follows_the_target(tmp_path):
    inv = {"devices": [{"name": "r1", "site": "hq", "device_type": "cisco_ios"}],
           "fmc": [ENTRY, {**ENTRY, "name": "dc-fmc", "site": "dc"}]}
    names = lambda *a: [e["name"] for e in api_collectors.targets(inv, [], *a)[0]]  # noqa: E731
    assert names() == ["hq-fmc", "dc-fmc"] and names("dc") == ["dc-fmc"]
    assert names(None, "r1") == []                       # an inventory device: no FMC
    assert names(None, "hq-ftd-01") == ["hq-fmc", "dc-fmc"]  # may be an FTD: the FMCs are read
