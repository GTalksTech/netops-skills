# Tests for network-snapshot's Check Point collector: the VPN settings of a gateway are read from its
# management server with a read-only session and saved as text in the gateway's own folder. Offline: the
# objects are RECORDED from the lab's R82.10 (fixtures/checkpoint-api), changed in a test where it says so.
import copy
import datetime as dt
import json
import sys
import types
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import api_collectors  # noqa: E402
import checkpoint_api  # noqa: E402
import fmc_api  # noqa: E402
import snapshot  # noqa: E402
import snapshotfiles  # noqa: E402
from api_fakes import CP_ENTRY as ENTRY, CP_SECRET, CP_SID, Creds, FakeCheckPoint, cp_objects  # noqa: E402

NOW = dt.datetime(2026, 12, 28, 10, 0, tzinfo=dt.timezone.utc)
FILE = "management-server-vpn-communities.txt"
GATEWAY = {"name": "cp-r8210", "host": "192.0.2.10", "site": "branch", "device_type": "checkpoint_gaia"}
CREDS = {"cp-ro": CP_SECRET}


def saved_text(objects=None, name="cp-r8210", **fake):
    got = checkpoint_api.collect(ENTRY, Creds(CREDS), transport=FakeCheckPoint(objects, **fake), now=NOW, sleep=lambda s: None)
    return checkpoint_api.text(got, next(g for g in got["gateways"] if g["name"] == name))


def run(repo, fake=None, devices=(GATEWAY,), entry=ENTRY):
    return api_collectors.run([], [], repo, Creds(CREDS), now=NOW, transport=fake or FakeCheckPoint(), sleep=lambda s: None,
                              mgmts=[entry], devices=list(devices))


def named(name, uid, address, kind="simple-gateway", **more):
    g = copy.deepcopy(cp_objects()["gateways"][0])
    return {**g, "uid": uid, "name": name, "type": kind, "ipv4-address": address, "interfaces": [], **more}


# ---------- read-only, and no secret kept ----------
def test_the_session_is_read_only_and_only_show_commands_are_sent():
    fake = FakeCheckPoint()
    checkpoint_api.collect(ENTRY, Creds(CREDS), transport=fake, now=NOW)
    sent = [c for c, _, _ in fake.requests]
    assert sent[0] == "login" and fake.requests[0][1]["read-only"] is True and sent[-1] == "logout"
    assert all(c.startswith("show-") for c in sent[1:-1])
    assert all(CP_SECRET not in json.dumps(ask) for _, ask, _ in fake.requests[1:])


@pytest.mark.parametrize("command", ["publish", "install-policy", "set-vpn-community-meshed", "run-script", "add-host", "discard"])
def test_the_client_refuses_every_command_that_is_not_a_read(command):
    fake = FakeCheckPoint()
    c = checkpoint_api.Client(ENTRY, CP_SECRET, fake)
    with pytest.raises(checkpoint_api.CheckPointError, match="refused"):
        c._call(command, {})
    assert not fake.requests and CP_SECRET not in repr(c)


def test_a_shared_secret_in_an_answer_is_never_written_down():
    objects = cp_objects()
    objects["meshed"][0]["shared-secrets"][0]["shared-secret"] = "Hunter2-psk"
    objects["meshed"][0]["ike-phase-1"]["shared-secret"] = "Hunter2-psk"
    assert "Hunter2" not in saved_text(objects)


@pytest.mark.parametrize("fail, kind", [({"login": (400, "err_login_failed")}, "auth"), ({"login": (403, "")}, "permission"),
                                        ({"show-gateways-and-servers": (500, "generic_error")}, "api")])
def test_a_refusal_is_named_by_kind_without_the_servers_words(fail, kind):
    with pytest.raises(checkpoint_api.CheckPointError) as e:
        saved_text(fail=fail)
    assert e.value.kind == kind and CP_SECRET not in str(e.value)


def test_the_session_is_given_back_when_a_read_fails():
    fake = FakeCheckPoint(fail={"show-vpn-communities-star": (500, "")})
    with pytest.raises(checkpoint_api.CheckPointError):
        checkpoint_api.collect(ENTRY, Creds(CREDS), transport=fake, now=NOW)
    assert fake.requests[-1][0] == "logout" and fake.requests[-1][2]["X-chkp-sid"] == CP_SID


# ---------- what is saved ----------
def test_the_recorded_vpn_is_saved_one_setting_per_line():
    text = saved_text()
    lines = text.splitlines()
    for ln in ('gateway "cp-r8210"', ' version R82.10', ' policy-installed true',
               ' interface eth1 ipv4-address 198.51.100.1 leads-to-internet true', 'vpn community "PQC-fw-01"', ' type meshed',
               ' peer "fw-01" type interoperable-device ipv4-address 198.51.100.2', ' encryption-method "ikev2 only"',
               ' encryption-suite custom', ' ike-phase-1 use-standard-proposal false', ' ike-phase-1 use-multiple-key-exchanges true',
               ' ike-phase-1 additional-key-exchange-1-methods ml-kem-768', ' ike-phase-2 ike-p2-use-pfs true',
               ' ike-phase-2 additional-key-exchange-1-methods ml-kem-768', ' changed-since-policy-install false'):
        assert ln in lines
    assert "additional-key-exchange-2" not in text and 'peer "cp-r8210"' not in text


def test_a_list_that_leaves_the_settings_out_is_read_one_by_one():
    assert saved_text(short_lists=True) == saved_text()


def test_a_change_after_the_last_policy_install_is_said():
    objects = cp_objects()
    objects["meshed"][0]["meta-info"]["last-modify-time"]["posix"] += 10 ** 9
    assert " changed-since-policy-install true" in saved_text(objects)


@pytest.mark.parametrize("where", ["phase", "exception"])
def test_a_change_of_the_key_exchange_object_after_the_last_install_is_said(where):
    objects = cp_objects()
    vpn = objects["meshed"][0]
    vpn["ike-phase-1"]["multiple-key-exchanges"]["meta-info"] = {"last-modify-time": {"posix": 1}}
    assert " changed-since-policy-install false" in saved_text(objects)
    late = {"name": "k", "meta-info": {"last-modify-time": {"posix": 4 * 10 ** 12, "iso-8601": "2096-10-02T09:06+0200"}}}
    if where == "phase":
        vpn["ike-phase-1"]["multiple-key-exchanges"] = late
    else:
        vpn["granular-encryptions"] = [{"external-gateway": {"name": "fw-01"}, "ike-phase-2": {"multiple-key-exchanges": late}}]
    text = saved_text(objects)
    assert " changed-since-policy-install true" in text and " last-changed 2096-10-02T09:06\n" in text


def test_a_star_shows_a_satellite_its_centers_only():
    objects = cp_objects()
    hub, two = named("hub", "u-hub", "203.0.113.50"), named("sat-2", "u-2", "203.0.113.60")
    objects["gateways"] += [hub, two]
    star = {**objects["meshed"].pop(), "uid": "u-star", "name": "Branches", "center-gateways": [{"uid": "u-hub"}],
            "satellite-gateways": [{"uid": "u-2"}, {"uid": objects["gateways"][0]["uid"]}]}
    del star["gateways"]
    objects["star"] = [star]
    sat, center = saved_text(objects), saved_text(objects, "hub")
    assert ' peer "hub" type simple-gateway ipv4-address 203.0.113.50' in sat and '"sat-2"' not in sat and " type star as satellite" in sat
    assert center.count(" peer ") == 2 and " type star as center" in center


def test_an_exception_for_one_peer_keeps_its_own_settings():
    objects = cp_objects()
    objects["meshed"][0]["granular-encryptions"] = [
        {"internal-gateway": {"name": "Any"}, "external-gateway": {"name": "fw-01"}, "encryption-method": "ikev1 for ipv4 and ikev2 for ipv6 only",
         "encryption-suite": "custom", "ike-phase-1": {"use-multiple-key-exchanges": False}}]
    text = saved_text(objects)
    assert ' exception for "fw-01"\n  encryption-method "ikev1 for ipv4 and ikev2 for ipv6 only"\n' in text
    assert "  ike-phase-1 use-multiple-key-exchanges false\n" in text


def test_an_exception_for_an_object_nobody_knows_is_not_one_for_everybody():
    objects = cp_objects()
    objects["meshed"][0]["granular-encryptions"] = [{"internal-gateway": {"name": "Any"}, "external-gateway": "u-gone"}]
    assert ' exception for "u-gone"' in saved_text(objects)


def test_a_list_cut_short_is_an_error_not_a_short_answer():
    class Short(FakeCheckPoint):
        def __call__(self, method, url, headers, context, data=None):
            status, hdrs, body = super().__call__(method, url, headers, context, data)
            if url.endswith("show-gateways-and-servers"):
                body = json.dumps({**json.loads(body), "objects": [], "total": 3}).encode()
            return status, hdrs, body
    with pytest.raises(checkpoint_api.CheckPointError, match="0 of 3"):
        checkpoint_api.collect(ENTRY, Creds(CREDS), transport=Short(), now=NOW, sleep=lambda s: None)


def test_an_older_server_without_a_list_still_answers():
    assert saved_text(fail={"show-interoperable-devices": (404, "generic_err_command_not_found")}).count(' peer "fw-01"') == 1


@pytest.mark.parametrize("fake, line", [
    ({"whole": {"enable-https-inspection": True}}, " https-inspection true"),
    ({"whole": {"enable-https-inspection": False}}, " https-inspection false"),
    ({}, None),                                                                      # the server does not say
    ({"fail": {"show-simple-gateway": (400, "generic_err_command_not_found")}}, None)])
def test_https_inspection_is_read_from_the_inventorys_gateways_only(tmp_path, fake, line):
    objects = cp_objects()
    objects["gateways"].append(named("other-gw", "u-other", "192.0.2.77"))
    server = FakeCheckPoint(objects, **fake)
    run(tmp_path, server)
    saved = (tmp_path / "branch" / "cp-r8210" / FILE).read_text(encoding="utf-8").splitlines()
    assert [x for x in saved if "https-inspection" in x] == ([line] if line else [])
    assert len([c for c, _, _ in server.requests if c == "show-simple-gateway"]) == 1


def test_a_gateway_in_no_community_has_none_in_its_file():
    objects = cp_objects()
    objects["meshed"] = []
    assert "vpn community" not in saved_text(objects)


# ---------- which gateway is which ----------
def test_gateways_match_by_name_address_or_the_inventorys_own_list():
    objects = [named("CP-R8210", "u1", "192.0.2.99"), named("branch", "u2", "192.0.2.20"), named("obj-3", "u3", "192.0.2.30"),
               named("spare", "u4", "192.0.2.40"), named("smc", "u5", "192.0.2.50", kind="CpmiHostCkp")]
    devices = [GATEWAY, {**GATEWAY, "name": "br-fw", "host": "192.0.2.20"}, {**GATEWAY, "name": "third", "host": "fw.example.net"}]
    got, left = checkpoint_api.match({**ENTRY, "gateways": {"obj-3": "third"}}, {"gateways": objects}, devices)
    assert {k: v["name"] for k, v in got.items()} == {"cp-r8210": "CP-R8210", "br-fw": "branch", "third": "obj-3"} and left == ["spare"]


def test_a_cluster_member_gets_the_vpn_of_its_cluster():
    objects = [named("cl", "u1", "192.0.2.1", kind="simple-cluster", **{"cluster-member-names": ["cl-a", "cl-b"]}),
               named("cl-a", "u2", "192.0.2.2", kind="cluster-member"), named("cl-b", "u3", "192.0.2.3", kind="cluster-member")]
    got, left = checkpoint_api.match(ENTRY, {"gateways": objects}, [{**GATEWAY, "name": "cl-a", "host": "192.0.2.2"}])
    assert got["cl-a"]["name"] == "cl" and left == []


# ---------- in a snapshot ----------
def test_the_settings_land_in_the_gateways_folder_and_the_status_outside_git(tmp_path):
    out = run(tmp_path)
    assert (tmp_path / "branch" / "cp-r8210" / FILE).read_text(encoding="utf-8") == saved_text()
    assert out["checkpoint_mgmt"][0]["gateways"] == ["cp-r8210"] and not out["failures"] and not out["stale_files"]
    status = snapshotfiles.read_json(snapshotfiles.api_state_path(tmp_path, "hq", "cp-mgmt", snapshotfiles.CHECKPOINT_STATUS))
    assert status["read_at"] == "2026-12-28T10:00:00+00:00" and status["error"] is None


def test_a_failed_read_keeps_the_old_file_and_calls_it_stale(tmp_path):
    run(tmp_path)
    out = run(tmp_path, FakeCheckPoint(fail={"login": (400, "err_login_failed")}))
    file = tmp_path / "branch" / "cp-r8210" / FILE
    assert file.is_file() and out["stale_files"] == {"cp-r8210": [FILE]} and out["failures"][0]["collector"] == "checkpoint_mgmt"
    assert snapshotfiles.is_current(file)
    (tmp_path / ".snapshot" / "last-report.json").write_text(json.dumps({"api": {"stale_files": out["stale_files"]}}))
    assert not snapshotfiles.is_current(file)


def test_a_run_of_other_devices_keeps_what_was_stale(tmp_path):
    run(tmp_path)
    old = run(tmp_path, FakeCheckPoint(fail={"login": (400, "err_login_failed")}))["stale_files"]
    (tmp_path / ".snapshot" / "last-report.json").write_text(json.dumps({"api": {"stale_files": old}}))
    assert api_collectors.run([], [], tmp_path, Creds(CREDS), now=NOW, devices=[])["stale_files"] == old
    assert run(tmp_path)["stale_files"] == {}


def test_a_gateway_of_another_site_is_not_called_missing_from_the_inventory(tmp_path):
    objects = cp_objects()
    objects["gateways"].append(named("cp-two", "u-2", "203.0.113.9"))
    two = {**GATEWAY, "name": "cp-two", "host": "203.0.113.9", "site": "other"}

    def missing(listed):
        return api_collectors.run([], [], tmp_path, Creds(CREDS), now=NOW, transport=FakeCheckPoint(objects), sleep=lambda s: None,
                                  mgmts=[ENTRY], devices=[GATEWAY], listed=listed)["checkpoint_mgmt"][0]["not_in_inventory"]
    assert missing([GATEWAY, two]) == [] and missing([GATEWAY]) == ["cp-two"]


def test_a_check_point_with_no_management_server_listed_is_named(tmp_path):
    out = api_collectors.run([], [], tmp_path, Creds(CREDS), now=NOW, devices=[GATEWAY])
    assert out["checkpoint_without_vpn_settings"] == ["cp-r8210"]


def test_the_servers_are_read_only_for_a_run_with_a_check_point():
    inventory = {"checkpoint_mgmt": [ENTRY, {"name": "x"}], "devices": [GATEWAY]}
    assert api_collectors.targets(inventory, [{"name": "r1", "device_type": "cisco_ios"}])[2:] == ([], [])
    mgmts, problems = api_collectors.targets(inventory, [GATEWAY])[2:]
    assert [m["name"] for m in mgmts] == ["cp-mgmt"] and "has no host, username" in problems[0]


def test_a_full_snapshot_commits_the_file_and_a_second_one_does_not_retire_it(tmp_path, monkeypatch, capsys):
    class Gaia:
        def __init__(self, **kw):
            pass

        def send_command(self, cmd, read_timeout=60, expect_string=None):
            return f"output of {cmd}\ncp-r8210> "

        def is_alive(self):
            return True

        def disconnect(self):
            pass
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=Gaia))
    monkeypatch.setattr(snapshot.credentials.keyring, "get_password", lambda s, u: None)
    monkeypatch.setenv(snapshot.credentials.env_name("ro"), "ssh-pass")
    monkeypatch.setenv(snapshot.credentials.env_name("cp-ro"), CP_SECRET)
    monkeypatch.setattr(fmc_api, "urllib_transport", FakeCheckPoint())
    (tmp_path / "inventory.yaml").write_text(json.dumps({"devices": [{**GATEWAY, "username": "ro"}], "checkpoint_mgmt": [ENTRY]}))
    args = types.SimpleNamespace(repo=str(tmp_path), inventory=None, site=None, device=None, workers=1, health=False, no_state=True)
    for _ in range(2):
        snapshot.run(args)
        rep = json.loads(capsys.readouterr().out)
        assert rep["api"]["checkpoint_mgmt"][0]["ok"] and not rep["api_failures"] and not rep["retired_files"]
    tracked = snapshot.git(tmp_path, "ls-files").split()
    assert f"branch/cp-r8210/{FILE}" in tracked and CP_SECRET not in (tmp_path / "branch" / "cp-r8210" / FILE).read_text()
