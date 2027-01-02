"""network-setup's login test: which devices were logged in to, with which commands, what the report
says about each, and that a wrong password can't lock an account. Runs the real script; Netmiko is a
fake network that answers by address, the OS credential store is a dict.
Run: python -m pytest (repo root)."""
import json
import os
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import access  # noqa: E402
import check  # noqa: E402
import credentials  # noqa: E402
import snapshotrepo  # noqa: E402

SECRET = "s3cr3t-Pa55"
AUTH, TIMEOUT = "NetmikoAuthenticationException", "NetmikoTimeoutException"


def error(name, text):
    return type(name, (Exception,), {})(text)


class Network:
    """answers: {address: an exception to raise, or a function called at login}. Any other address
    lets everyone in."""

    def __init__(self):
        self.answers, self.level = {}, "Current privilege level is 5\n"
        self.tried, self.sent, self.closed, self.params = [], [], [], []
        self.lock = threading.Lock()

    def connect(self, **kw):
        with self.lock:
            self.tried.append(kw["host"])
            self.params.append(kw)
        answer = self.answers.get(kw["host"])
        if isinstance(answer, Exception):
            time.sleep(0.01)  # leave the other workers time to start one too many
            raise answer
        if answer:
            answer()
        return Conn(self, kw["host"])


class Conn:
    def __init__(self, net, host):
        self.net, self.host = net, host

    def send_command(self, cmd, read_timeout=60):
        self.net.sent.append((self.host, cmd))
        if isinstance(self.net.level, Exception):
            raise self.net.level
        return self.net.level

    def disconnect(self):
        self.net.closed.append(self.host)


@pytest.fixture
def net(monkeypatch):
    n = Network()
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=n.connect))
    return n


@pytest.fixture
def store(monkeypatch):
    saved = {("netops-skills", "ro"): SECRET}
    monkeypatch.setattr(credentials.keyring, "get_password", lambda s, u: saved.get((s, u)))
    for k in list(os.environ):
        if k.startswith("NETOPS_SECRET_"):
            monkeypatch.delenv(k)
    return saved


@pytest.fixture
def repo(tmp_path, store):
    folder = tmp_path / "snapshots"
    snapshotrepo.set_repo(folder)
    return folder


def inventory(repo, *devices):
    """Each device: a number (r<n> at 10.0.0.<n>), or a dict of what differs from that."""
    listed = []
    for d in devices:
        d = d if isinstance(d, dict) else {"n": d}
        n = d.pop("n")
        listed.append({"name": f"r{n}", "host": f"10.0.0.{n}", "site": "hq", **d})
    (repo / "inventory.yaml").write_text(json.dumps(
        {"defaults": {"username": "ro", "device_type": "cisco_ios"}, "devices": listed}), encoding="utf-8")


def run(repo, capsys, *argv):
    access.main(list(argv))
    text = capsys.readouterr()
    assert SECRET not in text.out + text.err
    for f in repo.rglob("*"):
        assert not f.is_file() or SECRET not in f.read_text(encoding="utf-8")
    rep = json.loads(text.out)
    return rep, {d["name"]: d for d in rep["devices"]}


def test_every_device_is_tried_once_and_each_failure_has_its_reason(net, store, repo, capsys):
    inventory(repo, 1, 2, 3, {"n": 4, "device_type": "madeup_os"}, {"n": 5, "credential": "other"}, 6,
              {"n": 7, "host": None})
    net.answers = {"10.0.0.2": error(AUTH, "Authentication to device failed.\n\nCommon causes..."),
                   "10.0.0.3": error(TIMEOUT, "TCP connection to device failed.\n\nCommon causes..."),
                   "10.0.0.6": error(TIMEOUT, "\nA paramiko SSHException occurred during connection creation:\n\n"
                                              "Incompatible ssh peer (no acceptable kex algorithm)\n")}
    rep, dev = run(repo, capsys)
    assert {n: d["status"] for n, d in dev.items()} == {
        "r1": "ok", "r2": "login_refused", "r3": "timed_out", "r4": "unknown_platform", "r5": "no_password",
        "r6": "failed", "r7": "failed"}
    assert rep["ready"] is True and rep["stopped"] == []
    assert rep["counts"] == {"ok": 1, "login_refused": 1, "timed_out": 1, "unknown_platform": 1,
                             "no_password": 1, "failed": 2}
    assert "10.0.0.2 refused" in dev["r2"]["reason"] and "TCP connection" in dev["r3"]["reason"]
    assert "madeup_os" in dev["r4"]["reason"] and "'other'" in dev["r5"]["reason"]
    assert "no acceptable kex" in dev["r6"]["reason"] and "no host" in dev["r7"]["reason"]
    assert sorted(net.tried) == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.6"]


def test_only_the_privilege_question_is_asked_and_the_connection_is_closed(net, repo, capsys):
    inventory(repo, 1, {"n": 2, "device_type": "arista_eos"})
    _, dev = run(repo, capsys)
    assert net.sent == [("10.0.0.1", "show privilege")]
    assert (dev["r1"]["privilege"], dev["r2"]["privilege"]) == (5, None)
    assert sorted(net.closed) == ["10.0.0.1", "10.0.0.2"]
    assert all(p["conn_timeout"] <= 15 and p["timeout"] <= 15 for p in net.params)


def test_a_login_counts_even_when_the_level_cannot_be_read(net, repo, capsys):
    inventory(repo, 1)
    for net.level in ("% Invalid input detected at '^' marker.", error("ReadTimeout", "slow")):
        rep, dev = run(repo, capsys)
        assert rep["ready"] is True and dev["r1"]["privilege"] is None
    assert net.closed == ["10.0.0.1"] * 2


@pytest.mark.parametrize("workers", ["1", "8", "40"])
def test_a_wrong_password_reaches_three_of_forty_devices(net, repo, capsys, workers):
    inventory(repo, *range(1, 41))
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 41)}
    rep, dev = run(repo, capsys, "--workers", workers)
    assert len(net.tried) == 3
    assert rep["counts"] == {"login_refused": 3, "not_tried": 37} and rep["ready"] is False
    (stop,) = rep["stopped"]
    assert stop["credential"] == "ro" and "refused" in stop["why"]
    assert (len(stop["refused_by"]), len(stop["not_tried"])) == (3, 37)
    assert all("refused" in d["reason"] for d in dev.values())


def test_one_refusal_among_successes_stops_nothing(net, repo, capsys):
    inventory(repo, *range(1, 21))
    net.answers = {"10.0.0.1": error(AUTH, "no")}
    rep, _ = run(repo, capsys)
    assert rep["counts"] == {"ok": 19, "login_refused": 1} and rep["stopped"] == []


def test_refusals_after_a_success_stop_nothing(net, repo, capsys):
    inventory(repo, *range(1, 11))
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(2, 11)}
    rep, _ = run(repo, capsys, "--workers", "1")
    assert rep["counts"] == {"ok": 1, "login_refused": 9} and rep["stopped"] == []


def test_timeouts_are_not_refusals(net, repo, capsys):
    inventory(repo, *range(1, 11))
    net.answers = {f"10.0.0.{n}": error(TIMEOUT, "TCP connection to device failed.") for n in range(1, 10)}
    rep, _ = run(repo, capsys)
    assert rep["counts"] == {"timed_out": 9, "ok": 1} and len(net.tried) == 10


def test_all_workers_run_once_the_password_has_worked(net, repo, capsys):
    inventory(repo, *range(1, 10))
    together = threading.Barrier(8, timeout=10)  # breaks unless 8 logins are under way at once
    net.answers = {f"10.0.0.{n}": together.wait for n in range(2, 10)}
    rep, _ = run(repo, capsys, "--workers", "8")
    assert rep["counts"] == {"ok": 9}


def test_before_that_at_most_three_logins_are_under_way(net, repo, capsys):
    inventory(repo, *range(1, 11))
    under_way, most = [], []

    def slow():
        under_way.append(1)
        most.append(len(under_way))
        time.sleep(0.05)
        under_way.pop()
        raise error(TIMEOUT, "TCP connection to device failed.")

    net.answers = {f"10.0.0.{n}": slow for n in range(1, 11)}
    run(repo, capsys, "--workers", "10")
    assert len(net.tried) == 10 and max(most) <= 3


def test_a_refused_account_does_not_stop_another_one(net, store, repo, capsys):
    store[("netops-skills", "fw")] = SECRET
    inventory(repo, *range(1, 11), *({"n": n, "username": "fw"} for n in range(11, 21)))
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 11)}
    rep, _ = run(repo, capsys)
    assert rep["counts"] == {"login_refused": 3, "not_tried": 7, "ok": 10}
    assert [s["credential"] for s in rep["stopped"]] == ["ro"] and rep["ready"] is True


def test_a_fortigate_the_guard_refuses_says_why(net, repo, monkeypatch, capsys):
    class FortinetSSH:  # the guard is the real one; only the driver under it is fake
        prompt_pattern = "#"

        def __init__(self, **kw):
            net.tried.append(kw["host"])
            self.session_preparation()

        def _test_channel_read(self, pattern=""):
            return "fw #"

        def set_base_prompt(self):
            pass

        def _send_command_str(self, cmd, expect_string=None):
            net.sent.append(cmd)
            return "output : more\n" if cmd == "get system console" else "Version: FortiGate\n"

    for name in ("netmiko.fortinet", "netmiko.fortinet.fortinet_ssh"):
        monkeypatch.setitem(sys.modules, name, types.SimpleNamespace(FortinetSSH=FortinetSSH))
    inventory(repo, {"n": 1, "device_type": "fortinet"})
    _, dev = run(repo, capsys)
    assert dev["r1"]["status"] == "failed" and "set output standard" in dev["r1"]["reason"]
    assert net.sent == ["get system status", "get system console"]


def test_a_password_in_an_error_text_is_not_shown(net, repo, capsys):
    inventory(repo, 1)
    net.answers = {"10.0.0.1": error("OddError", f"could not use {SECRET}")}
    _, dev = run(repo, capsys)  # run() looks for the password everywhere
    assert (dev["r1"]["status"], dev["r1"]["reason"]) == ("failed", "OddError")


def test_failed_tries_only_the_devices_that_did_not_work(net, repo, capsys):
    inventory(repo, 1, 2, 3)
    net.answers = {"10.0.0.2": error(TIMEOUT, "TCP connection to device failed.")}
    run(repo, capsys, "--device", "r1", "--device", "r2")
    net.tried.clear()
    net.answers = {}
    rep, _ = run(repo, capsys, "--failed")
    assert sorted(net.tried) == ["10.0.0.2", "10.0.0.3"]  # r3 was never tried
    net.tried.clear()
    rep, _ = run(repo, capsys, "--failed")
    assert net.tried == [] and rep["devices"] == [] and rep["ready"] is True


@pytest.mark.parametrize("change", [{"host": "10.0.0.9"}, {"credential": "new"}, {"username": "new"}])
def test_a_changed_address_or_account_is_tried_again(net, store, repo, capsys, change):
    store[("netops-skills", "new")] = SECRET
    inventory(repo, 1, 2)
    run(repo, capsys)
    net.tried.clear()
    inventory(repo, {"n": 1, **change}, 2)
    run(repo, capsys, "--failed")
    assert net.tried == [change.get("host", "10.0.0.1")]


def test_the_check_is_ready_after_one_login_and_the_results_stay_out_of_git(net, repo, monkeypatch, capsys):
    inventory(repo, 1, 2)
    net.answers = {"10.0.0.2": error(TIMEOUT, "TCP connection to device failed.")}
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    run(repo, capsys)
    monkeypatch.delitem(sys.modules, "netmiko")  # the check looks for the real package
    check.main([])
    login = {i["id"]: i for i in json.loads(capsys.readouterr().out)["items"]}["login"]
    assert login["status"] == "ready" and [f["device"] for f in login["failed"]] == ["r2"]
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "-uall"], capture_output=True, text=True)
    assert status.stdout.split() == ["??", "inventory.yaml"]


@pytest.mark.parametrize("argv, code", [([], "no_inventory"), (["--device", "nope"], "unknown_device"),
                                        (["--network", "nope"], "unknown_network")])
def test_a_run_that_cannot_start_says_why_and_logs_in_nowhere(net, repo, capsys, argv, code):
    if argv:
        inventory(repo, 1)
    with pytest.raises(SystemExit) as stop:
        access.main(argv)
    text = capsys.readouterr()
    assert stop.value.code == 3 and text.out == "" and net.tried == []
    assert json.loads(text.err.splitlines()[-1])["error"] == code


# --- --commands, the admin notice, the unread level ---

CONFIG = "hostname r1\ninterface Et0/0\ninterface Et0/1\nip routing\nline vty 0 4\nend\n"
REFUSED = "% Invalid input detected at '^' marker.\n"


@pytest.fixture
def shell(net, monkeypatch):
    """Devices that answer every command; `says` overrides: {command: output or an exception}."""
    says = {"show privilege": "Current privilege level is 5\n", "show version": "r1 uptime is 2 weeks\n",
            "show running-config view full": CONFIG, "show running-config": CONFIG,
            "show vrf detail": "VRF BLUE (VRF Id = 2)\n"}

    def send_command(self, cmd, read_timeout=60):
        net.sent.append((self.host, cmd))
        out = says.get(cmd, "DEVICE-OUTPUT\n")
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(Conn, "send_command", send_command)
    monkeypatch.setattr(Conn, "is_alive", lambda self: True, raising=False)
    return says


def commands(repo, capsys, *argv):
    rep, _ = run(repo, capsys, "--commands", *argv)
    return rep, {c["platform"]: c for c in rep["commands"]}


def test_commands_run_on_one_working_device_per_platform_and_refused_ones_are_listed(net, shell, repo, capsys):
    inventory(repo, 1, 2, 3, {"n": 4, "device_type": "arista_eos"}, {"n": 5, "device_type": "cisco_nxos"})
    net.answers = {"10.0.0.1": error(AUTH, "no"), "10.0.0.5": error(TIMEOUT, "TCP connection to device failed.")}
    shell.update({"show startup-config": REFUSED, "show ip arp vrf BLUE": REFUSED})
    rep, by = commands(repo, capsys)
    assert by["cisco_ios"]["device"] == "r2" and by["arista_eos"]["device"] == "r4"
    assert by["cisco_ios"]["refused"] == ["show startup-config", "show ip arp vrf BLUE"]
    assert "not permitted" in by["cisco_ios"]["note"] and "not supported" in by["cisco_ios"]["note"]
    assert by["cisco_ios"]["config_read"] is True and by["cisco_ios"]["ran"] > 20
    assert by["arista_eos"]["refused"] == []
    assert by["cisco_nxos"]["device"] is None and "not tried" in by["cisco_nxos"]["note"]
    assert rep["ready"] is True
    # one more login on the chosen devices only, never on one that refused or timed out
    assert sorted(net.tried) == ["10.0.0.1", "10.0.0.2", "10.0.0.2", "10.0.0.3", "10.0.0.3", "10.0.0.4", "10.0.0.4", "10.0.0.5"]
    assert sorted(net.closed) == ["10.0.0.2", "10.0.0.2", "10.0.0.3", "10.0.0.3", "10.0.0.4", "10.0.0.4"]
    # the other device is asked the config command as well as what the first one refused
    assert [c for h, c in net.sent if h == "10.0.0.3"] == ["show privilege", "show startup-config", "show ip arp vrf BLUE", "show running-config view full"]
    assert by["cisco_ios"]["tried_on"] == ["r2", "r3"]
    assert all(c.startswith("show ") for _, c in net.sent)
    assert "show ip arp" in [c for _, c in net.sent]                      # device state is part of a default run
    assert not {"show logging", "show ntp status"} & {c for _, c in net.sent}  # health commands are not


def test_a_command_another_device_takes_is_not_reported_as_refused(net, shell, repo, capsys, monkeypatch):
    inventory(repo, *range(1, 9))
    send = Conn.send_command

    def router_or_switch(self, cmd, read_timeout=60):
        out = send(self, cmd, read_timeout)
        switch = self.host == "10.0.0.8"
        return REFUSED if cmd == "show logging onboard" or (cmd == "show vlan brief" and not switch) else out

    monkeypatch.setattr(Conn, "send_command", router_or_switch)
    rep, by = commands(repo, capsys)
    assert by["cisco_ios"]["device"] == "r1" and by["cisco_ios"]["refused"] == [] and by["cisco_ios"]["note"] is None
    assert by["cisco_ios"]["tried_on"] == ["r1", "r4", "r5", "r6", "r7", "r8"]
    assert [c for h, c in net.sent if h == "10.0.0.8"] == ["show privilege", "show vlan brief", "show running-config view full"]


def test_command_output_is_neither_printed_nor_saved(net, shell, repo, capsys):
    inventory(repo, 1)
    shell["show ip route vrf *"] = error("ReadTimeout", "Pattern not detected in DEVICE-OUTPUT")
    rep, by = commands(repo, capsys)
    assert by["cisco_ios"]["no_answer"] == ["show ip route vrf *"] and by["cisco_ios"]["refused"] == []
    assert "DEVICE-OUTPUT" not in json.dumps(rep) and "hostname" not in json.dumps(rep)
    files = [f for f in repo.rglob("*") if f.is_file()]
    assert sorted(f.name for f in files) == [".gitignore", "access.json", "inventory.yaml"]
    assert not any("DEVICE-OUTPUT" in f.read_text(encoding="utf-8") for f in files)


@pytest.mark.parametrize("config", [REFUSED, "", "Building configuration...\n!\nend\n"])
def test_a_config_the_account_cannot_read_is_reported_and_setup_is_still_ready(net, shell, repo, capsys, config):
    inventory(repo, 1)
    shell["show running-config view full"] = config
    rep, by = commands(repo, capsys)
    assert by["cisco_ios"]["config_read"] is False and "nearly empty" in by["cisco_ios"]["note"]
    assert rep["ready"] is True


def test_a_second_login_that_fails_is_a_note_and_the_first_still_counts(net, shell, repo, capsys):
    inventory(repo, 1)

    def once():
        if net.tried.count("10.0.0.1") > 1:
            raise error("OddError", f"lost {SECRET}")

    net.answers = {"10.0.0.1": once}
    rep, by = commands(repo, capsys)
    assert rep["ready"] is True and rep["counts"] == {"ok": 1}
    assert "could not be tried: OddError" in by["cisco_ios"]["note"] and by["cisco_ios"]["ran"] == 0


def test_an_admin_account_gets_the_notice_and_setup_continues(net, repo, capsys):
    inventory(repo, 1)
    net.level = "Current privilege level is 15\n"
    rep, _ = run(repo, capsys)
    assert rep["ready"] is True
    for part in ("admin account", "Setup continues", "the device itself blocks changes", "only protection",
                 "network-push is the only skill that changes a device", "shows every command before"):
        assert part in rep["notice"]
    net.level = "Current privilege level is 5\n"
    assert run(repo, capsys)[0]["notice"] is None


def test_an_unread_level_is_said_once_per_platform(net, repo, capsys):
    inventory(repo, 1, {"n": 2, "device_type": "arista_eos"}, {"n": 3, "device_type": "arista_eos"})
    rep, _ = run(repo, capsys)
    (line,) = rep["level_unknown"]
    assert line["platform"] == "arista_eos" and "can't say whether it is read-only" in line["note"]
    assert "commands" not in rep
    net.level = REFUSED
    rep, _ = run(repo, capsys, "--device", "r1")
    assert [u["platform"] for u in rep["level_unknown"]] == ["cisco_ios"] and "r1" in rep["level_unknown"][0]["note"]


# --- the lockout gate counts per username, in every login a run makes ---

@pytest.mark.parametrize("names", [["ro"], ["a", "b", "c", "d"]], ids=["one works elsewhere", "four names"])
def test_a_username_is_stopped_whatever_its_password_is_stored_under(net, store, repo, capsys, names):
    store.update({("netops-skills", n): SECRET for n in names})
    inventory(repo, 1, *({"n": n, "username": "admin", "credential": names[n % len(names)]} for n in range(2, 14)))
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(2, 14)}
    rep, _ = run(repo, capsys)
    assert len(net.tried) == 1 + 3 and rep["counts"] == {"ok": 1, "login_refused": 3, "not_tried": 9}
    (stop,) = rep["stopped"]
    assert stop["username"] == "admin" and set(stop["credential"].split(", ")) <= set(names)
    assert rep["ready"] is True


def platforms(repo, *more):
    """One device on each of seven platforms, plus `more`."""
    inventory(repo, *({"n": n, "device_type": t} for n, t in enumerate(
        ["cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos", "aruba_aoscx", "dell_os10", "huawei_vrp"], 1)), *more)


def test_a_password_changed_since_the_last_run_cannot_lock_the_account_in_the_command_check(net, shell, repo, capsys):
    platforms(repo)
    assert run(repo, capsys)[0]["counts"] == {"ok": 7}
    net.tried.clear()
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 8)}
    rep, by = commands(repo, capsys, "--failed")
    assert len(net.tried) == 3 and rep["ready"] is False
    (stop,) = rep["stopped"]
    assert (len(stop["refused_by"]), len(stop["not_tried"])) == (3, 4)
    assert all("could not be tried" in c["note"] and c["tried_on"] == [] for c in by.values())
    assert check.report(repo=str(repo))["next"] == "login"      # and the check agrees


def test_one_refusal_of_a_password_that_works_nowhere_now_is_enough_to_not_be_ready(net, shell, repo, capsys):
    inventory(repo, 1, 2, 3)
    run(repo, capsys)
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 4)}
    assert commands(repo, capsys, "--failed")[0]["ready"] is False
    net.answers = {}
    net.tried.clear()
    assert commands(repo, capsys, "--failed")[0]["ready"] is True   # put right: all three are tried again
    assert set(net.tried) == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}


def test_the_command_check_starts_no_login_with_an_account_that_was_just_stopped(net, shell, repo, capsys):
    platforms(repo)
    run(repo, capsys)
    platforms(repo, *range(10, 16))
    net.tried.clear()
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 20)}
    rep, _ = commands(repo, capsys, "--failed")
    assert len(net.tried) == 3 and len(rep["stopped"]) == 1


def test_refusals_before_the_command_check_count_in_it(net, shell, repo, capsys):
    platforms(repo)
    run(repo, capsys)
    platforms(repo, 10, 11)
    net.tried.clear()
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 20)}
    commands(repo, capsys, "--failed")
    assert len(net.tried) == 3


def test_a_command_only_some_devices_refuse_is_listed_apart(net, shell, repo, capsys, monkeypatch):
    inventory(repo, 1, 2)
    send = Conn.send_command
    monkeypatch.setattr(Conn, "send_command", lambda self, cmd, read_timeout=60: REFUSED if (
        self.host, cmd) == ("10.0.0.1", "show startup-config") else send(self, cmd, read_timeout))
    _, by = commands(repo, capsys)
    assert by["cisco_ios"]["refused"] == [] and by["cisco_ios"]["refused_by_some"] == ["show startup-config"]


def test_a_narrower_later_account_is_named_even_when_it_shares_the_first_devices_credential(
        net, shell, repo, capsys, monkeypatch, store):
    # r1 takes the commands; r2 is the same platform and credential and refuses the config.
    # Grouping by platform and credential would never ask r2. r4 is a different credential.
    store[("netops-skills", "monitor")] = SECRET
    inventory(repo,
              {"n": 1, "device_type": "cisco_nxos"},
              {"n": 2, "device_type": "cisco_nxos"},
              {"n": 3, "device_type": "checkpoint_gaia"},
              {"n": 4, "device_type": "checkpoint_gaia", "username": "mon", "credential": "monitor"},
              {"n": 5, "device_type": "cisco_nxos"},
              {"n": 6, "device_type": "cisco_nxos"},
              {"n": 7, "device_type": "cisco_nxos"})
    shell["show configuration"] = CONFIG
    send = Conn.send_command

    def narrower(self, cmd, read_timeout=60, **kw):
        out = send(self, cmd, read_timeout)
        if self.host == "10.0.0.2" and cmd in ("show running-config", "show version", "show inventory"):
            return "% Permission denied for the role\n"
        if self.host == "10.0.0.4" and cmd == "show configuration":
            return "CLINFR0699 not allowed for this role\n"
        if self.host == "10.0.0.6" and cmd == "show running-config":
            return "\n"
        if self.host == "10.0.0.7" and cmd == "show running-config":
            raise error("ReadTimeout", "Pattern not detected")
        return out

    monkeypatch.setattr(Conn, "send_command", narrower)
    _, by = commands(repo, capsys)
    nx, cp = by["cisco_nxos"], by["checkpoint_gaia"]
    assert nx["device"] == "r1" and nx["config_read"] is True
    assert "show running-config" not in nx["refused"] and "show version" not in nx["refused"]
    assert "show running-config" not in nx["refused_by_some"]
    assert nx["config_denied"] == ["r2", "r6"] and [d["device"] for d in nx["config_not_checked"]] == ["r7"]
    assert cp["device"] == "r3" and cp["config_read"] is True and cp["config_denied"] == ["r4"]
    assert "show running-config" in [c for h, c in net.sent if h == "10.0.0.2"]
    assert "show running-config" in [c for h, c in net.sent if h == "10.0.0.5"]
    assert "show configuration" in [c for h, c in net.sent if h == "10.0.0.4"]


def test_a_password_changed_since_the_last_run_cannot_lock_the_account_in_the_config_check(net, shell, repo, capsys):
    """The config check logs in to every device, so it has to count the refusals of the round before it."""
    inventory(repo, *[{"n": n, "device_type": t} for n, t in enumerate(
        [t for t in ("cisco_ios", "arista_eos", "cisco_nxos", "aruba_aoscx") for _ in range(5)], 1)])
    run(repo, capsys)
    net.tried.clear()
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(1, 21)}
    rep, _ = commands(repo, capsys, "--failed")
    assert len(net.tried) == 3
    assert [s["username"] for s in rep["stopped"]] == ["ro"] and rep["ready"] is False


def test_a_second_account_refused_on_several_platforms_is_stopped_once(net, shell, store, repo, capsys):
    store[("netops-skills", "mon")] = SECRET
    types_ = ("cisco_ios", "arista_eos", "cisco_nxos")
    inventory(repo, *[{"n": 1 + i, "device_type": t} for i, t in enumerate(types_)],
              *[{"n": 10 + i, "device_type": t, "username": "mon", "credential": "mon"}
                for i, t in enumerate(types_ * 3)])
    run(repo, capsys)
    net.tried.clear()
    net.answers = {f"10.0.0.{n}": error(AUTH, "no") for n in range(10, 19)}
    rep, by = commands(repo, capsys, "--failed")
    assert len([h for h in net.tried if int(h.split(".")[-1]) >= 10]) == 3
    assert [s["username"] for s in rep["stopped"]] == ["mon"]
    assert sum(len(c["config_not_checked"]) for c in by.values()) == 9
    assert rep["ready"] is True


def test_a_device_whose_config_could_not_be_checked_is_named(net, shell, repo, capsys, monkeypatch):
    inventory(repo, 1, 2, 3)
    send = Conn.send_command
    waited = {}

    def slow(self, cmd, read_timeout=60):
        waited[self.host, cmd] = read_timeout
        if self.host == "10.0.0.2" and cmd.startswith("show running-config"):
            raise error("ReadTimeout", "DEVICE-OUTPUT Pattern not detected")
        return send(self, cmd, read_timeout)

    monkeypatch.setattr(Conn, "send_command", slow)
    _, by = commands(repo, capsys)
    assert by["cisco_ios"]["config_denied"] == []
    assert [d["device"] for d in by["cisco_ios"]["config_not_checked"]] == ["r2"]
    assert "DEVICE-OUTPUT" not in str(by)
    # a long config gets as long as a snapshot gives it
    assert waited["10.0.0.3", "show running-config view full"] == 90


def test_another_accounts_rights_do_not_clear_what_the_first_account_was_refused(net, shell, store, repo, capsys, monkeypatch):
    store[("netops-skills", "full")] = SECRET
    inventory(repo, 1, {"n": 2, "username": "full", "credential": "full"})
    send, config = Conn.send_command, "show running-config view full"
    monkeypatch.setattr(Conn, "send_command", lambda self, cmd, read_timeout=60: REFUSED if (self.host, cmd) == (
        "10.0.0.1", config) else send(self, cmd, read_timeout))
    _, by = commands(repo, capsys)
    row = by["cisco_ios"]
    assert row["refused"] == [config] and row["config_read"] is False and row["tried_on"] == ["r1"]
    assert row["config_denied"] == [] and row["config_not_checked"] == []
