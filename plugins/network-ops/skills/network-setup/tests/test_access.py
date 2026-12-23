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


def test_a_refused_password_does_not_stop_another_one(net, store, repo, capsys):
    store[("netops-skills", "fw")] = SECRET
    inventory(repo, *range(1, 11), *({"n": n, "credential": "fw"} for n in range(11, 21)))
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
