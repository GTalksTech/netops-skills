"""The bench's Management API setup, judged by the calls the server gets. A made-up server stands in at
the HTTP boundary (Api.send). Offline. Run: py -m pytest (repo root)."""
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("checkpoint_setup_api", Path(__file__).parents[1] / "setup_api.py")
setup_api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup_api)


class Server:
    def __init__(self):
        self.calls, self.admins, self.refuse = [], {}, None
        self.tasks = {}             # command -> how its task ends, when not "succeeded"
        self.stored = {("netops-bench", "checkpoint-mgmt-admin"): "Mgmt-Pw-1"}
        self.drops = 0

    def send(self, api, command, body):
        self.calls.append((command, body))
        if command == self.refuse:
            return 400, {"message": "Validation failed", "errors": [{"message": "locked by another session"}]}
        if command == "login":
            return (200, {"sid": "s"}) if body["password"] == "Mgmt-Pw-1" else (400, {"message": "Authentication failed"})
        if command == "show-administrator":
            found = body["name"] in self.admins
            return (200, {}) if found else (404, {"code": "generic_err_object_not_found", "message": "not found"})
        if command == "add-administrator":
            self.admins[body["name"]] = body
        if command == "show-task":
            if self.drops:
                self.drops -= 1
                raise ConnectionResetError("dropped")
            return 200, {"tasks": [{"status": self.tasks.get(body["task-id"], "succeeded")}]}
        return 200, {"task-id": command}


@pytest.fixture
def server(monkeypatch):
    s = Server()
    monkeypatch.setattr(setup_api.Api, "send", lambda api, command, body: s.send(api, command, body))
    monkeypatch.setattr(setup_api.keyring, "get_password", lambda service, name: s.stored.get((service, name)))
    monkeypatch.setattr(setup_api.keyring, "set_password", lambda service, name, v: s.stored.update({(service, name): v}))
    monkeypatch.setattr(setup_api.time, "sleep", lambda seconds: None)
    return s


def test_it_installs_the_policy_and_makes_an_admin_that_can_only_read(server, capsys):
    server.drops = 2            # the real server drops connections while it publishes an admin
    assert setup_api.main([]) == 0
    order = [c for c, _ in server.calls]
    assert order.index("set-access-rule") < order.index("publish") < order.index("install-policy")
    admin = server.admins["netops-api-ro"]
    assert admin["permissions-profile"] == "Read Only All" and admin["must-change-password"] is False
    password = server.stored[("netops-skills", "checkpoint-api-ro")]
    out = capsys.readouterr().out
    assert admin["password"] == password and password not in out and "Mgmt-Pw-1" not in out


def test_an_admin_that_is_there_keeps_its_password(server, capsys):
    setup_api.main([])
    server.calls.clear()
    assert setup_api.main([]) == 0
    assert "add-administrator" not in [c for c, _ in server.calls] and "already there" in capsys.readouterr().out


def test_an_admin_whose_password_is_not_stored_is_reported_and_no_password_is_made_up(server):
    server.admins["netops-api-ro"] = {}
    with pytest.raises(SystemExit, match="already there, but its password is not stored"):
        setup_api.main([])
    assert ("netops-skills", "checkpoint-api-ro") not in server.stored


@pytest.mark.parametrize("command", ["publish", "install-policy"])
def test_a_task_that_fails_on_the_server_is_a_failure(server, command):
    server.tasks[command] = "failed"
    with pytest.raises(SystemExit, match=f"{command}: failed"):
        setup_api.main([])


def test_a_refused_call_stops_with_the_servers_reason(server):
    server.refuse = "set-simple-gateway"
    with pytest.raises(SystemExit, match="set-simple-gateway: 400 Validation failed / locked by another session"):
        setup_api.main([])
    assert "install-policy" not in [c for c, _ in server.calls]


def test_a_public_address_is_refused_before_a_password_is_sent(server):
    with pytest.raises(SystemExit):
        setup_api.main(["--host", "8.8.8.8"])
    assert not server.calls
