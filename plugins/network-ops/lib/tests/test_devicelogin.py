"""The shared read-only login (lib/devicelogin), used without network-snapshot. Offline: Netmiko is
replaced by a fake. Run: python -m pytest (repo root)."""
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import devicelogin  # noqa: E402

DEV = {"name": "r1", "host": "10.0.0.1", "username": "ro"}


def test_a_skill_can_log_in_with_only_the_library(monkeypatch):
    seen = {}

    def handler(**kw):
        seen.update(kw)
        return "connection"

    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=handler))
    prof = devicelogin.load_profile("cisco_ios")
    assert devicelogin.connect(prof, devicelogin.conn_params(DEV, prof, "pw")) == "connection"
    assert (seen["device_type"], seen["host"], seen["username"], seen["password"]) == (
        "cisco_ios", "10.0.0.1", "ro", "pw")


def test_a_fortigate_always_goes_through_the_guard(monkeypatch):
    def never(**kw):
        raise AssertionError("a FortiGate was opened without the guard")

    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=never))
    monkeypatch.setattr(devicelogin.fortigate_guard, "connect", lambda **kw: ("guarded", kw["host"]))
    prof = devicelogin.load_profile("fortinet")
    assert devicelogin.connect(prof, devicelogin.conn_params(DEV, prof, "pw")) == ("guarded", "10.0.0.1")


def test_a_profile_with_a_command_that_is_not_a_read_is_refused(tmp_path):
    (tmp_path / "bad.yaml").write_text(
        "netmiko_device_type: cisco_ios\nuptime: {cmd: show version, regex: 'x'}\n"
        "commands:\n  - cmd: show version\n  - cmd: reload\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not read-only"):
        devicelogin.load_profile("bad", tmp_path)
    with pytest.raises(ValueError, match="no profile for device_type 'nope'"):
        devicelogin.load_profile("nope", tmp_path)


def test_a_refused_command_is_recognized():
    prof = devicelogin.load_profile("cisco_ios")
    assert devicelogin.is_unsupported("show foo\n     ^\n% Invalid input detected at '^' marker.", prof)
    assert not devicelogin.is_unsupported("Cisco IOS XE Software, Version 17.16", prof)
