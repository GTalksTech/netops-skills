# ============================================================
# Package:      devicelogin
# Purpose:      The one way a read-only network-ops skill logs in to a device: the platform
#               profile for its device_type, refused unless every command in it is a plain read,
#               and the SSH connection, which for a FortiGate goes through a guard that refuses the
#               device rather than let the SSH library write console config.
# Usage:        import devicelogin
#               prof = devicelogin.load_profile("cisco_ios")       # ValueError: none, or not read-only
#               conn = devicelogin.connect(prof, devicelogin.conn_params(dev, prof, password))
#               out = devicelogin.send_read(conn, prof, check_command("show version"), 60)
#               devicelogin.is_unsupported(out, prof)              # the device refused the command
# Author:       G Talks Tech
# Notes:        See lib/README.md. The caller runs snapshotfiles.check_command on each command
#               right before sending it, and disconnects when done. The profiles stay with
#               network-snapshot (platforms/), which owns what is collected. Netmiko is imported
#               only when a connection is opened. network-push, which writes, does not use this.
# ============================================================
import re
import threading
from pathlib import Path

import yaml

from snapshotfiles import check_command

from . import fortigate_guard, tls  # noqa: F401  (callers use devicelogin.tls)

PLATFORMS = Path(__file__).resolve().parents[2] / "skills" / "network-snapshot" / "platforms"
_loading = threading.Lock()


def load_profile(device_type, platforms=None):
    """The platform profile for an inventory device_type, its patterns compiled. ValueError when
    there is none, or when any command in it is not a plain read."""
    path = Path(platforms or PLATFORMS) / f"{device_type}.yaml"
    if not path.exists():
        raise ValueError(f"no profile for device_type '{device_type}' (expected {path.name})")
    prof = yaml.safe_load(path.read_text(encoding="utf-8"))
    prof.setdefault("health_commands", [])
    prof.setdefault("state_commands", [])
    extra = [prof["uptime"]["cmd"]] + [prof[k]["cmd"] for k in ("privilege", "vrfs") if prof.get(k)]
    entries = prof["commands"] + prof["state_commands"] + prof["health_commands"]
    bad = []
    for c in [e["cmd"] for e in entries] + extra:
        try:
            check_command(c.replace("{vrf}", "x"))
        except ValueError:
            bad.append(c)
    if bad:
        raise ValueError(f"profile {path.name} refused, not read-only: {bad}")
    if any("{vrf}" in e["cmd"] for e in entries) and not prof.get("vrfs"):
        raise ValueError(f"profile {path.name}: a command uses {{vrf}} but the profile has no 'vrfs' block")
    for e in entries:
        e["_when"] = re.compile(e["when"], re.M) if e.get("when") else None
    for i, e in enumerate(prof["commands"]):
        # the config (always the first command) is redacted unless the profile says it is not a config
        e["redact"] = bool(e.get("redact", i == 0))
    prof["_redact"] = [(re.compile(m["pattern"], re.M), m["replace"]) for m in prof.get("redact_patterns", [])]
    if prof.get("vrfs"):
        prof["vrfs"]["_rx"] = re.compile(prof["vrfs"]["regex"], re.M)
    if prof.get("prompt"):
        re.compile(prof["prompt"])      # a bad one fails here, not on the device
    prof["_strip"] = [re.compile(p) for p in prof.get("strip", [])]
    prof["_mask"] = [(re.compile(m["pattern"], re.M), m["replace"]) for m in prof.get("mask", [])]
    return prof


def is_unsupported(output, prof):
    """The device refused the command: not supported there, or not permitted for this account."""
    return any(marker in output for marker in prof.get("invalid_markers", []))


def connect(prof, params):
    """A Netmiko connection. FortiGate goes through the read-only guard (devicelogin/fortigate_guard.py),
    which refuses a device rather than let the driver write console config."""
    with _loading:      # two first logins at once, one of them a FortiGate, can deadlock loading it
        from netmiko import ConnectHandler
    if prof["netmiko_device_type"] == "fortinet":
        return fortigate_guard.connect(**params)
    return ConnectHandler(**params)


def send_read(conn, prof, cmd, timeout):
    """One command's output. A profile's 'prompt' says exactly what ends it, for a platform where
    Netmiko's own guess also matches text inside the output."""
    kw = {"expect_string": prof["prompt"]} if prof.get("prompt") else {}
    return conn.send_command(cmd, read_timeout=timeout, **kw)


def conn_params(dev, prof, password):
    """What `connect` needs for one inventory device."""
    return {"device_type": prof["netmiko_device_type"], "host": dev["host"], "username": dev["username"],
            "password": password, "timeout": 30, "fast_cli": False, **prof.get("connect", {})}
