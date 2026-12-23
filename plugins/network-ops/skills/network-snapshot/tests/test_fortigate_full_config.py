"""The FortiGate sections collected with their defaults shown (issue #111): what is collected, every
secret value hidden, and a quiet FortiGate giving no change. The output is HAND-WRITTEN from Fortinet's
8.0.0 CLI reference, not read from a device. Every planted secret holds the word Planted. Offline: a fake
connection in place of the read-only FortiGate login, with the shipped fortinet profile.
Run: python -m pytest (repo root)."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402
from devicelogin import fortigate_guard  # noqa: E402  (after snapshot, which puts the library on the path)

FULL = "show full-configuration "
KEY = "OPENSSH " + "PRIVATE KEY"        # split so a key scanner does not flag the fake
TUNNEL = """config vpn ipsec {section}
    edit "to-branch"
        set type static
        set ike-version 2
        set authmethod psk
        set authmethod-remote psk
        set authpasswd ENC PlantedXauth{n}==
        set group-authentication enable
        set group-authentication-secret ENC PlantedGroup{n}==
        set ppk allow
        set ppk-identity "ppk-id-1"
        set ppk-secret ENC PlantedPpk{n}==
        set psksecret ENC PlantedPsk{n}==
        set psksecret-remote ENC PlantedPskRemote{n}==
        set save-password disable
        set dhgrp 20
        set addke1 ml-kem-768
        set childless-ike disable
        set keylife 86400
    next
    edit "typed"
        set authpasswd "Planted xauth words"
        set group-authentication-secret "Planted group words"
        set ppk-secret 0xPlantedHex
        set psksecret "Planted psk words"
        set psksecret-remote "Planted remote words"
        set some-later-field ENC PlantedUnknown{n}==
        set keylife 43200
    next
end
"""
SSH = """config system ssh-config
    set ssh-enc-algo aes256-ctr aes256-gcm@openssh.com
    set ssh-hsk "-----BEGIN {key}-----
PlantedHostKeyLine{n}
PlantedHostKeyLine2
-----END {key}-----"
    set ssh-hsk-algo ecdsa-sha2-nistp521 rsa-sha2-512
    set ssh-hsk-override enable
    set ssh-hsk-password ENC PlantedHostKeyPw{n}==
    set ssh-kex-algo curve25519-sha256@libssh.org mlkem768x25519-sha256
end
"""


def outputs(n):
    """What the FortiGate prints on run n: encrypted values, uptime and clocks differ each time."""
    out = {
        "show": f"#config-version=FGVM64-8.0.1-FW-build0245-251117:opmode=0:vdom=0:user=ro\n#conf_file_ver={n}881\n"
                f'config system global\n    set hostname "fw-01"\nend\nconfig system admin\n    edit "admin"\n'
                f"        set password ENC PlantedAdmin{n}==\n    next\nend\n",
        "get system status": f"Version: FortiGate-VM64 v8.0.1,build0245,251117 (GA.F)\nSystem time: Wed Dec 23 09:0{n}:00 2026\n",
        "get system performance status": f"Uptime: 12 days,  3 hours,  {n} minutes\n",
        FULL + "system global": 'config system global\n    set admin-ssh-password enable\n    set hostname "fw-01"\n'
                                "    set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend\n",
        FULL + "system ssh-config": SSH.format(n=n, key=KEY),
        FULL + "vpn ssl settings": "config vpn ssl settings\n    set status disable\nend\n"}
    for s in ("phase1-interface", "phase2-interface", "phase1", "phase2"):
        out[FULL + f"vpn ipsec {s}"] = TUNNEL.format(section=s, n=n)
    return out


@pytest.fixture
def fgt(tmp_path, monkeypatch, capsys):
    """take(n, **change) runs one snapshot of the FortiGate and returns its report."""
    now = {}

    class Conn:
        def send_command(self, cmd, read_timeout=60):
            return now.get(cmd, "Unknown action 0\n")

        def is_alive(self):
            return True

        def disconnect(self):
            pass
    monkeypatch.setattr(fortigate_guard, "connect", lambda **kw: Conn())
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    repo = tmp_path / "snap"
    repo.mkdir()
    (repo / "inventory.yaml").write_text(
        "devices:\n  - {name: fw-01, host: 192.0.2.1, site: hq, device_type: fortinet, username: ro}\n", encoding="utf-8")

    def take(n, change=()):
        now.clear()
        now.update({**outputs(n), **dict(change)})
        snapshot.run(types.SimpleNamespace(repo=str(repo), inventory=None, site=None, device=None, workers=1,
                                           health=False, no_state=False, full=False))
        return json.loads(capsys.readouterr().out)
    return types.SimpleNamespace(take=take, repo=repo, folder=repo / "hq" / "fw-01")


def commits(repo):
    return int(subprocess.run(["git", "-C", str(repo), "rev-list", "--count", "HEAD"], capture_output=True,
                              text=True, check=True).stdout)


def test_the_vpn_global_and_ssh_sections_are_saved_with_their_defaults(fgt):
    fgt.take(1)
    for name in ("vpn-ipsec-phase1-interface", "vpn-ipsec-phase2-interface", "vpn-ipsec-phase1", "vpn-ipsec-phase2",
                 "vpn-ssl-settings", "system-global", "system-ssh-config"):
        assert (fgt.folder / f"show-full-configuration-{name}.txt").is_file()
    text = (fgt.folder / "show-full-configuration-vpn-ipsec-phase1-interface.txt").read_text(encoding="utf-8")
    assert "        set addke1 ml-kem-768\n        set childless-ike disable\n        set keylife 86400\n" in text


def test_no_planted_secret_reaches_any_file_or_the_report(fgt):
    rep = fgt.take(1)
    files = [p for p in fgt.repo.rglob("*") if p.is_file() and ".git" not in p.relative_to(fgt.repo).parts]
    assert len(files) > 9
    for p in files:
        assert "Planted" not in p.read_text(encoding="utf-8", errors="replace"), p.name
    assert "Planted" not in json.dumps(rep)
    history = subprocess.run(["git", "-C", str(fgt.repo), "log", "-p"], capture_output=True, text=True, check=True).stdout
    assert "Planted" not in history and "mlkem768x25519-sha256" in history


def test_a_hidden_secret_keeps_its_line_and_the_settings_around_it(fgt):
    fgt.take(1)
    text = (fgt.folder / "show-full-configuration-vpn-ipsec-phase1-interface.txt").read_text(encoding="utf-8")
    for line in ("set psksecret ENC <hidden>", "set psksecret-remote ENC <hidden>", "set authpasswd <hidden>",
                 "set group-authentication-secret ENC <hidden>", "set some-later-field ENC <hidden>",
                 "set save-password disable", 'set ppk-identity "ppk-id-1"', "set keylife 43200"):
        assert f"        {line}\n" in text
    ssh = (fgt.folder / "show-full-configuration-system-ssh-config.txt").read_text(encoding="utf-8")
    assert "    set ssh-hsk <hidden>\n    set ssh-hsk-algo ecdsa-sha2-nistp521 rsa-sha2-512\n" in ssh
    assert "    set ssh-hsk-override enable\n    set ssh-hsk-password ENC <hidden>\n    set ssh-kex-algo " in ssh
    glob = (fgt.folder / "show-full-configuration-system-global.txt").read_text(encoding="utf-8")
    assert "    set admin-ssh-password enable\n" in glob


def test_a_quiet_fortigate_gives_no_change(fgt):
    fgt.take(1)
    before = commits(fgt.repo)
    fgt.take(2)                                     # new encrypted values, clock, uptime and file version
    assert commits(fgt.repo) == before
    cmd = FULL + "vpn ipsec phase1-interface"
    fgt.take(3, {cmd: outputs(3)[cmd].replace("ml-kem-768", "kyber768")})
    assert commits(fgt.repo) == before + 1          # a real change still shows
    diff = subprocess.run(["git", "-C", str(fgt.repo), "show", "--format="], capture_output=True, text=True, check=True).stdout
    assert "+        set addke1 kyber768" in diff


def test_a_section_the_release_does_not_have_is_reported_not_saved(fgt):
    cmd = FULL + "vpn ssl settings"
    rep = fgt.take(1, {cmd: "command parse error before 'ssl'\nCommand fail. Return code -61\n"})
    assert not (fgt.folder / "show-full-configuration-vpn-ssl-settings.txt").exists()
    assert cmd in json.dumps(rep)
