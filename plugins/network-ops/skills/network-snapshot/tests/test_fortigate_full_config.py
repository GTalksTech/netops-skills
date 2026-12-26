"""The FortiGate sections collected with their defaults shown (issues #111 and #138): what is collected, every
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

# Every other section that can hold a secret (#138), each value encrypted once and typed once, with quotes, spaces and line
# breaks. The lines after a value have to survive. "form-data" is a login a bookmark fills in: Fortinet types it as text.
SECTIONS = {
    "vpn ssl web portal": """config vpn ssl web portal
    edit "full-access"
        set tunnel-mode enable
        config bookmark-group
            edit "gui-bookmarks"
                config bookmarks
                    edit "wiki"
                        set logon-password ENC PlantedLogon{n}==
                        set sso-password "Planted sso words"
                        config form-data
                            edit "pin"
                                set value "Planted form words"
                            next
                            edit "pin2"
                                set value "Planted form line
Planted form line 2"
                            next
                        end
                        set sso-credential-sent-once disable
                    next
                end
            next
        end
        set web-mode enable
    next
end
""",
    "system interface": """config system interface
    edit "wan1"
        set mode pppoe
        set password ENC PlantedPppoe{n}==
        set allowaccess ping https ssh
        set eap-password "Planted eap words"
        set security-mode 802.1X
    next
end
""",
    "system snmp user": """config system snmp user
    edit "poller"
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd ENC PlantedSnmpAuth{n}==
        set priv-proto aes256
        set priv-pwd "Planted \\"priv\\" words"
        set status enable
    next
end
""",
    "system ntp": """config system ntp
    set ntpsync enable
    config ntpserver
        edit 1
            set server "192.0.2.123"
            set authentication enable
            set key-type SHA256
            set key ENC PlantedNtp{n}==
            set key-id 7
        next
    end
    set key "Planted ntp words"
    set key-id 8
    set server-mode enable
end
""",
    "system csf": """config system csf
    set status enable
    set group-name "lab"
    set group-password ENC PlantedFabric{n}==
    set fixed-key ENC PlantedFixed{n}==
    config fabric-device
        edit "faz"
            set access-token "Planted token words"
            set https-port 443
        next
    end
    set configuration-sync default
end
""",
    "system ha": """config system ha
    set mode a-p
    set password ENC PlantedHa{n}==
    set key "Planted ha
Planted \\" ha line 2
Planted ha line 3"
    set encryption enable
end
""",
    "router ospf": """config router ospf
    config area
        edit 0.0.0.0
            config virtual-link
                edit "v"
                    set authentication-key ENC PlantedVirtual{n}==
                    set md5-keychain "ospf-keys"
                next
            end
        next
    end
    config ospf-interface
        edit "core"
            set authentication message-digest
            set authentication-key "Planted ospf words"
            config md5-keys
                edit 1
                    set key-string ENC PlantedOspfMd5{n}==
                next
                edit 2
                    set key-string "Planted ospf md5 words"
                next
            end
            set md5-key 3 ENC PlantedOldMd5{n}==
            set md5-keys 4 "Planted old md5 words"
            set dead-interval 40
        next
    end
end
""",
    "router ospf6": """config router ospf6
    config ospf6-interface
        edit "core"
            set authentication ah
            config ipsec-keys
                edit 256
                    set auth-key ENC PlantedAh{n}==
                    set enc-key "Planted esp words"
                next
            end
            set mtu 1500
        next
    end
end
""",
    "router bgp": """config router bgp
    set as 65001
    config neighbor
        edit "192.0.2.2"
            set password ENC PlantedBgp{n}==
            set remote-as 65002
        next
    end
end
""",
    "router rip": """config router rip
    config interface
        edit "lan"
            set auth-keychain "rip-keys"
            set auth-mode text
            set auth-string ENC PlantedRip{n}==
        next
        edit "lan2"
            set auth-string "Planted rip words"
            set flags 8
        next
    end
end
""",
    "router isis": """config router isis
    set auth-mode-l1 md5
    set auth-password-l1 ENC PlantedIsis{n}==
    set auth-password-l2 "Planted isis words"
    config isis-interface
        edit "core"
            set auth-password-l1 ENC PlantedIsisPort{n}==
            set circuit-type level-1
        next
    end
end
""",
    "wireless-controller wtp-profile": """config wireless-controller wtp-profile
    edit "FAP431F"
        set wan-port-auth 802.1x
        set wan-port-auth-usrname "ap"
        set wan-port-auth-password ENC PlantedApPort{n}==
        set wan-port-auth-macsec enable
        set login-passwd-change yes
        set login-passwd "Planted ap words"
        config lbs
            set fortipresence-secret ENC PlantedPresence{n}==
            set fortipresence-port 3000
        end
    next
end
""",
    "wireless-controller vap": """config wireless-controller vap
    edit "corp"
        set security wpa3-sae-transition
        set passphrase ENC PlantedWifi{n}==
        set sae-password "Planted sae words"
        set sae-private-key "-----BEGIN {key}-----
PlantedSaeLine
-----END {key}-----"
        set captive-portal-radius-secret ENC PlantedPortal{n}==
        set captive-portal-macauth-radius-secret ENC PlantedPortalMac{n}==
        set key ENC PlantedWep{n}==
        set pmf optional
    next
end
""",
    "log fortianalyzer setting": """config log fortianalyzer setting
    set status enable
    set preshared-key "Planted faz words"
    set enc-algorithm high
end
""",
    "user radius": """config user radius
    edit "ise"
        set server "192.0.2.10"
        set secret ENC PlantedRadius{n}==
        set secondary-secret ENC PlantedRadius2{n}==
        set tertiary-secret "Planted radius words"
        set rsso-secret ENC PlantedRsso{n}==
        config accounting-server
            edit 1
                set secret ENC PlantedAcct{n}==
                set port 1813
            next
        end
        set transport-protocol tls
    next
end
""",
    "user ldap": """config user ldap
    edit "ad"
        set username "cn=reader"
        set password ENC PlantedLdap{n}==
        set password-attr "userPassword"
        set secure ldaps
    next
end
""",
    "user tacacs+": """config user tacacs+
    edit "tac"
        set key ENC PlantedTacacs{n}==
        set secondary-key "Planted tacacs words"
        set tertiary-key ENC PlantedTacacs3{n}==
        set authorization enable
    next
end
"""}
# A line that has to be left in each, the last one after a secret: hiding never costs the setting that follows
KEPT = {"vpn ssl web portal": ["set tunnel-mode enable", 'edit "pin2"', "set sso-credential-sent-once disable", "set web-mode enable"],
        "system interface": ["set allowaccess ping https ssh", "set security-mode 802.1X"],
        "system snmp user": ["set security-level auth-priv", "set auth-proto sha256", "set priv-proto aes256", "set status enable"],
        "system ntp": ["set key-type SHA256", "set key-id 7", "set server-mode enable"],
        "system csf": ['set group-name "lab"', "set https-port 443", "set configuration-sync default"],
        "system ha": ["set mode a-p", "set password ENC <hidden>", "set encryption enable"],
        "router ospf": ['set md5-keychain "ospf-keys"', "set authentication message-digest", "set dead-interval 40"],
        "router ospf6": ["set authentication ah", "set mtu 1500"],
        "router bgp": ["set password ENC <hidden>", "set remote-as 65002"],
        "router rip": ['set auth-keychain "rip-keys"', "set auth-mode text", "set flags 8"],
        "router isis": ["set auth-mode-l1 md5", "set circuit-type level-1"],
        "wireless-controller wtp-profile": ["set wan-port-auth-macsec enable", "set login-passwd-change yes", "set fortipresence-port 3000"],
        "wireless-controller vap": ["set security wpa3-sae-transition", "set pmf optional"],
        "log fortianalyzer setting": ["set status enable", "set enc-algorithm high"],
        "user radius": ['set server "192.0.2.10"', "set port 1813", "set transport-protocol tls"],
        "user ldap": ['set password-attr "userPassword"', "set secure ldaps"],
        "user tacacs+": ["set authorization enable"]}
POLICIES = """config firewall policy
    edit 1
        set name "web"
        set uuid 11111111-2222-3333-4444-555555555555
        set comments "moved the 5\\" password sheet"
        set ssl-ssh-profile "open-all"
        set nat enable
    next
    edit 2
        set comments "first line
the old password was here"
        set profile-group "staff"
    next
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
    for s, text in SECTIONS.items():
        out[FULL + s] = text.replace("\\\\", "\\").format(n=n, key=KEY)
    out[FULL + "firewall policy"] = POLICIES.replace("\\\\", "\\")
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


@pytest.mark.parametrize("section", SECTIONS)
def test_a_section_is_saved_with_its_secrets_hidden_and_its_settings_kept(fgt, section):
    assert "Planted" in outputs(1)[FULL + section]
    rep = fgt.take(1)
    text = (fgt.folder / snapshot.slug(FULL + section)).read_text(encoding="utf-8")
    assert "Planted" not in text and "<hidden>" in text
    lines = [ln.strip() for ln in text.splitlines()]
    assert lines[0] == f"config {section}" and lines[-1] == "end"
    assert [k for k in KEPT[section] if k not in lines] == []
    assert lines.count("next") == outputs(1)[FULL + section].count("next\n")      # no entry lost its end
    assert "Planted" not in json.dumps(rep)


def test_a_policy_comment_never_costs_the_policies_after_it(fgt):
    fgt.take(1)
    text = (fgt.folder / "show-full-configuration-firewall-policy.txt").read_text(encoding="utf-8")
    for line in ('set ssl-ssh-profile "open-all"', "set nat enable", "edit 2", 'set profile-group "staff"'):
        assert f"{line}\n" in text


def test_a_large_policy_table_is_saved_whole_and_quietly(fgt):
    one = "".join(f"    edit {{i}}\n" if k == 0 else f"        set setting-{k} disable\n" for k in range(100)) + "    next\n"
    big = "config firewall policy\n" + "".join(one.replace("{i}", str(i)) for i in range(1, 501)) + "end\n"
    fgt.take(1, {FULL + "firewall policy": big})
    assert (fgt.folder / "show-full-configuration-firewall-policy.txt").read_text(encoding="utf-8") == big
    before = commits(fgt.repo)
    fgt.take(2, {FULL + "firewall policy": big})
    assert commits(fgt.repo) == before
    prof = snapshot.load_profile("fortinet")
    wait = {c["cmd"]: c.get("timeout", 90) for c in prof["commands"]}
    assert wait[FULL + "firewall policy"] >= wait["show"]


def test_every_full_section_is_a_show_with_its_secrets_hidden():
    full = [c for c in snapshot.load_profile("fortinet")["commands"] if c["cmd"].startswith(FULL)]
    assert len(full) > 20 and all(c["redact"] for c in full)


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


@pytest.mark.parametrize("answer", ["command parse error before 'ssl'\nCommand fail. Return code -61\n",
                                    "Unknown action 0\n", "Permission denied\n"])
def test_a_section_the_model_does_not_have_is_reported_not_saved_and_the_rest_is(fgt, answer):
    gone = [FULL + s for s in ("vpn ssl settings", "vpn ssl web portal", "wireless-controller vap", "firewall proxy-policy",
                               "switch-controller security-policy 802-1X", "user tacacs+")]
    rep = fgt.take(1, dict.fromkeys(gone, answer))
    assert rep["devices_ok"] == ["fw-01"] and rep["failures"] == [] and rep["command_errors"] == {}
    assert set(gone) <= set(rep["unsupported_commands"]["fw-01"])
    assert not [c for c in gone if (fgt.folder / snapshot.slug(c)).exists()]
    assert (fgt.folder / "show-full-configuration-user-radius.txt").is_file() and rep["commit"]
