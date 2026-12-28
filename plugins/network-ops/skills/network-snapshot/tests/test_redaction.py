"""Redaction (issue #56, ADR 0005): every secret value in committed config is replaced with
<hidden>, one-way hashes included, while the line, the keyword and the type digit or algorithm
word stay. Show output is redacted only when a profile marks the command. Secret forms come from
lab v2 (IOS-XE 17.16, FortiOS 8.0.1) and from vendor documentation for the untested platforms.
Run: py -m pytest (repo root)."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402
from devicefacts.mask import redact  # noqa: E402

H = "<hidden>"
EOS_8A = "$aB3+xQ==$cD4/yR==$eF5zS="

# (platform, config line as the device prints it, the line as committed)
SECRETS = [
    # Cisco IOS / IOS-XE
    ("ios", "snmp-server community GTTlab123 RO 10", f"snmp-server community {H} RO 10"),
    ("ios", "enable secret 9 $9$kX2bQ1aZ$Zx8.abcDEF", f"enable secret 9 {H}"),
    ("ios", "enable secret level 15 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", f"enable secret level 15 5 {H}"),
    ("ios", "enable password 7 0822455D0A16", f"enable password 7 {H}"),
    ("ios", "username admin privilege 15 secret 9 $9$abc$def", f"username admin privilege 15 secret 9 {H}"),
    ("ios", "username backup password 7 0822455D0A16", f"username backup password 7 {H}"),
    ("ios", " password 7 0822455D0A16", f" password 7 {H}"),
    ("ios", "crypto isakmp key MyPSK address 192.0.2.1", f"crypto isakmp key {H} address 192.0.2.1"),
    ("ios", "crypto isakmp key 6 fV[QEXA]g_aQ address 192.0.2.1", f"crypto isakmp key 6 {H} address 192.0.2.1"),
    ("ios", " pre-shared-key address 0.0.0.0 0.0.0.0 key MyPSK", f" pre-shared-key address 0.0.0.0 0.0.0.0 key {H}"),
    ("ios", " pre-shared-key local MyLocalPSK", f" pre-shared-key local {H}"),
    ("ios", "ntp authentication-key 1 md5 ntpKey123 7", f"ntp authentication-key 1 md5 {H} 7"),
    ("ios", " key-string 7 104D000A0618", f" key-string 7 {H}"),
    ("ios", " ip ospf message-digest-key 1 md5 7 0822455D0A16", f" ip ospf message-digest-key 1 md5 7 {H}"),
    ("ios", " ip ospf authentication-key 7 0822455D0A16", f" ip ospf authentication-key 7 {H}"),
    ("ios", " neighbor 198.51.100.1 password 7 0822455D0A16", f" neighbor 198.51.100.1 password 7 {H}"),
    ("ios", " key 7 0822455D0A16", f" key 7 {H}"),
    ("ios", "snmp-server host 192.0.2.50 version 2c GTTlab123", f"snmp-server host 192.0.2.50 version 2c {H}"),
    ("ios", "snmp-server user mon v3grp v3 auth sha AuthPass1 priv aes 128 PrivPass1",
     f"snmp-server user mon v3grp v3 auth sha {H} priv aes 128 {H}"),
    ("ios", " standby 10 authentication md5 key-string 7 0822455D0A16", f" standby 10 authentication md5 key-string 7 {H}"),
    ("ios", " vrrp 1 authentication text vrrpPass", f" vrrp 1 authentication text {H}"),
    # Cisco NX-OS
    ("nxos", "username admin password 5 $5$KLMNOP$abc role network-admin", f"username admin password 5 {H} role network-admin"),
    ("nxos", "snmp-server user admin network-admin auth md5 0x1a2b3c priv 0x4d5e6f localizedkey",
     f"snmp-server user admin network-admin auth md5 {H} priv {H} localizedkey"),
    ("nxos", 'tacacs-server key 7 "fewhg123"', f"tacacs-server key 7 {H}"),
    # Cisco ASA
    ("asa", "enable password $sha512$5000$abc$def pbkdf2", f"enable password {H} pbkdf2"),
    ("asa", "username admin password $sha512$5000$abc$def pbkdf2 privilege 15", f"username admin password {H} pbkdf2 privilege 15"),
    ("asa", "passwd 2KFQnbNIdI.2KYOU encrypted", f"passwd {H} encrypted"),
    ("asa", " ikev2 remote-authentication pre-shared-key MyPSK", f" ikev2 remote-authentication pre-shared-key {H}"),
    ("asa", "snmp-server host inside 192.0.2.50 community GTTlab123 version 2c",
     f"snmp-server host inside 192.0.2.50 community {H} version 2c"),
    # Arista EOS
    ("eos", "username admin privilege 15 role network-admin secret sha512 $6$abc$def",
     f"username admin privilege 15 role network-admin secret sha512 {H}"),
    ("eos", "snmp-server community GTTlab123 ro", f"snmp-server community {H} ro"),
    # EOS prints a key as type 7, or as type 8a (AES) after 'password encryption reversible aes-256-gcm'
    ("eos", f"radius-server host 192.0.2.9 vrf MGMT key 8a {EOS_8A}", f"radius-server host 192.0.2.9 vrf MGMT key 8a {H}"),
    ("eos", "tacacs-server host 192.0.2.11 single-connection timeout 5 key 7 0822455D0A16",
     f"tacacs-server host 192.0.2.11 single-connection timeout 5 key 7 {H}"),
    ("eos", f"ntp authentication-key 2 sha1 8a {EOS_8A}", f"ntp authentication-key 2 sha1 8a {H}"),
    ("eos", f"   neighbor 192.0.2.60 password 8a {EOS_8A}", f"   neighbor 192.0.2.60 password 8a {H}"),
    ("eos", f"   ip ospf message-digest-key 2 sha512 8a {EOS_8A}", f"   ip ospf message-digest-key 2 sha512 8a {H}"),
    ("eos", f"   ospfv3 encryption ipsec spi 301 esp aes-128-cbc sha1 passphrase 8a {EOS_8A}",
     f"   ospfv3 encryption ipsec spi 301 esp aes-128-cbc sha1 passphrase 8a {H}"),
    ("eos", "   area 0.0.0.0 encryption ipsec spi 302 esp null md5 passphrase 7 0822455D0A16",
     f"   area 0.0.0.0 encryption ipsec spi 302 esp null md5 passphrase 7 {H}"),
    ("eos", "   authentication key-id 5 algorithm sha-256 key 7 abCD12==",
     f"   authentication key-id 5 algorithm sha-256 key 7 {H}"),
    ("eos", f"   isis authentication key 8a {EOS_8A} level-1", f"   isis authentication key 8a {H} level-1"),
    ("eos", "   ospfv3 authentication ipsec spi 300 sha1 7 abCD12==", f"   ospfv3 authentication ipsec spi 300 sha1 7 {H}"),
    ("eos", f"   area 0.0.0.0 encryption ipsec spi 301 esp aes-128-cbc 8a {EOS_8A} sha1 8a {EOS_8A}",
     f"   area 0.0.0.0 encryption ipsec spi 301 esp aes-128-cbc 8a {H} sha1 8a {H}"),
    ("ios", " ipv6 ospf authentication ipsec spi 500 sha1 0123456789abcdef0123456789abcdef01234567",
     f" ipv6 ospf authentication ipsec spi 500 sha1 {H}"),
    ("ios", "username bob password 0 passphrase", f"username bob password 0 {H}"),
    ("ios", "ntp authentication-key 1 md5 aes256", f"ntp authentication-key 1 md5 {H}"),
    ("nxos", "snmp-server user mon v3grp auth sha 0x1a2b priv aes-128 0x4d5e localizedkey",
     f"snmp-server user mon v3grp auth sha {H} priv aes-128 {H} localizedkey"),
    ("eos", "username kim secret yescrypt $y$j9T$abc$def", f"username kim secret yescrypt {H}"),
    ("eos", "enable password scrypt $7$CU..../....abc$def", f"enable password scrypt {H}"),
    ("eos", "snmp-server user mon v3grp v3 localized f5717f0011 auth sha256 11aa22bb priv aes256 33cc44dd",
     f"snmp-server user mon v3grp v3 localized f5717f0011 auth sha256 {H} priv aes256 {H}"),
    ("eos", "snmp-server user mon v3grp v3 localized f5717f0011 auth sha512 11aa22bb priv aes192 33cc44dd",
     f"snmp-server user mon v3grp v3 localized f5717f0011 auth sha512 {H} priv aes192 {H}"),
    ("eos", "   vrrp 5 peer authentication text 7 abCD12==", f"   vrrp 5 peer authentication text 7 {H}"),
    ("eos", f"   vrrp 5 peer authentication text 8a {EOS_8A}", f"   vrrp 5 peer authentication text 8a {H}"),
    ("eos", "   vrrp 6 peer authentication ietf-md5 key-string 7 abCD12==",
     f"   vrrp 6 peer authentication ietf-md5 key-string 7 {H}"),
    ("eos", "      secret two 7 $1c$abCD12 receive-lifetime infinite transmit-lifetime infinite",
     f"      secret two 7 {H} receive-lifetime infinite transmit-lifetime infinite"),
    ("eos", f"      secret 1 8a {EOS_8A} receive-lifetime 2026-01-01 00:00:00 2027-01-01 00:00:00 transmit-lifetime infinite",
     f"      secret 1 8a {H} receive-lifetime 2026-01-01 00:00:00 2027-01-01 00:00:00 transmit-lifetime infinite"),
    ("eos", "      key 0abc 7 15425A5E577E7E727F fallback", f"      key 0abc 7 {H} fallback"),
    ("eos", f"      key 0123456789abcdef 8a {EOS_8A}", f"      key 0123456789abcdef 8a {H}"),
    ("eos", "      shared-key 7 0822455D0A16", f"      shared-key 7 {H}"),
    ("eos", "   probe method access-request username pr password 7 0822455D0A16",
     f"   probe method access-request username pr password 7 {H}"),
    ("eos", f"      search username cn=ro password 8a {EOS_8A}", f"      search username cn=ro password 8a {H}"),
    ("eos", f"   authentication index 1 password 8a {EOS_8A}", f"   authentication index 1 password 8a {H}"),
    ("eos", "   exec /usr/bin/TerminAttr -ingestgrpcurl=192.0.2.20:9910 -ingestauth=key,GTTlab123 -taillogs",
     f"   exec /usr/bin/TerminAttr -ingestgrpcurl=192.0.2.20:9910 -ingestauth=key,{H} -taillogs"),
    ("eos", "schedule bk interval 60 timeout 30 max-log-files 0 command copy running-config ftp://bob:GTT@lab1@192.0.2.8/c",
     f"schedule bk interval 60 timeout 30 max-log-files 0 command copy running-config ftp://bob:{H}@192.0.2.8/c"),
    # Juniper Junos (display set)
    ("junos", 'set system root-authentication encrypted-password "$6$abc$def"',
     f"set system root-authentication encrypted-password {H}"),
    ("junos", 'set system login user admin authentication encrypted-password "$6$abc$def"',
     f"set system login user admin authentication encrypted-password {H}"),
    ("junos", "set snmp community GTTlab123 authorization read-only", f"set snmp community {H} authorization read-only"),
    ("junos", 'set security ike policy P1 pre-shared-key ascii-text "$9$abcDEF"',
     f"set security ike policy P1 pre-shared-key ascii-text {H}"),
    ("junos", 'set system tacplus-server 192.0.2.9 secret "$9$abcDEF"', f"set system tacplus-server 192.0.2.9 secret {H}"),
    ("junos", 'set protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key "$9$abcDEF"',
     f"set protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key {H}"),
    # FortiOS
    ("fortios", "        set password ENC SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu3PJeVEA2pfIdvU",
     f"        set password ENC {H}"),
    ("fortios", "        set psksecret ENC M2Ntf3RPh4ZWgWFpbXsxQy8x", f"        set psksecret ENC {H}"),
    ("fortios", "        set passwd ENC SH2abc", f"        set passwd ENC {H}"),
    ("fortios", '        set secret ENC 5b2Zpcm', f"        set secret ENC {H}"),
    ("fortios", '        set access-token "two words"', f"        set access-token {H}"),
    ("fortios", '        set auth-string "two words"', f"        set auth-string {H}"),
    ("fortios", '        set key-string "two words"', f"        set key-string {H}"),
    ("fortios", '        set md5-keys 4 "two words"', f"        set md5-keys {H}"),
    # Huawei VRP
    ("vrp", " local-user admin password irreversible-cipher $1a$abc$", f" local-user admin password irreversible-cipher {H}"),
    ("vrp", " snmp-agent community read cipher %^%#abc%^%#", f" snmp-agent community read cipher {H}"),
    ("vrp", " radius-server shared-key cipher %^%#abc%^%#", f" radius-server shared-key cipher {H}"),
    ("vrp", " super password level 15 cipher %^%#abc%^%#", f" super password level 15 cipher {H}"),
    ("vrp", " ospf authentication-mode md5 1 cipher %^%#abc%^%#", f" ospf authentication-mode md5 1 cipher {H}"),
    # HPE Aruba AOS-CX
    ("aoscx", "user admin group administrators password ciphertext AQBapZ123", f"user admin group administrators password ciphertext {H}"),
    ("aoscx", "radius-server host 192.0.2.9 key ciphertext AQBapZ123", f"radius-server host 192.0.2.9 key ciphertext {H}"),
    ("aoscx", "snmpv3 user mon auth sha auth-pass ciphertext AQBa priv aes priv-pass ciphertext AQBb",
     f"snmpv3 user mon auth sha auth-pass ciphertext {H} priv aes priv-pass ciphertext {H}"),
    # HP ProCurve / ArubaOS-Switch
    ("procurve", 'password manager user-name admin sha1 "a1b2c3d4"', f"password manager user-name admin sha1 {H}"),
    ("procurve", 'password operator user-name op plaintext "opPass"', f"password operator user-name op plaintext {H}"),
    ("procurve", 'snmp-server community "GTTlab123" unrestricted', f"snmp-server community {H} unrestricted"),
    ("procurve", 'radius-server key "radKey"', f"radius-server key {H}"),
    # Dell OS10
    ("os10", "username admin password $6$abc$def role sysadmin priv-lvl 15", f"username admin password {H} role sysadmin priv-lvl 15"),
    # Extreme EXOS
    ("exos", 'create account admin admin encrypted "abc123=" ', f"create account admin admin encrypted {H} "),
    ("exos", 'configure radius primary shared-secret encrypted "abc123"', f"configure radius primary shared-secret encrypted {H}"),
    ("exos", 'configure snmpv3 add community encrypted "abc" name encrypted "abc" user "v1v2c_ro"',
     f'configure snmpv3 add community encrypted {H} name encrypted {H} user "v1v2c_ro"'),
    ("exos", 'configure snmpv3 add user "mon" engine-id 80:00:07 authentication sha auth-encrypted hex 23:24:4b '
             "privacy aes 128 privacy-encrypted hex 23:24:44 ",
     f'configure snmpv3 add user "mon" engine-id 80:00:07 authentication sha auth-encrypted hex {H} '
     f"privacy aes 128 privacy-encrypted hex {H} "),
    ("exos", 'create ntp key 1 md5 encrypted "#$yCmW=="', f"create ntp key 1 md5 encrypted {H}"),
    ("exos", 'configure ospf vlan LINK authentication encrypted md5 1 "#$NdBw=="',
     f"configure ospf vlan LINK authentication encrypted md5 1 {H}"),
    ("exos", 'configure bgp neighbor 10.94.0.2 password encrypted "#$zCYl=="',
     f"configure bgp neighbor 10.94.0.2 password encrypted {H}"),
    ("exos", 'create netlogin local-user "bob" encrypted "$5$Epk$xXd0l/v"', f'create netlogin local-user "bob" encrypted {H}'),
    ("exos", 'configure bfd vlan "LINK" authentication simple-password encrypted "#$ph7v=="',
     f'configure bfd vlan "LINK" authentication simple-password encrypted {H}'),
    ("exos", 'configure isis area a1 area-password encrypted simple "#$fb/z=="',
     f"configure isis area a1 area-password encrypted simple {H}"),
    ("exos", 'configure ospf vlan USERS authentication encrypted simple-password "#$Do1X=="',
     f"configure ospf vlan USERS authentication encrypted simple-password {H}"),
    # Nokia SR OS
    ("sros", '            community "GTTlab123" hash2 rwa version both', f"            community {H} hash2 rwa version both"),
    ("sros", '                password "$2y$10$abc" hash2', f"                password {H} hash2"),
    # Palo Alto PAN-OS (show config running)
    ("panos", "        phash $5$abc$def;", f"        phash {H};"),
    ("panos", "          community-string GTTlab123;", f"          community-string {H};"),
    ("panos", "              key -AQ==abcdef=;", f"              key {H};"),
]


@pytest.mark.parametrize("platform,line,want", SECRETS, ids=[f"{p}-{i}" for i, (p, _, _) in enumerate(SECRETS)])
def test_every_secret_value_is_hidden_and_the_type_stays(platform, line, want):
    assert redact(line) == want


KEPT = [
    # EXOS: a key number, and the name of the SSH host key's algorithm
    "configure ntp key 1 not-trusted",
    "configure ntp server add 192.0.2.12 key 1 vr VR-Mgmt",
    "configure ssh2 key algorithm rsa-sha2-256",
    # EOS: names of a shared-secret profile and a key file, a hash type, and BGP communities in a policy
    "   session shared-secret profile ROTATE",
    "   neighbor 192.0.2.61 password shared-secret profile ROTATE algorithm aes-128-cmac-96",
    "   bfd authentication mode sha1 shared-secret profile ROTATE",
    "      certificate web.crt key web.key",
    "   secret hash sha512",
    "   password encryption reversible aes-256-gcm",
    "   set community 65084:100 additive",
    "   match community CL",
    "username kim ssh-key ssh-ed25519 AAAAC3Nzpublic kim@example",
    "   client-alive interval 60",
    "   copy running-config https://192.0.2.8:8443/upload@v2",
    "hostname hq-core-sw-01",
    "service password-encryption",
    "password encryption aes",
    "key chain OSPF-KEYS",
    " key 1",
    "crypto key generate rsa modulus 2048",
    " authentication key-chain OSPF-KEYS",
    " ip ospf authentication message-digest",
    "ntp trusted-key 1",
    "aaa authentication login default group tacacs+ local",
    "security passwords min-length 8",
    "ip ssh version 2",
    "set system services ssh",
    "        set comments \"uplink to isp\"",
    "        set certificate \"Fortinet_Factory\"",
    "        set password-expire 2027-01-01 00:00:00",
]


@pytest.mark.parametrize("line", KEPT)
def test_lines_without_a_secret_are_unchanged(line):
    assert redact(line) == line


def test_a_description_keeps_its_words():
    assert redact(" description key switch for the password vault") == " description key switch for the password vault"


PK = "ENCRYPTED " + "PRIVATE KEY"     # split so a key scanner does not flag the fake


def test_a_secret_that_runs_over_several_lines_is_hidden_whole():
    cfg = ("config vpn certificate local\n    edit \"gtt-cert\"\n"
           "        set password ENC abcDEF\n"
           f"        set private-key \"-----BEGIN {PK}-----\n"
           "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI\n"
           f"-----END {PK}-----\"\n"
           "        set certificate \"-----BEGIN CERTIFICATE-----\n"
           "MIIDpublicPart\n-----END CERTIFICATE-----\"\n    next\nend\n")
    out = redact(cfg)
    assert "MIIFHDBOBgkq" not in out and "END ENCRYPTED" not in out
    assert "        set private-key <hidden>\n" in out
    assert "MIIDpublicPart" in out                       # a certificate is public
    assert out.endswith("    next\nend\n")


@pytest.mark.parametrize("table", ["form-data", "http-headers"])
def test_a_value_in_a_table_of_made_up_names_is_hidden_and_elsewhere_it_is_not(table):
    cfg = (f'config {table}\n    edit 1\n        set value "Bearer abc123"\n    next\nend\n'
           'config options\n    edit 1\n        set value "lab.example"\n    next\nend\n')
    assert redact(cfg) == cfg.replace('"Bearer abc123"', H)


def test_a_certificate_or_comment_over_several_lines_does_not_hide_the_settings_after_it():
    cfg = ('config firewall policy\n    edit 1\n        set comments "said \\"hi\\"\nold password was\nchanged"\n'
           '        set nat enable\n        set psksecret "a\\"\nb\\"\nc"\n        set status enable\n    next\nend\n')
    assert redact(cfg) == cfg.replace("password was", f"password {H}").replace('"a\\"\nb\\"\nc"', H)


@pytest.mark.parametrize("line,want", [
    ('snmp-server community ab"c ro', f"snmp-server community {H} ro"),
    ('   description "see https://bob:GTTlab123@192.0.2.8/x', f'   description "see https://bob:{H}@192.0.2.8/x'),
    ('snmp-server community "abc ro', f"snmp-server community {H} ro"),
])
def test_a_lone_quote_does_not_cost_the_rest_of_the_config(line, want):
    assert redact(f"{line}\ninterface Ethernet1\n   no shutdown\n") == f"{want}\ninterface Ethernet1\n   no shutdown\n"


def test_two_runs_with_rotated_secrets_commit_the_same_text():
    a = "snmp-server community One RO\nusername admin secret 9 $9$aaa\n"
    b = "snmp-server community Two RO\nusername admin secret 9 $9$bbb\n"
    assert redact(a) == redact(b)
    assert redact(a) != redact(a.replace(" RO", " RW"))   # the access level still shows a change


# ---- the profile and the snapshot run ----

def test_every_profile_redacts_its_config():
    for path in sorted(snapshot.PLATFORMS.glob("*.yaml")):
        prof = snapshot.load_profile(path.stem)
        first = prof["commands"][0]
        if path.stem == "nokia_sros":       # its first command is not the config
            assert first["redact"] is False
            continue
        assert first["redact"] is True, path.name
        redacted = [c["cmd"] for c in prof["commands"] if c["redact"]]
        assert redacted[0] == first["cmd"]
    ios = snapshot.load_profile("cisco_ios")
    assert [c["cmd"] for c in ios["commands"] if c["redact"]] == ["show running-config view full", "show startup-config"]
    vrp = snapshot.load_profile("huawei_vrp")
    assert "display saved-configuration" in [c["cmd"] for c in vrp["commands"] if c["redact"]]


PROFILE = r"""
netmiko_device_type: cisco_ios
invalid_markers: ["% Invalid input"]
uptime: {cmd: show version, regex: 'uptime is (.+)'}
commands:
  - cmd: show running-config
  - cmd: show lacp neighbor
  - cmd: show snmp community
    redact: true
redact_patterns:
  - pattern: '(snmp-server location ).*'
    replace: '\1<hidden>'
  - pattern: '(Community name: ).*'          # a marked show command's own form
    replace: '\1<hidden>'
"""

CONFIG = ("hostname r1\nsnmp-server community GTTlab123 RO\nsnmp-server location rack 4 secret room\n"
          "username admin secret 9 $9$abc$def\n")
LACP = "Port   Flags  Priority  Dev ID          Age  key  Key  Number  State\nGi1/0/1 SA    32768     0011.2233.4455  25s  0x0  0x1  0x101   0x3D\n"


class FakeConn:
    sent = []

    def __init__(self, **kw):
        pass

    def send_command(self, cmd, read_timeout=60):
        FakeConn.sent.append(cmd)
        return {"show version": "r1 uptime is 2 weeks\n", "show running-config": CONFIG,
                "show lacp neighbor": LACP,
                "show snmp community": "Community name: GTTlab123\nCommunity Index: cisco0\n"}.get(cmd, "x\n")

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    plat = tmp_path / "platforms"
    plat.mkdir()
    (plat / "testos.yaml").write_text(PROFILE, encoding="utf-8")
    monkeypatch.setattr(snapshot, "PLATFORMS", plat)
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeConn))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    repo = tmp_path / "snap"
    repo.mkdir()
    (repo / "inventory.yaml").write_text(
        "devices:\n  - {name: r1, host: 10.0.0.1, site: hq, device_type: testos, username: ro}\n", encoding="utf-8")
    args = types.SimpleNamespace(repo=str(repo), inventory=None, site=None, device=None, workers=1,
                                 health=False, no_state=True, full=False)
    return types.SimpleNamespace(repo=repo, args=args, tmp=tmp_path)


def take(lab, capsys):
    snapshot.run(lab.args)
    return json.loads(capsys.readouterr().out)


def committed(repo, path):
    return subprocess.run(["git", "-C", str(repo), "show", f"HEAD:{path}"], capture_output=True, text=True).stdout


def test_the_config_and_marked_show_commands_are_redacted_and_other_show_output_is_not(lab, capsys):
    take(lab, capsys)
    cfg = committed(lab.repo, "hq/r1/show-running-config.txt")
    assert "GTTlab123" not in cfg and "$9$abc" not in cfg
    assert "snmp-server community <hidden> RO" in cfg and "username admin secret 9 <hidden>" in cfg
    assert "snmp-server location <hidden>" in cfg            # the profile's own pattern
    assert committed(lab.repo, "hq/r1/show-lacp-neighbor.txt") == LACP    # 'key' is a column header here
    assert "GTTlab123" not in committed(lab.repo, "hq/r1/show-snmp-community.txt")


def test_a_new_repo_gets_no_history_warning(lab, capsys):
    rep = take(lab, capsys)
    assert rep["redaction"] == {"on": True}
    assert (lab.repo / snapshot.REDACTION_MARK).exists()


def test_the_first_redacted_run_on_an_old_repo_warns_that_history_holds_secrets(lab, capsys):
    subprocess.run(["git", "-C", str(lab.repo), "init", "-q"], check=True)
    (lab.repo / "old.txt").write_text("snmp-server community GTTlab123 RO\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(lab.repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(lab.repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "old"], check=True)
    first = take(lab, capsys)
    assert first["redaction"]["on"] is True
    assert "older commits" in first["redaction"]["history_warning"]
    assert committed(lab.repo, snapshot.REDACTION_MARK)          # the mark is committed with the run
    second = take(lab, capsys)
    assert second["redaction"] == {"on": True}                     # said once


def test_asked_config_commands_are_redacted(lab, capsys):
    path = lab.tmp / "asked.json"
    path.write_text(json.dumps({"devices": [{"device": "r1", "commands": ["show running-config | include snmp",
                                                                           "show lacp neighbor"]}]}), encoding="utf-8")
    FakeConn.sent = []
    args = types.SimpleNamespace(repo=str(lab.repo), inventory=None, workers=1, run_commands=str(path))
    snapshot.run_asked(args)
    capsys.readouterr()
    folder = lab.repo / "hq" / "r1"
    assert "GTTlab123" not in (folder / "show-running-config-include-snmp.txt").read_text(encoding="utf-8")
    assert (folder / "show-lacp-neighbor.txt").read_text(encoding="utf-8") == LACP


# Issue #124: 'show run' was saved with its secrets.
@pytest.mark.parametrize("cmd", ["show run", "show runn | include snmp", "show running", "show startup-config", "show start",
                                 "show archive config differences", "show tech", "show derived-config", "show der"])
def test_a_shortened_or_other_config_command_is_redacted_and_its_secret_never_committed(lab, capsys, monkeypatch, cmd):
    path = lab.tmp / "asked.json"
    path.write_text(json.dumps({"devices": [{"device": "r1", "commands": [cmd]}]}), encoding="utf-8")
    monkeypatch.setattr(FakeConn, "send_command",
                        lambda self, c, read_timeout=60: "hostname r1\nsnmp-server community GTTlab123 RO\n")
    snapshot.run_asked(types.SimpleNamespace(repo=str(lab.repo), inventory=None, workers=1, run_commands=str(path)))
    file = json.loads(capsys.readouterr().out)["saved"]["r1"][0]["file"]
    assert (lab.repo / "hq" / "r1" / file).read_text(encoding="utf-8") == "hostname r1\nsnmp-server community <hidden> RO\n"


@pytest.mark.parametrize("platform", sorted(p.stem for p in snapshot.PLATFORMS.glob("*.yaml")))
def test_every_shortening_of_every_profiles_config_command_is_redacted(platform):
    prof = snapshot.load_profile(platform)
    for c in prof["commands"]:
        head = c["cmd"].split("|")[0].split()[:2]
        if c["redact"] and len(head) == 2:
            for n in range(1, len(head[1]) + 1):
                assert snapshot.asked_redacts(f"{head[0]} {head[1][:n]}", prof), (platform, head, n)


@pytest.mark.parametrize("cmd", ["show snmp user", "show lacp neighbor", "show ip ssh", "show crypto map", "show version"])
def test_output_that_is_not_a_config_is_left_as_the_device_printed_it(cmd):
    assert not snapshot.asked_redacts(cmd, snapshot.load_profile("cisco_ios"))
