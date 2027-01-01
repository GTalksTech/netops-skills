"""Check Point Gaia: the real snapshot command against a fake SSH connection, judged by its JSON
report and the snapshot repo's commits. Outputs marked "doc example" are copied from Check Point's R82
guides (docs/health-check-research/checkpoint.md); the rest is made up, in the layout R82 prints.
Run: py -m pytest (repo root)."""
import json
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402

FOLDER = "hq/cp-gw-01"

# Header and set lines: doc example (R82 Gaia Administration Guide, "Working with System
# Configuration in Gaia Clish")
CONFIG = """#
# Configuration of mygaia
# Language version: 10.0v1
#
# Exported by admin on Mon Mar 19 15:06:22 2012
#
set hostname mygaia
set timezone Asia / Jerusalem
set password-controls min-password-length 6
set password-controls password-expiration never
set ipv6-state off
set snmp community public read-only
"""
# doc example (R82 Gaia Administration Guide, "Configuring IPv4 Static Routes in Gaia Clish")
ROUTES = """Codes: C - Connected, S - Static, R - RIP, B - BGP,
       O - OSPF IntraArea (IA - InterArea, E - External, N - NSSA)
       A - Aggregate, K - Kernel Remnant, H - Hidden, P - Suppressed
S      0.0.0.0/0          via 192.168.3.1, eth0, cost 0, age 164115
S      192.0.2.100        is a blackhole route
"""
INTERFACES = """Interface eth0
    state on
    link-state link up
    mtu 1500
    ipv4-address 192.0.2.10/24
Statistics:
TX bytes:1000 packets:10 errors:0 dropped:0 overruns:0 carrier:0
RX bytes:2000 packets:20 errors:0 dropped:0 overruns:0 frame:0
"""
# doc example (R82.20 Gaia Administration Guide, "Expert Mode"; the numbers are placeholders there)
VERSION = """Product version Check Point Gaia R82.20
OS build 123
OS kernel version 456
OS edition 64-bit
"""


class FakeGaia:
    """A Gaia SSH session. shell 'clish' answers show commands; 'bash' is an account whose login
    shell is expert mode, where a clish command does not exist."""
    shell = "clish"
    sent = []
    params = {}
    outputs = {}
    prompt = "mygaia> "

    def __init__(self, **params):
        FakeGaia.params = params

    def send_command(self, cmd, read_timeout=60, expect_string="mygaia"):
        """Like Netmiko: the output grows as it arrives, and reading stops at the first match. By
        default that is the device's name, anywhere."""
        FakeGaia.sent.append(cmd)
        if self.shell == "bash":
            return f"-bash: {cmd.split()[0]}: command not found\n"
        got = "\n"
        for piece in (FakeGaia.outputs.get(cmd, f"output of {cmd}\n") + FakeGaia.prompt).splitlines(keepends=True):
            for part in (piece.rstrip("\n"), piece[len(piece.rstrip("\n")):]):
                got += part
                found = re.search(expect_string, got)
                if found:
                    return got[1:found.start() + 1].rstrip("\n") + "\n"
        raise TimeoutError(f"no prompt after {cmd}")

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def gaia(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=FakeGaia))
    monkeypatch.setenv("NETOPS_SECRET_RO", "pw")
    monkeypatch.setattr(FakeGaia, "shell", "clish")
    monkeypatch.setattr(FakeGaia, "sent", [])
    monkeypatch.setattr(FakeGaia, "outputs", {
        "show uptime": " 21 days 6 hours 8 minutes\n",
        "show configuration": CONFIG, "show version all": VERSION, "show route": ROUTES,
        "show interfaces all": INTERFACES})
    (tmp_path / "inventory.yaml").write_text(
        "devices:\n  - {name: cp-gw-01, host: 192.0.2.10, site: hq, device_type: checkpoint_gaia, username: ro}\n",
        encoding="utf-8")
    return types.SimpleNamespace(repo=tmp_path, args=types.SimpleNamespace(
        repo=str(tmp_path), inventory=None, site=None, device=None, workers=1, health=True))


def take(gaia, capsys):
    snapshot.run(gaia.args)
    return json.loads(capsys.readouterr().out)


def committed(gaia, name):
    return subprocess.run(["git", "-C", str(gaia.repo), "show", f"HEAD:{FOLDER}/{name}"],
                          capture_output=True, text=True, encoding="utf-8").stdout


def test_a_snapshot_commits_config_version_hotfixes_interfaces_routes_and_neighbors(gaia, capsys):
    rep = take(gaia, capsys)
    assert rep["devices_ok"] == ["cp-gw-01"] and not rep["failures"]
    assert "set hostname mygaia" in committed(gaia, "show-configuration.txt")
    assert "Check Point Gaia R82.20" in committed(gaia, "show-version-all.txt")
    for name in ("show-installer-packages-installed.txt", "show-installer-cpinfo.txt",
                 "show-interfaces-all.txt", "show-route.txt", "show-lldp-peers.txt", "show-ospf-neighbors.txt",
                 "show-bgp-peers.txt"):
        assert committed(gaia, name), name
    assert "show-arp-dynamic-all.txt" in rep["state"]["cp-gw-01"]["files"]
    assert {"show-sysenv-all.txt", "show-interfaces-all.txt", "show-ntp-current.txt",
            "show-syslog-logs.txt",
            "show-security-gateway-memory-statistics.txt", "show-license-status.txt"} <= set(rep["health"]["cp-gw-01"]["files"])
    assert rep["health"]["cp-gw-01"]["uptime_s"] == 21 * 86400 + 6 * 3600 + 8 * 60


def test_only_read_commands_are_sent_and_expert_mode_is_never_entered(gaia, capsys):
    gaia.args.full = True
    take(gaia, capsys)
    assert FakeGaia.sent and all(c.startswith("show ") for c in FakeGaia.sent)
    # 'reset' matters on Gaia: 'show cluster failover reset count' clears a counter
    words = {w for c in FakeGaia.sent for w in c.lower().split()}
    assert not words & {"expert", "bash", "cphaprob", "cpstat", "reset", "set"}
    assert FakeGaia.params["device_type"] == "checkpoint_gaia"
    assert "secret" not in FakeGaia.params              # no expert password is ever handed over


def test_an_account_that_lands_in_expert_mode_saves_nothing(gaia, capsys, monkeypatch):
    monkeypatch.setattr(FakeGaia, "shell", "bash")
    rep = take(gaia, capsys)
    assert "show configuration" in rep["unsupported_commands"]["cp-gw-01"]
    assert "cp-gw-01" not in rep["changed"]


def test_a_command_gaia_refuses_is_reported_not_saved(gaia, capsys):
    # error code and wording: Check Point sk41560 (title)
    FakeGaia.outputs["show lldp peers"] = "CLINFR0329  Invalid command:'show lldp peers'.\n"
    rep = take(gaia, capsys)
    assert rep["unsupported_commands"]["cp-gw-01"] == ["show lldp peers"]
    assert not committed(gaia, "show-lldp-peers.txt")


def test_a_quiet_gateway_commits_nothing_and_a_real_change_shows(gaia, capsys):
    take(gaia, capsys)
    FakeGaia.outputs.update({
        "show configuration": CONFIG.replace("Mon Mar 19 15:06:22 2012", "Tue Mar 20 09:00:00 2012"),
        "show route": ROUTES.replace("age 164115", "age 2"),
        "show interfaces all": INTERFACES.replace("bytes:1000 packets:10", "bytes:999999 packets:9999")})
    quiet = take(gaia, capsys)
    assert quiet["commit"] is None and quiet["unchanged"] == ["cp-gw-01"]
    FakeGaia.outputs["show route"] = ROUTES.replace("192.168.3.1", "192.168.3.2")
    FakeGaia.outputs["show interfaces all"] = INTERFACES.replace("link up", "no link")
    assert sorted(take(gaia, capsys)["changed"]["cp-gw-01"]) == ["M show-interfaces-all.txt", "M show-route.txt"]


# (config line in Check Point's documented syntax with a planted value, the line as committed)
SECRETS = [
    ("set user admin password-hash $6$SALT$PLANTED", "set user admin password-hash <hidden>"),
    ("set expert-password-hash $1$SALT$PLANTED", "set expert-password-hash <hidden>"),
    ("set grub2-password-hash grub.pbkdf2.sha512.10000.PLANTED", "set grub2-password-hash <hidden>"),
    ("set snmp community PLANTED read-only", "set snmp community <hidden> read-only"),
    ("set snmp community 731 read-only", "set snmp community <hidden> read-only"),
    ("add snmp traps receiver 192.0.2.50 version v2 community PLANTED",
     "add snmp traps receiver 192.0.2.50 version v2 community <hidden>"),
    ("add snmp usm user mon security-level authPriv auth-pass-phrase-hashed PLANTED privacy-pass-phrase-hashed "
     "PLANTED privacy-protocol AES authentication-protocol SHA256",
     "add snmp usm user mon security-level authPriv auth-pass-phrase-hashed <hidden> privacy-pass-phrase-hashed "
     "<hidden> privacy-protocol AES authentication-protocol SHA256"),
    ("add snmp usm user mon security-level authPriv auth-pass-phrase PLANTED privacy-pass-phrase PLANTED "
     "privacy-protocol AES", "add snmp usm user mon security-level authPriv auth-pass-phrase <hidden> "
     "privacy-pass-phrase <hidden> privacy-protocol AES"),
    ("add aaa radius-servers priority 1 host 192.0.2.9 port 1812 secret PLANTED timeout 3",
     "add aaa radius-servers priority 1 host 192.0.2.9 port 1812 secret <hidden> timeout 3"),
    ("add aaa tacacs-servers priority 1 server 192.0.2.9 key 731 timeout 5",
     "add aaa tacacs-servers priority 1 server 192.0.2.9 key <hidden> timeout 5"),
    ("add pppoe client id 1 interface eth0 user-name isp password 731 use-peer-dns on",
     "add pppoe client id 1 interface eth0 user-name isp password <hidden> use-peer-dns on"),
    ("add pppoe client id 1 interface eth0 user-name isp password_hash  PLANTED= use-peer-dns on",
     "add pppoe client id 1 interface eth0 user-name isp password_hash  <hidden> use-peer-dns on"),
    ("set cloning-group password PLANTED", "set cloning-group password <hidden>"),
    ("add backup-scheduled name Daily scp path /b ip 192.0.2.7 username bk password PLANTED",
     "add backup-scheduled name Daily scp path /b ip 192.0.2.7 username bk password <hidden>"),
    ("add backup-scheduled name S3 aws region r bucket b path /b access-key PLANTED secret-access-key PLANTED",
     "add backup-scheduled name S3 aws region r bucket b path /b access-key <hidden> secret-access-key <hidden>"),
    ("add backup-scheduled name Az azure storage s container c path /b sas-token sv=1&sig=PLANTED",
     "add backup-scheduled name Az azure storage s container c path /b sas-token <hidden>"),
    ('set ospf interface eth1 authtype simple "PLANTED"', "set ospf interface eth1 authtype simple <hidden>"),
    ("set vrrp interface eth1 authtype simple PLANTED", "set vrrp interface eth1 authtype simple <hidden>"),
    ("set ipsec-routing spi 256 ah algorithm sha1 key PLANTED", "set ipsec-routing spi 256 ah algorithm sha1 key <hidden>"),
    ("set isis authentication mode simple encrypted-secret PLANTED level 1",
     "set isis authentication mode simple encrypted-secret <hidden> level 1"),
    ('set ip-reachability-detection bfd address 192.0.2.3 authtype sha1 key 1 hex-secret "PLANTED"',
     "set ip-reachability-detection bfd address 192.0.2.3 authtype sha1 key 1 hex-secret <hidden>"),
    ('set ip-reachability-detection bfd address 192.0.2.3 authtype sha1 key 1 secret "PLANTED two PLANTED"',
     "set ip-reachability-detection bfd address 192.0.2.3 authtype sha1 key 1 secret <hidden>"),
    ('set ospf interface eth1 authtype cryptographic key 1 algorithm hmac-sha-256 secret "PLANTED"',
     "set ospf interface eth1 authtype cryptographic key 1 algorithm hmac-sha-256 secret <hidden>"),
    ("set bgp external remote-as 64500 peer 192.0.2.1 authtype md5 secret PLANTED",
     "set bgp external remote-as 64500 peer 192.0.2.1 authtype md5 secret <hidden>"),
    ("set isis authentication mode md5 key 7 encrypted-secret PLANTED level 1",
     "set isis authentication mode md5 key 7 encrypted-secret <hidden> level 1"),
    ("add backup-scheduled name S3 aws region r bucket b path /b access-key PLANTED secret-access-key PLANTED security-token PLANTED",
     "add backup-scheduled name S3 aws region r bucket b path /b access-key <hidden> secret-access-key <hidden> security-token <hidden>"),
    ("set snapshot-scheduled settings snapshot-name-prefix n target ftp path /s/ ip 192.0.2.7 username bk password PLANTED",
     "set snapshot-scheduled settings snapshot-name-prefix n target ftp path /s/ ip 192.0.2.7 username bk password <hidden>"),
    ("set snapshot-scheduled settings snapshot-name-prefix n target scp path /s/ ip 192.0.2.7 username bk password-hash PLANTED",
     "set snapshot-scheduled settings snapshot-name-prefix n target scp path /s/ ip 192.0.2.7 username bk password-hash <hidden>"),
    ("set user kim newpass PLANTED", "set user kim newpass <hidden>"),
    ("set lcd access restricted password PLANTED", "set lcd access restricted password <hidden>"),
    # forms seen on R82 that the guides don't show
    ("add aaa radius-servers priority 1 host 192.0.2.9 port 1812 secret-hashed PLANTED timeout 3",
     "add aaa radius-servers priority 1 host 192.0.2.9 port 1812 secret-hashed <hidden> timeout 3"),
    ("add backup-scheduled name Az azure storage s container c path /b sas_token sv=1&sig=PLANTED",
     "add backup-scheduled name Az azure storage s container c path /b sas_token <hidden>"),
    ("set security-gateway cloud-mgmt-service on auth-token PLANTED ip 192.0.2.5",
     "set security-gateway cloud-mgmt-service on auth-token <hidden> ip 192.0.2.5"),
    ("add mcvr vrid 9 priority 100 priority-delta 10 hello-interval 1 authtype simple password already_scrambled_PLANTED=_000",
     "add mcvr vrid 9 priority 100 priority-delta 10 hello-interval 1 authtype simple password <hidden>"),
    ("set ospf instance default interface eth1.9 authtype simple already_scrambled_PLANTED=_000",
     "set ospf instance default interface eth1.9 authtype simple <hidden>"),
    ("set ospf instance default interface eth1 authtype cryptographic key 1 algorithm md5 secret already_scrambled_PLANTED=_0",
     "set ospf instance default interface eth1 authtype cryptographic key 1 algorithm md5 secret <hidden>"),
    ("set rip interface eth2 authtype md5 secret already_scrambled_PLANTED==_0 ",
     "set rip interface eth2 authtype md5 secret <hidden>"),
    ("add snmp traps receiver 192.0.2.50 community PLANTED version v2",
     "add snmp traps receiver 192.0.2.50 community <hidden> version v2"),
    # a job is any Linux command line, so all of it is hidden
    ('add cron job b command "curl -u bk:PLANTED https://192.0.2.7/up" recurrence daily time 01:00',
     "add cron job b command <hidden> recurrence daily time 01:00"),
]


def test_every_secret_form_gaia_documents_is_hidden_in_the_commit(gaia, capsys):
    FakeGaia.outputs["show configuration"] = CONFIG + "\n".join(s for s, _ in SECRETS) + "\nset hostname last-line\n"
    take(gaia, capsys)
    lines = committed(gaia, "show-configuration.txt").splitlines()
    assert "PLANTED" not in "\n".join(lines) and not any("731" in l or l.endswith(" public") for l in lines)
    for line, want in SECRETS:
        assert want in lines, line
    assert lines[-1] == "set hostname last-line"        # nothing after a secret is dropped
    # settings that only talk about passwords stay readable
    assert "set password-controls min-password-length 6" in lines
    assert "set password-controls password-expiration never" in lines


def test_a_bgp_community_in_a_route_map_is_not_a_secret(gaia, capsys):
    line = "set routemap in id 10 match community 65001 as 7 on"
    FakeGaia.outputs["show configuration"] = CONFIG + line + "\n"
    take(gaia, capsys)
    assert line in committed(gaia, "show-configuration.txt").splitlines()
    FakeGaia.outputs["show configuration"] = CONFIG + line.replace("65001", "65002") + "\n"
    assert take(gaia, capsys)["changed"]["cp-gw-01"] == ["M show-configuration.txt"]


def test_one_line_of_config_asked_for_later_is_redacted_too(gaia, capsys, tmp_path):
    FakeGaia.outputs["show configuration snmp"] = "set snmp community PLANTED read-only\n"
    asked = tmp_path / "asked.json"
    asked.write_text(json.dumps({"devices": [{"device": "cp-gw-01", "commands": ["show configuration snmp"]}]}),
                     encoding="utf-8")
    snapshot.run_asked(types.SimpleNamespace(repo=str(gaia.repo), inventory=None, workers=1, run_commands=str(asked)))
    capsys.readouterr()
    saved = (gaia.repo / FOLDER / "show-configuration-snmp.txt").read_text(encoding="utf-8")
    assert saved == "set snmp community <hidden> read-only\n"


# ---------- what an R82 gateway printed differently from the guides (values made up) ----------

@pytest.mark.parametrize("prompt", ["mygaia> ", "mygaia>", "mygaia:0> ", "mygaia [Xact]> ", "[Global] mygaia-ch01-01> "])
def test_the_config_is_saved_whole_though_it_holds_the_device_name(gaia, capsys, monkeypatch, prompt):
    monkeypatch.setattr(FakeGaia, "prompt", prompt)
    rep = take(gaia, capsys)
    assert not rep["command_errors"]
    assert committed(gaia, "show-configuration.txt").splitlines()[-1] == "set snmp community <hidden> read-only"


@pytest.mark.parametrize("text, seconds", [(" 47 minutes\n", 2820), (" 1 day 2 hours 3 minutes\n", 93780)])
def test_uptime_is_read_in_words(gaia, capsys, text, seconds):
    FakeGaia.outputs["show uptime"] = text
    assert take(gaia, capsys)["health"]["cp-gw-01"]["uptime_s"] == seconds


TIMERS = {
    "show lldp peers": ("""Interface:    eth1, via: LLDP, RID: 1, Time: 0 day, 00:44:50
  Chassis:
    SysName:      edge-sw
    PortDescr:    TO-FW
    TTL:          120
""", [("0 day, 00:44:50", "12 days, 01:02:03")], ("edge-sw", "core-sw")),
    "show ospf neighbors": ("""Neighbor ID       Pri   State          Dead    Address           Interface         Errors
10.9.255.2        1     FULL/BDR       36      10.9.0.2          10.9.0.1          0
""", [("36  ", "4   "), ("10.9.0.1          0", "10.9.0.1          12")], ("FULL/BDR", "INIT/BDR")),
    "show bgp peers": ("""PeerID           AS           Routes  ActRts  State             InUpds  OutUpds  Uptime
10.9.0.2         64999        7       5       Established       31      12       00:14:30
""", [("31      12       00:14:30", "440     139      1d02h")], ("Established", "Active")),
    "show ospf neighbors ": ("""10.9.255.3        1     2WAY/DROTHER   36      10.9.0.3          10.9.0.1          0
""", [("36  ", "4   ")], ("2WAY/DROTHER", "FULL/DROTHER")),
    "show bgp peers ": ("""10.9.0.2         65000.1      7       5       Established       31      12       00:14:30
""", [("31      12       00:14:30", "440     139      1d02h")], ("Established", "Active")),
    "show installer packages installed": ("""**   ***************************************************** **
**       Checking for new available packages is in progress  **
**   ***************************************************** **
Check_Point_R82_JUMBO_T91.tgz    Installed
""", [("Checking for new available packages is in progress", "Connection error. Packages list might be incomplete")],
        ("T91", "T103")),
}


@pytest.mark.parametrize("cmd", TIMERS)
def test_timers_and_counters_are_no_change_and_a_real_change_is(gaia, capsys, cmd):
    text, moves, (was, now) = TIMERS[cmd]
    cmd = cmd.strip()
    FakeGaia.outputs[cmd] = text
    take(gaia, capsys)
    later = text
    for a, b in moves:
        assert a in later
        later = later.replace(a, b)
    FakeGaia.outputs[cmd] = later
    assert take(gaia, capsys)["commit"] is None
    FakeGaia.outputs[cmd] = later.replace(was, now)
    assert take(gaia, capsys)["changed"]["cp-gw-01"] == ["M " + snapshot.slug(cmd)]


@pytest.mark.parametrize("cmd, answer", [
    # what an account without uid 0 gets. The first one's config also lacks lines
    ("show configuration", CONFIG + "I/O error : Permission denied\nset hostname mygaia\n"),
    ("show cluster state", "/tmp/.CPprofile.sh: line 1: /opt/CPshrd/scripts/cpprofile_functions.sh: Permission denied\n"),
    ("show cluster state", "Local host is not a FireWall-1 module\n")])
def test_half_an_answer_from_a_weak_account_is_rejected_not_saved(gaia, capsys, cmd, answer):
    FakeGaia.outputs[cmd] = answer
    assert take(gaia, capsys)["unsupported_commands"]["cp-gw-01"] == [cmd]
    assert not committed(gaia, snapshot.slug(cmd))


def test_r82_10_cluster_and_syslog_errors_are_rejected_not_saved(gaia, capsys):
    # R82.10: "cluster_pro  " is two spaces, and the log path is quoted
    FakeGaia.outputs.update({
        "show cluster state":
            "/bin/cphaprob_start: line 10: /tmp/.CPprofile.sh: No such file or directory\n"
            "cluster_pro  Failed to show cluster state.\n",
        "show cluster failover":
            "/bin/cphaprob_start: line 10: /tmp/.CPprofile.sh: No such file or directory\n"
            "cluster_pro  Failed to show cluster failover history.\n",
        "show syslog logs": "cat: '/var/log/messages*': No such file or directory\n"})
    rep = take(gaia, capsys)
    assert rep["unsupported_commands"].get("cp-gw-01") == ["show cluster state"]
    assert rep["health"]["cp-gw-01"]["rejected"] == ["show cluster failover", "show syslog logs"]
    assert not committed(gaia, "show-cluster-state.txt")
    health_dir = Path(rep["health"]["cp-gw-01"]["dir"])
    assert not (health_dir / "show-cluster-failover.txt").exists()
    assert not (health_dir / "show-syslog-logs.txt").exists()


def test_a_rejected_config_warns_and_is_not_counted_as_ok(gaia, capsys):
    FakeGaia.outputs["show configuration"] = CONFIG + "I/O error : Permission denied\n"
    rep = take(gaia, capsys)
    assert "show configuration was rejected" in rep["warnings"]["cp-gw-01"]
    assert "accounts.md" in rep["warnings"]["cp-gw-01"]
    msg = subprocess.run(["git", "-C", str(gaia.repo), "log", "-1", "--format=%s"],
                         capture_output=True, text=True, encoding="utf-8").stdout.strip()
    assert msg.endswith("0 ok, 0 failed, 1 with rejected config")


def test_a_gateway_that_is_no_cluster_and_runs_no_routing_is_no_data(gaia, capsys):
    FakeGaia.outputs.update({"show cluster state": "HA module not started.\nThis gateway not configured as cluster\n",
                             "show ospf neighbors": "RTGRTG0019  OSPF is not configured.\n",
                             "show bgp peers": "BGP: Local Autonomous System is not configured.\n"})
    rep = take(gaia, capsys)
    assert set(rep["no_data_commands"]["cp-gw-01"]) == {"show cluster state", "show ospf neighbors", "show bgp peers"}


def test_unset_limits_of_a_scheduled_snapshot_are_never_saved(gaia, capsys):
    """What R82 prints for a scheduled snapshot's unset limits changes on every run."""
    line = "set snapshot-scheduled retention-policy max-snapshots-to-keep "
    settings = "set snapshot-scheduled settings snapshot-name-prefix n target ftp ip 192.0.2.7 username bk password *** \n"
    FakeGaia.outputs["show configuration"] = CONFIG + settings + line + "first-text  \n" + line.replace("max", "min") + "2  \n"
    take(gaia, capsys)
    saved = committed(gaia, "show-configuration.txt")
    assert "first-text" not in saved and "min-snapshots-to-keep 2" in saved and "snapshot-name-prefix n" in saved
    FakeGaia.outputs["show configuration"] = CONFIG + settings + line + "other-text  \n" + line.replace("max", "min") + "2  \n"
    assert take(gaia, capsys)["commit"] is None


@pytest.mark.parametrize("line", [s for s, _ in SECRETS if any(k in s for k in (" password-hash ", "pass-phrase", "authtype simple"))])
def test_a_quoted_line_hides_them_a_second_time(line):
    from devicefacts.mask import redact
    assert "PLANTED" not in redact(line)            # a file from before the snapshot hid it, quoted in a report


def test_syslog_near_the_512_kib_limit_warns_that_it_may_be_cut(gaia, capsys, monkeypatch):
    # FakeGaia.send_command scans the whole answer for the prompt on every piece, which is too
    # slow at 512 KiB. Answer this one command directly.
    real = FakeGaia.send_command

    def send_command(self, cmd, read_timeout=60, expect_string="mygaia"):
        if cmd == "show syslog logs":
            FakeGaia.sent.append(cmd)
            return FakeGaia.outputs[cmd]
        return real(self, cmd, read_timeout=read_timeout, expect_string=expect_string)

    monkeypatch.setattr(FakeGaia, "send_command", send_command)
    # the saved file keeps one trailing newline, so these are 523264 and 523263 bytes
    FakeGaia.outputs["show syslog logs"] = "x" * 523263 + "\n"
    rep = take(gaia, capsys)
    saved = Path(rep["health"]["cp-gw-01"]["dir"]) / "show-syslog-logs.txt"
    assert saved.stat().st_size == 523264
    assert rep["health"]["cp-gw-01"]["syslog_warning"] == (
        "syslog output is 523264 bytes, near the 512 KiB where it appears to stop: the newest entries may be missing")
    assert "warnings" not in rep
    FakeGaia.outputs["show syslog logs"] = "x" * 523262 + "\n"
    rep = take(gaia, capsys)
    assert (Path(rep["health"]["cp-gw-01"]["dir"]) / "show-syslog-logs.txt").stat().st_size == 523263
    assert "syslog_warning" not in rep["health"]["cp-gw-01"]
