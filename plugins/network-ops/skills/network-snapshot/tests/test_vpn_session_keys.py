"""Live VPN keys never reach a saved file. A FortiGate with a tunnel up prints them in 'get vpn ipsec tunnel details',
which a health check saved as printed up to 0.4.6. Output here is HAND-WRITTEN with made-up keys. Offline."""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import snapshot  # noqa: E402
from devicefacts.mask import hide_session_keys  # noqa: E402

K = "0123456789abcdef"
DETAILS = f"""gateway
  name: 'to-hq'
  local-gateway: 198.51.100.10:0 (static)
  remote-gateway: 198.51.100.9:0 (static)
  rx  packets: 10  bytes: 840  errors: 0
  selectors
    name: 'to-hq'
    SA
      lifetime/rekey: 43200/42890
      mtu: 1422
      inbound
        spi: a1b2c3d4
        enc:  aes-cb  {K * 4}
        auth: sha384  {K * 6}
      outbound
        spi: 0f1e2d3c
        enc:  aes-cb  {K[::-1] * 4}
        auth: sha384  {K[::-1] * 6}
"""


@pytest.mark.parametrize("line, want", [
    (f"        enc:  aes-cb  {K * 4}", "        enc:  aes-cb  <hidden>"),
    (f"        enc:  aes-gc  {K * 4}{K[:8]}", "        enc:  aes-gc  <hidden>"),        # the layout of FortiOS 8.0.1
    (f"  enc: des {K}", "  enc: des <hidden>"),
    (f"  auth: sha1 {K * 2}01234567\r", "  auth: sha1 <hidden>\r"),
    (f"  dec: spi=a1b2c3d4 esp=aes key=32 {K * 4}", "  dec: spi=a1b2c3d4 esp=aes key=32 <hidden>"),
    (f"  SK_ei: {K}-{K}-{K}-{K}", "  SK_ei: <hidden>"),
    (f"  key 0x{K * 2}", "  key <hidden>"),
    (f"  enc: aes-gc {K * 4}\n        {K * 2}\n  spi: a1b2c3d4", "  enc: aes-gc <hidden>\n        <hidden>\n  spi: a1b2c3d4")])
def test_a_key_is_hidden_and_the_rest_of_the_line_stays(line, want):
    assert hide_session_keys(line) == want


@pytest.mark.parametrize("line", [
    "        spi: a1b2c3d4", f"  id/spi: 12 {K}/{K[::-1]}", "        auth:   null", "  enc: aes-cb", "  lifetime/rekey: 43200/42890",
    "Internet  192.0.2.7  12  0050.56ab.cdef  ARPA  Vlan10", "  dec:pkts/bytes=10/840, enc:pkts/bytes=10/1520",
    "Key data: 30820122 300D0609 2A864886 F70D0101", f"serial number {K * 2}"])
def test_other_values_stay(line):
    assert hide_session_keys(line) == line


class FakeConn:
    sent = []

    def __init__(self, **kw):
        pass

    def send_command(self, cmd, read_timeout=60):
        FakeConn.sent.append(cmd)
        return DETAILS if "tunnel" in cmd else f"output of {cmd}\n"

    def is_alive(self):
        return True

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    FakeConn.sent = []
    monkeypatch.setattr(snapshot, "connect", lambda prof, params: FakeConn())
    monkeypatch.setattr(snapshot.credentials.keyring, "get_password", lambda s, u: "pw")
    (tmp_path / "inventory.yaml").write_text(
        "devices:\n  - {name: fw-01, host: 192.0.2.1, site: hq, device_type: fortinet, username: ro}\n", encoding="utf-8")
    return tmp_path


def run(repo, capsys):
    snapshot.run(types.SimpleNamespace(repo=str(repo), inventory=None, site=None, device=None, workers=1, health=True))
    return json.loads(capsys.readouterr().out)


def no_keys(repo):
    held = [p for p in repo.rglob("*.*") if p.is_file() and ".git" not in p.parts
            and (K * 2 in (t := p.read_text(encoding="utf-8")) or K[::-1] * 2 in t)]
    assert not held


def test_a_health_check_never_asks_for_the_keys_and_saves_none(lab, capsys):
    got = run(lab, capsys)
    assert got["devices_ok"] == ["fw-01"] and "vpn_keys" not in got["redaction"]
    assert [c for c in FakeConn.sent if "tunnel" in c] == ["get vpn ipsec tunnel summary"]
    saved = (lab / ".snapshot" / "health" / "hq" / "fw-01" / "get-vpn-ipsec-tunnel-summary.txt").read_text(encoding="utf-8")
    assert "enc:  aes-cb  <hidden>" in saved and "spi: a1b2c3d4" in saved          # hidden even if a command prints them
    no_keys(lab)


def test_a_command_another_skill_asks_for_is_saved_without_keys():
    prof = snapshot.load_profile("fortinet")
    snapshot_connect, snapshot.connect = snapshot.connect, lambda prof, params: FakeConn()
    try:
        got = snapshot.collect_asked({"name": "fw-01", "host": "192.0.2.1", "username": "ro", "device_type": "fortinet"}, prof,
                                     "pw", ["get vpn ipsec tunnel name to-hq"])
    finally:
        snapshot.connect = snapshot_connect
    text, = got["files"].values()
    assert "<hidden>" in text and K * 2 not in text


def test_keys_an_older_version_saved_are_hidden_and_the_report_says_where(lab, capsys):
    run(lab, capsys)
    old = lab / ".snapshot" / "health" / "hq" / "fw-01" / "get-vpn-ipsec-tunnel-details.txt"
    asked = lab / "hq" / "fw-01" / "get-vpn-ipsec-tunnel-name-to-hq.txt"
    for path in (old, asked):
        path.write_text(DETAILS, encoding="utf-8")
    keys = run(lab, capsys)["redaction"]["vpn_keys"]
    assert keys["files"] == [".snapshot/health-prev/hq/fw-01/get-vpn-ipsec-tunnel-details.txt"] and old.parent.exists()
    assert keys["removed"] == ["hq/fw-01/get-vpn-ipsec-tunnel-name-to-hq.txt"] and not asked.exists()
    assert "earlier commits" in keys["warning"]
    no_keys(lab)
    head = subprocess.run(["git", "-C", str(lab), "grep", "-c", K * 2, "HEAD"], capture_output=True, text=True).stdout
    assert head == "" and "vpn_keys" not in run(lab, capsys)["redaction"]
