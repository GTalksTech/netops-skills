# Tests for tunnels with no encryption at all, and for what the whole-lab run of 2026-12-26 found on the page: the count in the
# headline, and SSH that only private addresses reach. Seam: the skill's own command. Offline, clock pinned. The routers and
# firewalls are HAND-WRITTEN, except fixtures/lab-v2, which is a lab router's saved output.
import re
from html import unescape
from pathlib import Path

import pytest

import pqc_lab as lab
from test_pqc_vpn import A, B, BRANCH, CFG, FW, HQ, audit, cisco, first, forti, make  # noqa: F401

GRE = "interface Tunnel0\n description to the far site\n ip address {inner} 255.255.255.252\n tunnel source GigabitEthernet1\n{to}"
VTY = "line vty 0 4\n access-class MGMT in vrf-also\n transport input ssh\n"
ACL = "ip access-list standard MGMT\n 10 permit 192.168.1.0 0.0.0.255\n"


def router(name, own, far, inner, extra="", more=""):
    """A router with one GRE tunnel and no VPN."""
    to = f" tunnel destination {far}\n" if far else " tunnel mode gre multipoint\n"
    return cisco(name, own, [], pq=False, extra=GRE.format(inner=inner, to=to) + more + extra)


def both(**kw):
    return {"hq_rtr": router(HQ, A, B, "10.0.1.1", **kw), "branch_rtr": router(BRANCH, B, A, "10.0.1.2", **kw)}


def words(got):
    page = Path(got["report"]["html"]).read_text(encoding="utf-8")
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", page)).split())


@pytest.fixture
def run(make, audit):  # noqa: F811
    def go(argv=(), **devices):
        code, got = audit(make(**devices), argv=argv)
        assert code == 0, got
        return got
    return go


def test_a_gre_tunnel_over_the_internet_is_the_first_thing_to_do(run):
    got = run(**both())
    row, = got["plain_tunnels"]                     # both ends are one tunnel
    assert row["between"] == f"{HQ} and {BRANCH}" and row["crosses"] == "yes" and "Tunnel0 has no IPsec" in row["why"]
    first = got["top_five"][0]
    assert first["what"] == f"Encrypt the tunnel between {HQ} and {BRANCH}" and "IPsec with IKEv2 on it now" in first["next_step"]
    assert "license of each end have to allow IPsec" in first["check_first"]
    assert got["verdict"].startswith("Not ready yet. 1 tunnel that crosses the internet or a carrier has no encryption at all. ")
    text = words(got)
    assert "Not encrypted" in text and "No VPN was found" not in text and f"tunnel destination {B}" in text
    row = lab.sheet(got)[0]
    assert (row["Status"], row["Devices"], row["Name"]) == ("Not encrypted", f"{HQ} and {BRANCH}", "Tunnel0") and "no IPsec" in row["Why it has this place"]
    assert row["Check first"] == first["check_first"]


@pytest.mark.parametrize("line", [" shutdown\n", " tunnel protection ipsec profile IPS\n", " tunnel mode sdwan\n"])
def test_a_tunnel_that_is_down_or_encrypted_is_not_named(run, line):
    assert run(hq_rtr=router(HQ, A, B, "10.0.1.1", extra=line))["plain_tunnels"] == []


def test_a_crypto_map_that_may_encrypt_it_is_said_and_nothing_is_claimed(run):
    more = "crypto map OLD 10 ipsec-isakmp\n set peer 203.0.113.99\ninterface GigabitEthernet2\n crypto map OLD\n"
    got = run(hq_rtr=router(HQ, A, B, "10.0.1.1", more=more))
    row, = got["plain_tunnels"]
    assert "A crypto map on the same device may encrypt it" in row["why"] and row["between"] == f"{HQ} and {B}"
    assert "tunnel" not in got["verdict"] and not any(i["what"].startswith("Encrypt") for i in got["top_five"])


def test_a_tunnel_between_private_addresses_is_listed_and_not_called_exposed(run):
    got = run(hq_rtr=router(HQ, "10.1.1.1", "10.2.2.2", "10.0.1.1"))
    row, = got["plain_tunnels"]
    assert row["crosses"] == "unknown" and "What it crosses is not known" in row["why"] and "tunnel" not in got["verdict"]


def test_many_tunnels_are_one_item(run):
    more = "".join(GRE.format(inner=f"10.0.{n}.1", to=f" tunnel destination 203.0.113.{n}\n").replace("Tunnel0", f"Tunnel{n}")
                   for n in range(20, 26))
    got = run(hq_rtr=router(HQ, A, B, "10.0.1.1", more=more))
    assert len(got["plain_tunnels"]) == 7 and [i["what"] for i in got["top_five"]][0].startswith("Encrypt 7 tunnels: ")
    assert sum(i["what"].startswith("Encrypt") for i in got["top_five"] + got["after_those"]) == 1


def test_a_fortigate_gre_tunnel_counts_unless_it_leaves_by_an_ipsec_tunnel(run):
    def gre(out):
        return ('config system gre-tunnel\n    edit "gre-hq"\n        set interface "' + out + f'"\n        set remote-gw {A}\n'
                f"        set local-gw {B}\n    next\nend\n")
    got = run(fw_01=forti(B, {}, nat=gre("wan1")), hq_rtr=router(HQ, A, B, "10.0.1.1"))
    row, = got["plain_tunnels"]
    assert set(row["tunnels"]) == {f"{FW} gre-hq", f"{HQ} Tunnel0"}


def test_a_fortigate_gre_tunnel_inside_ipsec_is_encrypted(run):
    gre = f'config system gre-tunnel\n    edit "g"\n        set interface "to-hq"\n        set remote-gw {A}\n    next\nend\n'
    assert run(fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}, nat=gre))["plain_tunnels"] == []


def test_the_tunnel_of_a_real_lab_router_is_named(tmp_path, monkeypatch, capsys):
    lab.serve(monkeypatch)
    _, got = lab.audit(monkeypatch, capsys, lab.network(tmp_path, only=(lab.LAB,)), lab.ssh())
    assert [t["between"] for t in got["plain_tunnels"]] == [f"{lab.LAB} and 198.51.100.6"]


# ---------- SSH that only private addresses reach ----------
@pytest.mark.parametrize("acl, vty, extra, answer", [
    (ACL, VTY, "", "no"),
    ("ip access-list extended MGMT\n 10 permit tcp host 10.1.1.5 any eq 22\n 20 deny ip any any log\n", VTY, "", "no"),
    ("access-list 10 permit 172.16.5.0 0.0.0.255\n", VTY.replace("MGMT", "10"), "", "no"),
    (ACL + " 20 permit any\n", VTY, "", "unknown"),
    (ACL + " 20 permit 8.8.8.0 0.0.0.255\n", VTY, "", "unknown"),
    ("ip access-list standard MGMT\n 10 permit 0.0.0.0 255.255.255.255\n", VTY, "", "unknown"),
    ("", VTY, "", "unknown"),                                                       # a list that is not defined lets everyone in
    (ACL, VTY.replace(" in vrf-also", " out"), "", "unknown"),
    (ACL, VTY + "line vty 5 15\n transport input ssh\n", "", "unknown"),           # another line is open
    (ACL, VTY, "interface GigabitEthernet3\n ipv6 address 2001:db8::1/64\n", "unknown")])
def test_ssh_is_inside_only_when_every_login_line_lets_in_private_addresses(make, first, acl, vty, extra, answer):  # noqa: F811
    files = cisco(HQ, A, [], pq=False, extra=extra + acl + vty)
    got = first(make(hq_rtr=files))[HQ]["management"]["ssh"]
    assert got["answer"] == answer, got
    if answer == "no":
        assert "private addresses only (access-class" in got["why"] and any("permit" in r["text"] for r in got["evidence"])


def test_certificates_are_not_counted_as_open_questions(tmp_path, monkeypatch, capsys):
    lab.serve(monkeypatch)
    _, got = lab.audit(monkeypatch, capsys, lab.network(tmp_path, only=(lab.LAB,)), lab.ssh())
    rest = [f for f in got["findings"] if f["status"] == "Unconfirmed" and f["use"] != "certificates"]
    assert f"{len(rest)} could not be confirmed" in got["verdict"]
    assert "Certificates and host keys can wait." in got["verdict"]


@lab.needs_excel
def test_the_workbook_and_the_page_count_the_same(tmp_path, monkeypatch, capsys):
    lab.serve(monkeypatch)
    _, got = lab.audit(monkeypatch, capsys, lab.network(tmp_path, only=(lab.LAB,)), lab.ssh())
    said = {r["Item"]: str(r["Value"]) for r in lab.sheet(got, "Summary")}
    for status in {f["status"] for f in got["findings"] if f["status"]}:
        certs, rest = (sum(f["status"] == status for f in got["findings"] if (f["use"] == "certificates") == c) for c in (True, False))
        assert said[status] == (f"{rest}, and {certs} for certificates and host keys" if certs else str(rest))


def test_a_tunnel_with_no_encryption_is_in_the_csv_files_too(run, monkeypatch):
    import tablefile
    monkeypatch.setattr(tablefile, "openpyxl", lambda: None)
    got = run(**both())
    assert "csv" in got["report"] and lab.sheet(got)[0]["Status"] == "Not encrypted"


def test_the_page_names_a_device_whose_certificates_it_could_not_read():
    import findings as fd
    import pqcreport
    open_ = {"use": "certificates", "status": fd.UNCONFIRMED}
    rep = {"date": "2026-12-26", "certificates": [{"name": "self", "device": HQ, "expires": None}],
           "findings": [{**open_, "device": HQ}, {**open_, "device": FW}]}
    assert f"One is listed in the workbook. None could be read from {FW}.</p>" in pqcreport._certificates(rep, "workbook")
