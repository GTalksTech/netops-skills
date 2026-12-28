# Tests for a FortiGate VPN that no firewall policy uses: it does not come up, so the report and the change plan say to find
# out whether it is still needed first. Seam: the skill's own command, on HAND-WRITTEN output of test_pqc_vpn.py's firewall.
# Offline, clock pinned.
import pytest

import pqc_lab as lab
from test_pqc_change_plan import ask, clients, plan, words  # noqa: F401
from test_pqc_change_plan import page_of as plan_page
from test_pqc_ssl_vpn import OFF_BOTH, items
from test_pqc_vpn import C, FW, B, audit, forti, fw_end, make, page_of, vpns  # noqa: F401

T, OTHER = "to-payroll", "192.0.2.10"
SAYS = f"No firewall policy on {FW} uses {T}"


def policy(src='"lan"', dst='"wan1"', more="", n=1):
    return (f'    edit {n}\n        set name "rule-{n}"\n        set srcintf {src}\n        set dstintf {dst}\n        set action accept\n'
            f"{more}    next\n")


def table(*entries, name="firewall policy"):
    return f"config {name}\n{''.join(entries)}end\n"


ROUTE = f'config router static\n    edit 1\n        set device "{T}"\n    next\nend\n'
LAN = table(policy())


def run(make, audit, show, tunnels=(T,)):  # noqa: F811
    files = forti(B, {t: (C if t == T else OTHER, f"10.9.{n}.2", f"10.9.{n}.1") for n, t in enumerate(tunnels)}, one="none", two="none")
    files["show.txt"] += show
    repo = make(fw_01=files)
    code, got = audit(repo, *[fw_end(f"{t} to {C if t == T else OTHER}", "none", "none", OFF_BOTH) for t in tunnels])
    assert code == 0, got
    return repo, got


def first(got):
    return " ".join(i["check_first"] or "" for i in items(got) if "vpn" in "".join(i["keys"]))


def test_a_vpn_no_policy_uses_is_said_before_the_step(make, audit):  # noqa: F811
    _, got = run(make, audit, LAN + ROUTE)
    assert SAYS in first(got) and "whether it is still needed" in first(got) and len(first(got).split()) < 45
    page = page_of(got)
    assert page.index(SAYS) < page.index("Do:</strong>")
    row = next(r for r in lab.sheet(got) if r["Use of encryption"] == "VPN")
    assert SAYS in row["Check first"]
    assert vpns(got)[0]["vpn"]["no_policy"] == [{"device": FW, "tunnel": T}]


@pytest.mark.parametrize("show", [
    table(policy(dst=f'"wan1" "{T}"')),
    table(policy(src=f'"{T}"', more="        set status disable\n")),
    table(policy(), policy(src='"any"', n=2)),
    table(policy(more=f'        set action ipsec\n        set vpntunnel "{T}"\n')),
    LAN + f'config system zone\n    edit "vpns"\n        set interface "wan2" "{T}"\n    next\nend\n',
    LAN + f'config system sdwan\n    config members\n        edit 1\n            set interface "{T}"\n        next\n    end\nend\n',
    LAN + table(policy(src=f'"{T}"'), name="firewall policy6"),
    f'config vdom\nedit root\n{table(policy(dst=chr(34) + T + chr(34)))}end\n'])
def test_nothing_is_said_when_something_may_use_the_vpn(make, audit, show):  # noqa: F811
    _, got = run(make, audit, show)
    assert "No firewall policy" not in first(got) and not vpns(got)[0]["vpn"]["no_policy"]


@pytest.mark.parametrize("show", ["", table(), LAN.removesuffix("end\n"), LAN.removesuffix("    next\nend\n")])
def test_nothing_is_said_when_the_policies_are_not_saved_whole(make, audit, show):  # noqa: F811
    _, got = run(make, audit, show)
    assert "No firewall policy" not in first(got)


@pytest.mark.parametrize("show", [
    table(policy(more=f'        set comments "was for {T}"\n')), table(policy(more=f'        set comments "{T}"\n')),
    table(policy(dst=f'"{T}-2"')), table(policy(more=f'        set comments "old:\nset dstintf "{T}"\n"\n')),
    f'config vdom\nedit root\n{LAN}end\n'])
def test_a_name_in_a_comment_or_a_longer_name_is_not_a_use(make, audit, show):  # noqa: F811
    _, got = run(make, audit, show)
    assert SAYS in first(got)


def test_only_the_unused_one_of_two_vpns_is_named(make, audit):  # noqa: F811
    _, got = run(make, audit, table(policy(dst='"to-lab"')), tunnels=(T, "to-lab"))
    assert SAYS in first(got) and "to-lab" not in first(got)


def test_a_change_plan_for_it_warns_too(make, audit, ask):  # noqa: F811
    repo, _ = run(make, audit, LAN)
    got = ask(repo)
    assert got["status"] == "write" and [w for w in got["item"]["warnings"] if SAYS in w]
