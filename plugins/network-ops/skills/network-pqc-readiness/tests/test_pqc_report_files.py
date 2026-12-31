# Tests for the one-page report and the workbook (issue #116). Seam: the skill's own command, on
# test_pqc_vpn.py's HAND-WRITTEN routers and firewall and the lab router of pqc_lab.py. The neighbor output
# below is hand-written too, in the shape of Cisco's "show cdp neighbors detail" and "show lldp neighbors
# detail". Offline, clock pinned.
import contextlib
import io
import json
import re
import sys
from html import unescape
from pathlib import Path

import pytest

import pqc_lab as lab
from test_pqc_change_plan import plan  # noqa: F401
from test_pqc_vpn import A, B, C, CFG, FW, HQ, OFF, audit, cisco, end, forti, fw_end, make, two_routers  # noqa: F401

CDP, LLDP = "show-cdp-neighbors-detail.txt", "show-lldp-neighbors-detail.txt"
HEADINGS = ["Your VPNs", "Do these first", "After those", "Nothing to change here", "Seen but not audited", "What this audit could not check"]
SSH_LINE = "ip ssh version 2"


def page(got):
    return Path(got["report"]["html"]).read_text(encoding="utf-8")


def words(got):
    text = re.sub(r"<style>.*?</style>", "", page(got), flags=re.S)
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", text)).split())


def section(got, heading):
    """The words of one section of the page."""
    text = page(got).split(f"<h2>{heading}</h2>")[1].split("<h2>")[0]
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", text)).split())


def near(name, platform="cisco C9300-48P", says="Router Switch IGMP", port="GigabitEthernet1", ip="10.77.0.1"):
    return (f"-------------------------\nDevice ID: {name}\nEntry address(es):\n  IP address: {ip}\n"
            f"Platform: {platform},  Capabilities: {says}\nInterface: {port},  Port ID (outgoing port): Gi0/1\n\n")


def switch(name, **files):
    """A small switch with SSH on."""
    return {CFG: f"hostname {name}\n{SSH_LINE}\n", "show-ip-ssh.txt": lab.KEX + "\n",
            "show-version.txt": "Cisco IOS XE Software, Version 17.12.4\n", **files}


def ssh(device, **fields):
    return lab.ssh(device, **{"support": lab.support("17.12.4"), **fields})


def fine(device):
    """Answers that leave nothing to do: every use of a switch is off, with proof."""
    return [{"device": device, "use": u, "answer": "not in use", "reasoning": "None of the words is there.",
             "absent": [{"file": CFG, "text": "words that are not there"}]}
            for u in ("vpn", "ssh", "web_admin", "macsec", "wifi_login", "wired_login", "snmpv3", "routing_auth", "ntp_auth",
                      "server_connections", "tls_inspection", "control_connections", "certificates")]


@pytest.fixture
def two_vpns(make, audit):  # noqa: F811
    """hq-rtr with a VPN to fw-01 and one to an address outside the inventory. Neither has a neighbor list."""
    repo = make(hq_rtr=cisco(HQ, A, [(10, B, "10.9.0.1"), (20, C, "10.8.0.1")], pq=False),
                fw_01=forti(B, {"to-hq": (A, "10.9.0.2", "10.9.0.1")}))
    code, got = audit(repo, end(HQ, f"Tunnel10 to {B}", **OFF), end(HQ, f"Tunnel20 to {C}", **OFF), fw_end(f"to-hq to {A}"))
    assert code == 0, got
    return got


@pytest.fixture
def switches(make, audit):  # noqa: F811
    """Audit hand-written switches. files: {name: files}; answers: more findings than SSH on each."""
    def run(files, *answers, **kw):
        repo = make(**{n.replace("-", "_"): f for n, f in files.items()})
        done = {(a["device"], a["use"]) for a in answers}
        code, got = audit(repo, *answers, *[ssh(n) for n in files if (n, "ssh") not in done], **kw)
        assert code == 0, got
        return got
    return run


# ---------- the page ----------
@lab.needs_excel
def test_the_page_is_one_file_that_opens_offline(two_vpns):
    html = page(two_vpns)
    assert "default-src 'none'" in html and "<script" not in html
    assert not re.search(r"<(link|img|iframe|object|embed)\b|@import|url\(|\bsrc=", html)
    # the only addresses are links to click, and the workbook beside the page
    links = re.findall(r'href="([^"]+)"', html)
    assert Path(two_vpns["report"]["xlsx"]).name in links
    assert all(u.startswith("https://") for u in links if u != Path(two_vpns["report"]["xlsx"]).name)


def test_the_layout_is_the_same_with_much_little_or_nothing_to_say(two_vpns, tmp_path_factory, monkeypatch, capsys):
    lab.serve(monkeypatch)
    nothing = lab.network(tmp_path_factory.mktemp("none"), only=("srx-01",))
    code, empty, err = lab.command(monkeypatch, capsys, "--repo", nothing, "--folder", nothing.parent / "network-pqc-readiness")
    assert code == 0, err
    for got in (two_vpns, empty):
        assert re.findall(r"<h2>(.*?)</h2>", page(got)) == HEADINGS
    assert empty["verdict"] == "Nothing was checked: no device in this run is covered yet."
    assert lab.sheet(empty) == [] and empty["top_five"] == [] and empty["more_to_do"] == 0
    assert "Nothing to do first in what was checked." in words(empty)


@lab.needs_excel
def test_the_page_never_claims_to_have_found_everything(switches, two_vpns):
    done = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: "Total cdp entries displayed : 0\n"})}, *fine("lab-sw-01"))
    assert done["verdict"] == "No use of encryption was found on 1 device; this audit may not have found every use."
    for got in (done, two_vpns):
        assert "so it can miss something that uses encryption." in words(got)
        assert "Limits" in {r["Item"] for r in lab.sheet(got, "Summary")}


def test_the_verdict_never_sounds_ready_when_part_of_the_network_was_not_checked(switches):
    files = {"lab-sw-01": switch("lab-sw-01", **{CDP: near("other-sw-09")})}
    got = switches(files, *fine("lab-sw-01"))
    assert got["verdict"] == ("No use of encryption was found on 1 device, but parts of the network were not checked, so this is "
                              "no all-clear.")
    assert got["verdict"] in words(got)


@lab.needs_excel
def test_one_open_use_is_named_and_the_workbook_agrees_with_the_page(switches):
    sw = "lab-sw-01"
    one = {"device": sw, "use": "web_admin", "answer": "unconfirmed", "reasoning": "The release supports it.",
           "settled_by": "Open the admin page in Chrome, press F12 and open the Security tab."}
    got = switches({sw: switch(sw)}, *[one if a["use"] == "web_admin" else a for a in fine(sw)])
    item, = got["top_five"]
    assert item["what"] == f"Find out about Web admin on {sw}" and "Security tab" in item["next_step"]
    text = words(got)
    assert "None this time" in text and "Nothing missing in" not in text and "Certificates and keys" not in text
    off, = [r for r in lab.sheet(got) if r["Use of encryption"] == "SSH"]
    assert off["Status"] == "Not configured" and "so there is nothing to change for post-quantum" in off["Why it has this place"]


def test_a_run_of_one_device_says_so(switches):
    got = switches({"lab-sw-01": switch("lab-sw-01"), "lab-sw-02": switch("lab-sw-02")}, argv=["--device", "lab-sw-01"])
    assert got["verdict"].endswith("The end of the report lists what was not checked.")
    assert got["scope"] == {"site": None, "device": "lab-sw-01"}
    assert "Scope" in {r["What"] for r in lab.sheet(got, "Not checked")}


# ---------- what to do first ----------
def test_each_top_item_has_its_next_step_and_the_key_a_change_plan_takes(two_vpns, plan):  # noqa: F811
    repo = Path(two_vpns["report"]["html"]).parents[2] / "network-snapshots"
    code, got, err = plan(repo)
    assert code == 0, err
    keys = {i["key"] for i in got["items"]}
    first = section(two_vpns, "Do these first")
    assert 0 < len(two_vpns["top_five"]) <= 5
    for i in two_vpns["top_five"]:
        assert i["next_step"] in first and i["what"] in first and (i["when"] or "") in first
        assert all(h["how"] in first for h in i["how"])
        if i["when"] == "Settle this first":
            continue
        assert i["keys"] and set(i["keys"]) <= keys and i["keys"][0] in first
    assert two_vpns["top_five"][0]["what"].startswith("VPN ")
    assert all(not k.startswith("certificates") for i in two_vpns["top_five"] for k in i["keys"])


@lab.needs_excel
def test_the_page_says_how_many_things_it_left_out_and_the_workbook_has_them(make, audit, monkeypatch):  # noqa: F811
    monkeypatch.setattr(lab.readiness.pqcreport, "MAX_VPNS", 12)
    far = {f"spoke-{n:02}": f"203.0.113.{n}" for n in range(1, 17)}         # settings that do not match: one item for each VPN
    hub = cisco(HQ, A, [(n, ip, f"10.8.{n}.1") for n, ip in enumerate(far.values(), 1)], pq=False)
    odd = {**OFF, "settings_match": {"answer": "no", "why": "one end offers group 14 only"}}
    code, got = audit(make(hq_rtr=hub, **{name.replace("-", "_"): cisco(name, ip, [(10, A, f"10.8.{n}.2")], pq=False)
                                         for n, (name, ip) in enumerate(far.items(), 1)}),
                      *[end(HQ, f"Tunnel{n} to {ip}", **odd) for n, ip in enumerate(far.values(), 1)],
                      *[end(name, f"Tunnel10 to {A}", **odd) for name in far])
    assert code == 0, got
    listed = [i["what"] for i in got["after_those"] if i["what"] in section(got, "After those")]
    left = got["more_to_do"] - len(listed)
    assert got["more_to_do"] == len(got["after_those"]) and listed and left > 0
    assert f"{left} more things to do are not listed here: the Excel workbook has them all" in words(got)
    assert len(got["vpns"]) == 16 and "4 more are in the Excel workbook." in section(got, "Your VPNs")
    ranked = [f for f in got["findings"] if f["rank"]]
    assert [r["Order"] for r in lab.sheet(got) if r["Order"]] == [f["rank"] for f in ranked]


def test_certificates_never_fill_the_top_five_even_with_room(switches):
    answers = [a for a in fine("lab-sw-01") if a["use"] != "certificates"]
    got = switches({"lab-sw-01": switch("lab-sw-01")}, *answers)
    cert, = [f for f in got["findings"] if f["rank"]]
    assert cert["use"] == "certificates" and cert["rank_step"] == 5
    assert got["top_five"] == [] and got["more_to_do"] == 0
    assert "Certificates and host keys" in section(got, "After those")


@lab.needs_excel
def test_the_same_step_on_many_devices_is_one_thing_to_do(switches):
    names = [f"sw-{n:02}" for n in range(1, 51)]
    got = switches({n: switch(n) for n in names}, *[a for n in names for a in fine(n) if a["use"] != "ssh"])
    item = got["top_five"][0]
    assert item["what"].startswith("SSH on ") and "and 47 more" in item["what"] and len(item["keys"]) == 50
    assert len([r for r in lab.sheet(got) if r["Use of encryption"] == "SSH"]) == 50
    shown = re.sub(r"<style>.*?</style>|<details>.*?</details>|<[^>]+>", " ", page(got), flags=re.S)
    assert len(shown.split()) < 530                             # 50 devices still make a short page


def test_a_model_that_never_ran_its_release_comes_first(tmp_path, monkeypatch, capsys):
    lab.serve(monkeypatch)
    repo = lab.network(tmp_path, {lab.HW: lab.hardware("17.12.4")}, only=())
    text = (lab.FX / "vendor-pages" / lab.PAGES[lab.NOTES]).read_text(encoding="utf-8")
    found = re.search(r"[^<>]*supported[^<>]*?(\d+\.\d+\.\d+)[^<>]*", text)
    quote = unescape(" ".join(found.group(0).split()))
    release = {"device": lab.HW, "first_release": found.group(1), "sources": [lab.source(quote, lab.NOTES)]}
    answer = lab.ssh(lab.HW)
    del answer["support"]
    code, got = lab.audit(monkeypatch, capsys, repo, answer, releases=[release])
    assert code == 0 and got["wrong_pairs"] and got["top_five"][0]["what"].startswith("Check the inventory: ")
    assert lab.HW in {r["Item"] for r in lab.sheet(got, "Not checked") if r["What"] == "Inventory"}


# ---------- seen but not audited ----------
def test_far_ends_and_neighbors_outside_the_inventory_are_listed_as_not_audited(make, audit):  # noqa: F811
    router = cisco(HQ, A, [(20, C, "10.8.0.1")], pq=False)
    router[CDP] = near("isp-rtr-01.lab.example", port="GigabitEthernet3", ip="198.51.100.9")
    code, got = audit(make(hq_rtr=router), end(HQ, f"Tunnel20 to {C}", **OFF))
    assert code == 0, got
    assert [(s["what"], s["address"]) for s in got["seen_not_audited"]] == [("VPN far end", C), ("neighbor", "198.51.100.9")]
    assert got["seen_not_audited"][1]["seen_from"] == [{"device": HQ, "port": "GigabitEthernet3"}]
    text = section(got, "Seen but not audited")
    assert C in text and "isp-rtr-01" in text
    assert {r["Address"] for r in lab.sheet(got, "Seen, not audited")} == {C, "198.51.100.9"}


def test_an_inventory_device_is_known_by_its_name_host_name_or_address(switches):
    seen = near("LAB-SW-02.lab.example") + near("core-switch.lab.example") + near("stranger-01")
    named = switch("lab-sw-03")
    named[CFG] = "hostname CORE-SWITCH\n" + SSH_LINE + "\n"
    got = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: seen}), "lab-sw-02": switch("lab-sw-02"), "lab-sw-03": named})
    assert [s["name"] for s in got["seen_not_audited"]] == ["stranger-01"]


def test_a_device_outside_this_run_is_not_called_unknown(switches):
    got = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: near("lab-sw-02")}), "lab-sw-02": switch("lab-sw-02")},
                   argv=["--device", "lab-sw-01"])
    assert got["seen_not_audited"] == []


@lab.needs_excel
def test_phones_access_points_and_hosts_are_counted_on_the_page_and_named_in_the_workbook(switches):
    lldp = ("------------------------------------------------\nLocal Intf: Gi1/0/9\nChassis id: 0011.2233.4455\nPort id: eth0\n"
            "System Name: print-01\n\nSystem Capabilities: S\nEnabled Capabilities: S\nManagement Addresses:\n    IP: 10.77.0.9\n\n")
    cdp = (near("SEP001122334455", "Cisco IP Phone 8845", "Host Phone") + near("SEP001122334466", "Cisco IP Phone 8845", "Host Phone")
           + near("floor1-ap", "cisco AIR-AP3802I-B-K9", "Router Trans-Bridge") + near("edge-sw-09"))
    got = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: cdp, LLDP: lldp})})
    text = section(got, "Seen but not audited")
    assert "edge-sw-09" in text and "SEP0011" not in text and "floor1-ap" not in text and "print-01" not in text
    assert "2 phones, 1 access point, 1 host. Only counted here, named in the Excel workbook." in text
    kinds = {r["Name"]: r["Kind"] for r in lab.sheet(got, "Seen, not audited")}
    assert kinds == {"edge-sw-09": "network device", "SEP001122334455": "phone", "SEP001122334466": "phone",
                     "floor1-ap": "access point", "print-01": "host"}


def test_a_device_with_no_neighbor_list_is_named_as_a_gap(switches):
    got = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: "% CDP is not enabled\n"}),
                    "lab-sw-02": switch("lab-sw-02", **{CDP: "Total cdp entries displayed : 0\n"})})
    assert got["neighbors"] == {"read": ["lab-sw-02"], "not_read": ["lab-sw-01"], "no_name": 0}
    assert "Neighbors were read from 1 of 2 devices." in section(got, "Seen but not audited")


def test_a_neighbor_name_is_text_and_never_markup(switches):
    got = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: near("<img/src=x>")})})
    assert "<img" not in page(got) and got["seen_not_audited"][0]["name"].startswith("<img")


# ---------- the workbook ----------
def test_the_workbook_has_every_finding_with_its_proof_and_its_links(two_vpns):
    rows = lab.sheet(two_vpns)
    assert len(rows) == len(two_vpns["findings"])
    for row, f in zip(rows, two_vpns["findings"]):
        assert (row["Status"], row["What to do next"], row["Why it has this place"]) == (
            f["status"] or ("Runs without protection" if f["unprotected"] else "Not configured"), f["next_step"], f["rank_reason"])
    vpn = rows[0]
    assert f"{CFG} line " in vpn["Proof"] and "group 21" in vpn["Proof"] and lab.ONLY_26_1 in vpn["Sources"]
    wb = pytest.importorskip("openpyxl").load_workbook(two_vpns["report"]["xlsx"])
    assert wb.sheetnames == ["Summary", *lab.SHEETS]
    sources = wb["Sources"]
    head = [c.value for c in sources[1]]
    link = sources.cell(row=2, column=head.index("Link") + 1)
    assert link.hyperlink.target == link.value and link.value.startswith("https://")
    for name in lab.SHEETS:
        assert wb[name].freeze_panes and wb[name].auto_filter.ref


def test_a_saved_copy_has_its_origin_and_date_in_the_workbook(switches, monkeypatch):
    got = switches({"lab-sw-01": switch("lab-sw-01")})
    rows = lab.sheet(got, "Sources")
    assert all(r["Checked"] == "yes" and r["Saved copy"] == "" for r in rows)
    repo = Path(got["report"]["html"]).parents[2] / "network-snapshots"
    lab.serve(monkeypatch, blocked=("cisco.com",))
    base = ["--repo", repo, "--judged"]
    got = run_again(monkeypatch, base)
    copy = [r for r in lab.sheet(got, "Sources") if r["Link"] == lab.SSH_PAGE][0]
    assert copy["Checked"] == "yes, on a saved copy" and copy["Saved copy"] == "from an earlier run"
    assert copy["Copy saved on"].startswith("2026-12-23") and int(copy["Copy age in days"]) == 0


def run_again(monkeypatch, argv):
    """The second pass once more, on the findings file that is there."""
    out = io.StringIO()
    monkeypatch.setattr(sys, "argv", ["readiness.py", "run", *map(str, argv)])
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        assert lab.readiness.main() == 0
    return json.loads(out.getvalue())


FORMULA = '=HYPERLINK("https://example.com","open")'


def test_text_that_starts_like_a_formula_stays_text(switches):
    got = switches({"lab-sw-01": switch("lab-sw-01", **{CDP: near("=1+1")})}, ssh("lab-sw-01", reasoning=FORMULA))
    wb = pytest.importorskip("openpyxl").load_workbook(got["report"]["xlsx"])
    cells = [c for ws in wb for row in ws.iter_rows() for c in row if isinstance(c.value, str) and c.value[0] in "=+-@"]
    assert {c.value for c in cells} >= {FORMULA, "=1+1"} and all(c.data_type == "s" for c in cells)


@lab.needs_excel
def test_without_the_excel_package_csv_files_have_the_same_rows(switches, monkeypatch):
    files = {"lab-sw-01": switch("lab-sw-01", **{CDP: near("=1+1")})}
    book = switches(files, ssh("lab-sw-01", reasoning=FORMULA))
    rows = {s: lab.sheet(book, s) for s in lab.SHEETS}
    monkeypatch.setitem(sys.modules, "openpyxl", None)
    repo = Path(book["report"]["html"]).parents[2] / "network-snapshots"
    got = run_again(monkeypatch, ["--repo", repo, "--judged"])
    assert "xlsx" not in got["report"] and len(got["report"]["csv"]) == len(lab.SHEETS)
    assert "openpyxl" in got["report"]["workbook"]
    for s in lab.SHEETS:                        # a formula gets a ' in front in a CSV
        assert [{k: v.removeprefix("'") if v.startswith("'=") else v for k, v in r.items()} for r in lab.sheet(got, s)] == \
            [{k: str(v) for k, v in r.items()} for r in rows[s]]
    raw = Path(got["report"]["csv"][0]).read_text(encoding="utf-8-sig")
    assert '"\'=HYPERLINK' in raw
    assert all(f'href="{Path(p).name}"' in page(got) for p in got["report"]["csv"])


@lab.needs_excel
def test_a_workbook_open_in_excel_does_not_lose_the_run(switches, monkeypatch):
    got = switches({"lab-sw-01": switch("lab-sw-01")})
    book, real = Path(got["report"]["xlsx"]), Path.write_bytes

    def locked(self, data):                     # what Windows answers while Excel has the file open
        if self == book:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, data)
    monkeypatch.setattr(Path, "write_bytes", locked)
    again = run_again(monkeypatch, ["--repo", book.parents[2] / "network-snapshots", "--judged"])
    assert Path(again["report"]["xlsx"]).name == "2026-12-23-2.xlsx" and Path(again["report"]["xlsx"]).is_file()
    assert "probably open in Excel" in again["report"]["workbook"] and "2026-12-23.xlsx" in again["report"]["workbook"]
    assert 'href="2026-12-23-2.xlsx"' in page(again)

    monkeypatch.setattr(Path, "write_bytes", lambda self, data: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    none = run_again(monkeypatch, ["--repo", book.parents[2] / "network-snapshots", "--judged"])
    assert none["status"] == "done" and "xlsx" not in none["report"] and "could not be written" in none["report"]["workbook"]
    assert Path(none["report"]["html"]).is_file() and "href=\"2026-12-23.xlsx\"" not in page(none)


# ---------- where the files go ----------
@lab.needs_excel
def test_every_report_file_is_in_the_skills_own_folder(two_vpns):
    folder = Path(two_vpns["report"]["html"]).parent
    assert folder.parent.name == "network-pqc-readiness"
    assert all(Path(two_vpns["report"][k]).parent == folder for k in ("json", "xlsx"))
    assert sorted(p.name for p in folder.iterdir()) == ["2026-12-23.html", "2026-12-23.json", "2026-12-23.xlsx", "last-report.json"]
    repo = folder.parents[1] / "network-snapshots"
    assert not [p for p in repo.rglob("*") if p.suffix in (".html", ".xlsx", ".csv")]


@pytest.mark.parametrize("saved", [False, True])
def test_a_folder_inside_the_snapshot_repo_is_refused_and_no_report_is_written(tmp_path, monkeypatch, capsys, saved):
    lab.serve(monkeypatch)
    repo = lab.network(tmp_path)
    inside, argv = repo / "reports", ["--repo", repo]
    if saved:                                   # also when it was written into the inventory by hand
        with open(repo / "inventory.yaml", "a", encoding="utf-8") as fh:
            fh.write(f"pqc_readiness:\n  folder: {json.dumps(str(inside))}\n")
    else:
        argv += ["--folder", inside]
    for more in ([], ["--judged"]):
        code, got, err = lab.command(monkeypatch, capsys, *argv, *more)
        assert code == 2 and got is None and "inside the snapshot repo" in err
    assert not inside.exists()


def test_a_long_list_of_devices_is_a_number_with_the_names_folded_under_it():
    import pqcreport
    assert pqcreport._on(["a", "b", "c", "d"]) == ("a, b, c and d", "")
    said, fold = pqcreport._on([f"sw-{n}" for n in range(1, 7)])
    assert said == "6 devices" and "<summary>Which devices</summary>" in fold and "sw-1, sw-2, sw-3, sw-4, sw-5, sw-6" in fold
