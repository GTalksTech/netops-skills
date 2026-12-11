# Tests for the sanitize export (issue #38, spec #16 stories 49, 58-60): a shareable report and a
# ready-to-file GitHub issue body with hostnames, addresses, serials and secrets removed.
# Seam: the 'sanitize.py' command (argv in; a report JSON and its snapshot repo read; the export
# files out). The report comes from a real scan of the sample and lab-v2 fixtures (--offline).
# What must not survive is collected here independently, straight from the fixture files.
import datetime as dt
import ipaddress
import json
import re
import shutil
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import sanitize  # noqa: E402
import vulnscan  # noqa: E402
import fake_model  # noqa: E402

FX = HERE / "fixtures"
TEMPLATE = SKILL.parents[3] / ".github" / "ISSUE_TEMPLATE" / "2-bug-report.yml"
LAB = ("hq-edge-rtr-01", "hq-dist-sw-01", "hq-acc-sw-01", "fw-01")

# Planted in the snapshot files on top of what the fixtures already hold: every kind the export
# must remove, each with a distinctive value that cannot occur by chance.
CANARY_VERSION = """\
hq-edge-rtr-01 uptime is 2 weeks, 1 day
Processor board ID FDOCANARY77
System Serial Number : JAECANARY88
Base ethernet MAC Address       : 00:1b:d4:aa:bb:cc
Chassis MAC Address: 001BD4AABB99
Device name: zz-canary-core
"""
CANARY_CONFIG = """\
ip domain name acme-widgets.example.net
ip host canaryhost7 10.99.88.77
ntp server ntp1.acme-widgets.example.net
interface Vlan99
 description Circuit 4471-ACME to Springfield office
 ipv6 address 2001:db8:4471::1/64
 ipv6 address FE80::21B:D4FF:FEAA:BBCC link-local
 mac-address aabb.cc00.4471
snmp-server location Bldg 7 Springfield
snmp-server contact jane.doe@acme-widgets.example.net
username jdoe4471 privilege 15 secret 9 $9$CanaryHashValue4471abcdefghijklmn
snmp-server community Canary4471Comm RO
user jsmith4471 group administrators password ciphertext AQBapCanaryCipher4471
"""
CANARY_FORTIOS = """\
config system admin
    edit "fgadmin4471"
        set accprofile "super_admin"
    next
end
"""


def _now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M")


def _scan(repo, out, names, monkeypatch, capsys):
    (repo / ".snapshot").mkdir(exist_ok=True)
    (repo / ".snapshot" / "last-report.json").write_text(json.dumps(
        {"taken": _now(), "target": "all", "commit": "abc1234", "devices_ok": list(names), "failures": [],
         "unsupported_commands": {}, "command_errors": {}}), encoding="utf-8")
    shutil.copytree(FX / "advisories", out / "advisories")
    monkeypatch.setattr(vulnscan.advisories, "fetch", lambda *a, **k: (_ for _ in ()).throw(AssertionError("fetched")))
    # the model's calls, saved where the scan reads them (the stand-in model, fake_model.py)
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                          "bucket_minutes": 60, "no_cves": False})()
    vulnscan.build(args)
    fake_model.judge(args.to_judge, out, {"CVE-2025-20352": fake_model.AFFECTED, **fake_model.SAMPLE})
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "run", "--repo", str(repo), "--out", str(out), "--offline"])
    monkeypatch.setattr(sys, "stdin", None)
    assert vulnscan.main() == 0
    return Path(json.loads(capsys.readouterr().out)["report_json"])


@pytest.fixture
def sample(tmp_path, monkeypatch, capsys):
    """The sample network scanned, with the canaries planted on hq-edge-rtr-01."""
    tmp_path = tmp_path / "sample"
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    d = repo / "hq" / "hq-edge-rtr-01"
    with open(d / "show-version.txt", "a", encoding="utf-8") as f:
        f.write(CANARY_VERSION)
    with open(d / "show-running-config-view-full.txt", "a", encoding="utf-8") as f:
        f.write(CANARY_CONFIG)
    with open(repo / "hq" / "hq-core-sw-01" / "show-running-config-view-full.txt", "a", encoding="utf-8") as f:
        f.write("snmp-server location Gotham\n")
    with open(repo / "hq" / "fw-01" / "show.txt", "a", encoding="utf-8") as f:
        f.write(CANARY_FORTIOS)
    names = [x["name"] for x in yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))["devices"]]
    return _scan(repo, tmp_path / "out", names, monkeypatch, capsys), repo


@pytest.fixture
def lab(tmp_path, monkeypatch, capsys):
    """The sanitized lab v2 devices (IOS-XE in CML, a FortiGate) scanned at site 'hq'."""
    tmp_path = tmp_path / "lab"
    repo = tmp_path / "snapshots"
    inv = ["defaults: {device_type: cisco_ios, username: claude-ro}", "devices:"]
    for i, n in enumerate(LAB):
        shutil.copytree(FX / "lab-v2" / n, repo / "hq" / n)
        extra = ", device_type: fortinet" if n == "fw-01" else ""
        inv.append(f"  - {{name: {n}, host: 192.168.1.{20 + i}, site: hq{extra}}}")
    (repo / "inventory.yaml").write_text("\n".join(inv) + "\n", encoding="utf-8")
    return _scan(repo, tmp_path / "out", LAB, monkeypatch, capsys), repo


def export(report, repo, tmp_path, monkeypatch, capsys, *argv):
    out = tmp_path / "export"
    monkeypatch.setattr(sys, "argv", ["sanitize.py", "--report", str(report), "--repo", str(repo),
                                      "--out", str(out), *argv])
    code = sanitize.main()
    printed = capsys.readouterr().out
    return code, (json.loads(printed) if printed.strip() else {}), out


# ---------- what must not survive, collected from the fixture files ----------

IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:/\d+)?(?![\w:])")
MAC = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b", re.I)
SERIALS = [re.compile(r"(?:Processor board ID|Serial[- ]Number\s*:?|^serial:)\s*(\S+)", re.I | re.M),
           re.compile(r"\b\d{6}-\d{2}-\d{2}\s+(\S+)")]          # Extreme: part number, then serial
VERSION_LINE = re.compile(r"\b(?:ver|version|img|bootrom)\b", re.I)


def _is_mask(a):
    try:
        ipaddress.ip_network(f"0.0.0.0/{a}")
        return True
    except ValueError:
        return False


def identifiers(repo):
    """Every identifying value in a snapshot repo: names, sites, hosts and usernames from the
    inventory; addresses, MACs, serials, hostnames, domains and planted canaries from the files."""
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    out = {"names": set(), "addresses": set(), "macs": set(), "serials": set(), "literals": set()}
    for d in [inv.get("defaults", {})] + inv["devices"]:
        for k in ("name", "site", "host", "username"):
            if d.get(k):
                out["names" if k != "host" else "addresses"].add(str(d[k]))
    for f in repo.rglob("*.txt"):
        text = f.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            for a in ([] if VERSION_LINE.search(line) else IPV4.findall(line)):
                if not _is_mask(a) and all(0 <= int(x) <= 255 for x in a.split(".")):
                    out["addresses"].add(a)
        for a in IPV6.findall(text):
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if not ip.is_unspecified and not ip.is_loopback:
                out["addresses"].add(a)
        out["macs"] |= set(MAC.findall(text))
        out["serials"] |= {s for pat in SERIALS for s in pat.findall(text) if s != "<removed>"}
        for m in re.finditer(r"^\s*(?:hostname|ip domain name|set hostname|Hostname:|SysName:|System Name\s+:)"
                             r"\s*\"?([\w.-]+)", text, re.M | re.I):
            out["names"].add(m.group(1))
    out["literals"] |= {"acme-widgets", "canaryhost7", "4471-ACME", "Springfield", "jane.doe", "jdoe4471",
                        "CanaryHashValue4471", "Canary4471Comm", "Bldg 7", "001BD4AABB99", "zz-canary-core",
                        "jsmith4471", "AQBapCanaryCipher4471", "fgadmin4471", "Gotham", "10.77.66.55",
                        "canary4471", "canarycomm"}
    out["addresses"].discard("0.0.0.0")
    return out


def leaks(text, ids):
    """The identifying values found in text (an IP counts only as a whole token)."""
    found = []
    low = text.lower()
    for n in ids["names"]:
        if re.search(rf"(?<![\w-]){re.escape(n.lower())}(?![\w-])", low):
            found.append(n)
    for a in ids["addresses"]:
        if re.search(rf"(?<![\w.:]){re.escape(a.lower())}(?![\w:]|\.\d)", low):
            found.append(a)
    found += [m for m in ids["macs"] if m.lower() in low]
    found += [s for s in ids["serials"] if s.lower() in low]
    found += [s for s in ids["literals"] if s.lower() in low]
    return found


def all_text(folder):
    return {p.name: p.read_text(encoding="utf-8") for p in folder.iterdir() if p.is_file()}


# ---------- the shareable report ----------

def test_the_fixtures_hold_identifiers_to_remove(sample, lab):
    """Guard: the leak check is only worth something if the inputs leak without the export."""
    for report, repo in (sample, lab):
        ids = identifiers(repo)
        assert len(ids["names"]) >= 4 and len(ids["addresses"]) >= 4
        raw = report.read_text(encoding="utf-8") + "".join(
            p.read_text(encoding="utf-8", errors="replace") for p in repo.rglob("show-version.txt"))
        assert leaks(raw, ids)
    assert identifiers(sample[1])["serials"] >= {"FDO2213A0XY", "FDOCANARY77", "JAECANARY88"}


@pytest.mark.parametrize("which", ["sample", "lab"])
def test_no_identifier_survives_the_shareable_report(which, sample, lab, tmp_path, monkeypatch, capsys):
    report, repo = sample if which == "sample" else lab
    code, printed, out = export(report, repo, tmp_path, monkeypatch, capsys)
    assert code == 0, printed
    files = all_text(out)
    assert {Path(printed[k]).name for k in ("report_json", "report_md", "report_html")} <= set(files)
    ids = identifiers(repo)
    for name, text in files.items():
        assert not leaks(text, ids), (name, leaks(text, ids))
    # The report itself is still the report: same sections, same calls, same counts.
    rep = json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))
    orig = json.loads(report.read_text(encoding="utf-8"))
    assert list(rep) == list(orig) and rep["counts"] == orig["counts"]
    assert [f["id"] for f in rep["findings"]] == [f["id"] for f in orig["findings"]]
    assert rep["repo"] == "<snapshot repo>"


def test_placeholders_are_consistent_and_keep_what_matters(sample, tmp_path, monkeypatch, capsys):
    report, repo = sample
    _, printed, _ = export(report, repo, tmp_path, monkeypatch, capsys)
    rep = json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))
    names = [d["name"] for d in rep["devices"]]
    assert names == [f"device-{i}" for i in range(1, 13)]           # inventory order
    edge = rep["devices"][0]
    assert edge["hostname"] == "device-1"                           # same name, same placeholder
    assert edge["site"] == rep["devices"][1]["site"] == "site-1"
    # Public and private addresses stay told apart (the exposure call depends on it); netmasks,
    # versions, models and vendor links stay as they are.
    ips = rep["devices"][3]["interface_ips"]                         # fw-01: 203.0.113.10, 10.20.x.x
    assert ips[0].startswith("<public-ipv4-") and all(i.startswith("<private-ipv4-") for i in ips[1:])
    assert len(set(ips)) == len(ips)
    ev = rep["devices"][3]["internet_interfaces"][0]["evidence"]
    assert any(re.fullmatch(r"set ip <public-ipv4-\d+> 255\.255\.255\.248", e) for e in ev)
    assert edge["version"] == "17.09.04" and edge["model"] == "ISR4331/K9"
    f = next(f for f in rep["findings"] if f["id"] == "CVE-2023-20198")
    assert f["links"]["advisory"].startswith("https://sec.cloudapps.cisco.com/")
    assert f["devices"][0]["device"] == "device-1"
    assert f["devices"][0]["proof"]["lines"] == ["ip http server", "ip http secure-server"]


def test_identifiers_in_prose_fields_are_removed(sample, tmp_path, monkeypatch, capsys):
    """A field the scan writes in its own words can still quote a value: a note naming an object,
    a quoted config line, a location learned from another device. None of it survives."""
    report, repo = sample
    rep = json.loads(report.read_text(encoding="utf-8"))
    rep["notes"] += ["address object h_10.77.66.55 is not used",
                     "ntp server time.canary4471.ninja did not answer",
                     "snmp-server community canarycomm RO",
                     "the switch in Gotham has no criticality tag",
                     "kept as is: abcdefghijklmnopqrstuvwxyz9876543210abcdefgh"]
    report.write_text(json.dumps(rep), encoding="utf-8")
    code, printed, out = export(report, repo, tmp_path, monkeypatch, capsys)
    assert code == 0, printed
    files = all_text(out)
    for name, text in files.items():
        assert not leaks(text, identifiers(repo)), (name, leaks(text, identifiers(repo)))
    notes = json.loads(Path(printed["report_json"]).read_text(encoding="utf-8"))["notes"]
    assert re.fullmatch(r"address object h_<private-ipv4-\d+> is not used", notes[-5])
    assert notes[-3] == "snmp-server community <hidden> RO"
    assert notes[-1] == "kept as is: abcdefghijklmnopqrstuvwxyz9876543210abcdefgh"     # not a key


# ---------- the issue body ----------

def test_issue_body_is_ready_to_paste(sample, tmp_path, monkeypatch, capsys):
    report, repo = sample
    code, printed, out = export(report, repo, tmp_path, monkeypatch, capsys,
                                "--cve", "CVE-2023-20198", "--device", "hq-edge-rtr-01",
                                "--expected", "Not affected: hq-edge-rtr-01 has the web UI behind an ACL on 192.0.2.231",
                                "--model", "Claude Opus 5.5", "--harness", "Claude Code 3.1 on Windows")
    assert code == 0, printed
    body = Path(printed["issue_body"]).read_text(encoding="utf-8")
    assert "network-vuln-scan" in printed["issue_title"] and "CVE-2023-20198" in printed["issue_title"]
    # The bug report form's fields, in its order, as GitHub renders a filed form.
    heads = re.findall(r"^### (.+)$", body, re.M)
    form = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    labels = [b["attributes"]["label"] for b in form["body"] if b["type"] != "markdown"]
    assert heads[:len(labels)] == labels
    assert "network-vuln-scan" in form["body"][1]["attributes"]["options"]
    assert re.search(r"### Skill\n\nnetwork-vuln-scan\n", body)
    # The call the scan made, with its proof, and what the user expected (sanitized too).
    assert "affected" in body and "P1" in body and "ip http server" in body
    assert "Not affected: device-1 has the web UI behind an ACL on `<public-ipv4-" in body
    assert "Claude Opus 5.5" in body and "Claude Code 3.1 on Windows" in body
    assert "IOS XE 17.09.04" in body and "ISR4331/K9" in body
    assert "https://www.cve.org/CVERecord?id=CVE-2023-20198" in body
    # Sanitized device output: the version file the proof quotes.
    assert "Cisco IOS XE Software, Version 17.09.04" in body and "device-1 uptime is" in body
    assert "<serial-" in body and "<mac-" in body
    assert body.count("```") % 2 == 0
    assert not leaks(body, identifiers(repo)) and not leaks(printed["issue_title"], identifiers(repo))


@pytest.mark.parametrize("which,cve,device", [("sample", "CVE-2024-3400", "pa-fw-01"),
                                              ("sample", "CVE-2025-20162", "hq-edge-rtr-01"),
                                              ("lab", "CVE-2025-20352", "hq-acc-sw-01")])
def test_issue_body_for_each_kind_of_call(which, cve, device, sample, lab, tmp_path, monkeypatch, capsys):
    report, repo = sample if which == "sample" else lab
    code, printed, _ = export(report, repo, tmp_path, monkeypatch, capsys, "--cve", cve, "--device", device,
                              "--expected", "something else")
    assert code == 0, printed
    body = Path(printed["issue_body"]).read_text(encoding="utf-8")
    orig = json.loads(report.read_text(encoding="utf-8"))
    status = next(x["status"] for s in ("findings", "unconfirmed", "not_affected") for f in orig[s]
                  if f["id"] == cve for x in f["devices"] if x["device"] == device)
    assert f"called **{status}**" in body
    assert "Model: not given" in body and "Harness: not given" in body       # never guessed
    assert not leaks(body, identifiers(repo))


def test_unknown_call_is_an_error_and_writes_nothing(sample, tmp_path, monkeypatch, capsys):
    report, repo = sample
    code, printed, out = export(report, repo, tmp_path, monkeypatch, capsys, "--cve", "CVE-1999-0001",
                                "--device", "hq-edge-rtr-01")
    assert code == 2 and not out.exists()


def test_a_leak_stops_the_export(sample, tmp_path, monkeypatch, capsys):
    """Defense in depth: a learned identifier the passes miss still never reaches a file."""
    report, repo = sample
    monkeypatch.setattr(sanitize.Sanitizer, "text", lambda self, s, config=False: s)    # a broken pass
    code, printed, out = export(report, repo, tmp_path, monkeypatch, capsys)
    assert code == 2 and not out.exists()
