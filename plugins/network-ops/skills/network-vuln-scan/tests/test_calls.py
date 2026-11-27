# Tests for the affected / unconfirmed / not-affected call on every IOS-XE version match (issue #20),
# at the scan-run seam (spec #16, seam 1): a snapshot folder and a recorded advisory cache in, the
# report JSON (and the markdown and HTML rendered from it) out.
import json
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
VERSION_1709 = ("Cisco IOS XE Software, Version 17.09.04\n"
                "cisco ISR4331/K9 (1RU) processor with 1795999K/6147K bytes of memory.\n")
EDGE = """hostname rtr-01
interface GigabitEthernet0/0/0
 description ISP uplink
 ip address 203.0.113.2 255.255.255.252
 ip nat outside
interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
no ip http server
no ip http secure-server
ip route 0.0.0.0 0.0.0.0 203.0.113.1
ip ssh version 2
snmp-server community s3cret RO 99
line vty 0 4
 transport input ssh
end
"""


def scan(tmp_path, devices, extra=()):
    """devices: {name: {file name: text}}, all IOS-XE at site 'lab'; extra: CVE records added to the
    recorded advisory cache for cisco_ios. Returns the report JSON."""
    repo = tmp_path / "repo"
    inv = ["defaults: {device_type: cisco_ios}", "devices:"]
    for name, files in devices.items():
        inv.append(f"  - {{name: {name}, site: lab}}")
        (repo / "lab" / name).mkdir(parents=True)
        for fn, text in files.items():
            (repo / "lab" / name / fn).write_text(text, encoding="utf-8")
    (repo / "inventory.yaml").write_text("\n".join(inv) + "\n", encoding="utf-8")
    cache = tmp_path / "out" / "advisories"
    shutil.copytree(FX / "advisories", cache)
    if extra:
        idx = json.loads((cache / "index.json").read_text(encoding="utf-8"))
        for rec in extra:
            (cache / "cve" / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
            idx["platform_cves"]["cisco_ios"].append(rec["id"])
        (cache / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    args = type("A", (), {"repo": str(repo), "out": str(tmp_path / "out"), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), default=str))


def cve_ids(rep, section):
    return {f["id"] for f in rep[section] if f.get("type", "cve") == "cve"}


def calls(rep, cid):
    """{section: [device entry]} for one CVE across findings, unconfirmed and not_affected."""
    out = {}
    for sec in ("findings", "unconfirmed", "not_affected"):
        for f in rep[sec]:
            if f["id"] == cid and f.get("type", "cve") == "cve":
                out[sec] = f["devices"]
    return out


def test_condition_off_in_config_is_not_affected_and_only_in_the_appendix(tmp_path):
    rep = scan(tmp_path, {"rtr-01": {"show-version.txt": VERSION_1709,
                                     "show-running-config-view-full.txt": EDGE}})
    # CVE-2023-20198 and -20273 (web UI) match 17.09.04, but the HTTP server is off.
    for cid in ("CVE-2023-20198", "CVE-2023-20273"):
        c = calls(rep, cid)
        assert list(c) == ["not_affected"], (cid, c)
        x = c["not_affected"][0]
        assert x["status"] == "not affected"
        assert "no ip http server" in x["proof"]["lines"] and "no ip http secure-server" in x["proof"]["lines"]
        assert x["proof"]["version"] == "show-version.txt: Cisco IOS XE Software, Version 17.09.04"
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    appendix = md.split("## Appendix: not affected", 1)[1]
    assert "CVE-2023-20198" in appendix and "`no ip http server`" in appendix
    assert "CVE-2023-20198" not in md.split("## Appendix: not affected", 1)[0].split("## Findings", 1)[1]


def test_condition_not_in_saved_output_is_unconfirmed_with_check_commands(tmp_path):
    # The config file is missing: SNMP (CVE-2025-20352's condition) cannot be read.
    rep = scan(tmp_path, {"rtr-01": {"show-version.txt": VERSION_1709}})
    c = calls(rep, "CVE-2025-20352")
    assert list(c) == ["unconfirmed"], c
    x = c["unconfirmed"][0]
    assert x["status"] == "unconfirmed" and x["unknown"] == ["snmp"]
    assert x["check_commands"] == ["show running-config | include snmp-server"]
    assert x["conditions"].startswith("SNMP is enabled")
    assert x["proof"]["version"].endswith("Version 17.09.04")
    # ranked by the priority it would have if confirmed: in CISA KEV on a device assumed internal
    # (no config, so no internet-facing interface is known): P2
    assert x["inputs"]["actively_exploited"] and not x["inputs"]["publicly_exposed"]
    assert x["priority"] == "P2"
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    unc = md.split("## Unconfirmed", 1)[1].split("\n## ", 1)[0]
    assert "CVE-2025-20352" in unc and "`show running-config | include snmp-server`" in unc
    assert "Vendor condition: SNMP is enabled" in unc and "If confirmed: P2" in unc
    page = vulnscan.report.html_report(rep, vulnscan.load_checks())
    assert "<code>show running-config | include snmp-server</code>" in page


def test_a_cve_with_no_condition_the_scan_reads_is_unconfirmed_on_ios_xe(tmp_path):
    rec = {"id": "CVE-2026-99001", "title": "A vulnerability in the frobnicator of Cisco IOS XE Software",
           "description": "A vulnerability in the frobnicator of Cisco IOS XE Software could allow a remote attacker "
                          "to reload the device.", "published": "2026-01-01",
           "cvss": {"score": 8.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H"}, "ssvc": {},
           "affected": [{"product": "Cisco IOS XE Software", "versions": [{"version": "17.9.4", "status": "affected"}],
                         "defaultStatus": "unaffected"}], "cpe": [], "refs": [
               "https://example.org/writeup",
               "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-frob-x"],
           "configurations": "", "sig_ids": [], "vendor_exploited": None, "kev_adp": None}
    rep = scan(tmp_path, {"rtr-01": {"show-version.txt": VERSION_1709, "show-running-config-view-full.txt": EDGE}},
               extra=[rec])
    c = calls(rep, "CVE-2026-99001")
    assert list(c) == ["unconfirmed"], c
    x = c["unconfirmed"][0]
    assert x["check_commands"] and "vulnerable products" in x["proof"]["condition"]
    f = next(f for f in rep["unconfirmed"] if f["id"] == "CVE-2026-99001")
    assert f["links"] == {"cve": "https://www.cve.org/CVERecord?id=CVE-2026-99001",
                          "advisory": "https://sec.cloudapps.cisco.com/security/center/content/"
                                      "CiscoSecurityAdvisory/cisco-sa-frob-x"}


LAB_IOSXE = ("hq-edge-rtr-01", "hq-dist-sw-01", "hq-acc-sw-01")


def test_lab_iosxe_calls_checked_by_hand(tmp_path):
    """The sanitized lab v2 IOS-XE output (IOS-XE 17.16.1a, CML), every call checked by hand
    2026-11-26 against the saved configs:
    - CVE-2025-20352 (SNMP, any version): each device has 'snmp-server community ... RO MGMT-ONLY',
      so affected; the community has an ACL, so not internet-reachable.
    - CVE-2025-20221 (IOS XE SD-WAN): no 'sdwan' line on any device (autonomous-mode images), so
      not affected, appendix only.
    No other cached IOS-XE CVE lists 17.16.1a (CVE-2023-20198 and CVE-2025-20162 stop before it)."""
    devs = {n: {p.name: p.read_text(encoding="utf-8") for p in (FX / "lab-v2" / n).iterdir()} for n in LAB_IOSXE}
    rep = scan(tmp_path, devs)
    got = sorted((sec, f["id"], x["device"], x["status"]) for sec in ("findings", "unconfirmed", "not_affected")
                 for f in rep[sec] for x in f["devices"])
    assert got == sorted([("findings", "CVE-2025-20352", n, "affected") for n in LAB_IOSXE]
                         + [("not_affected", "CVE-2025-20221", n, "not affected") for n in LAB_IOSXE])
    for f in rep["findings"]:
        for x in f["devices"]:
            assert x["proof"]["lines"] == ["snmp-server community <hidden> RO MGMT-ONLY"]
            assert x["proof"]["version"].endswith("Version 17.16.1a, RELEASE SOFTWARE (fc1)")
            assert not x["inputs"]["publicly_exposed"]
            # issue #21, checked against the lab: in CISA KEV, SNMP not internet-reachable -> P2
            assert x["priority"] == "P2" and x["rule"] == "actively exploited, not reachable from the internet"
    assert rep["counts"] == {"P1": 0, "P2": 1, "P3": 0, "P4": 0}
    for f in rep["not_affected"]:
        for x in f["devices"]:
            assert x["proof"]["condition"] == "SD-WAN mode is off: no 'sdwan' line in the config"
            assert x["proof"]["basis"].startswith("feature named in the CVE text")   # not in conditions.yaml
    for f in rep["findings"]:
        assert all(x["proof"]["basis"].startswith("vendor advisory condition") for x in f["devices"])


def test_vendor_workaround_is_kept_from_the_cve_record():
    """Seam 2 (advisory fetch): the CNA's workaround text reaches the cache for unconfirmed calls."""
    rec = {"cveMetadata": {"cveId": "CVE-2026-99002", "datePublished": "2026-01-01T00:00:00"},
           "containers": {"cna": {"descriptions": [{"lang": "en", "value": "A flaw in the widget."}],
                                  "workarounds": [{"lang": "en", "value": "Disable the widget with\n  no widget."}],
                                  "affected": [], "references": []}}}
    assert vulnscan.advisories.trim(rec)["workarounds"] == "Disable the widget with no widget."


def test_every_call_has_clickable_cve_and_advisory_links(tmp_path):
    rep = scan(tmp_path, {"rtr-01": {"show-version.txt": VERSION_1709, "show-running-config-view-full.txt": EDGE},
                          "rtr-02": {"show-version.txt": VERSION_1709}})
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    page = vulnscan.report.html_report(rep, vulnscan.load_checks())
    seen = set()
    for sec in ("findings", "unconfirmed", "not_affected"):
        for f in rep[sec]:
            if f.get("type", "cve") != "cve":
                continue
            seen.add(sec)
            cve, adv = f["links"]["cve"], f["links"]["advisory"]
            assert cve == f"https://www.cve.org/CVERecord?id={f['id']}"
            assert adv.startswith("https://sec.cloudapps.cisco.com/") or adv.startswith("https://tools.cisco.com/")
            assert f"({cve})" in md and f"({adv})" in md, f["id"]
            assert f'href="{cve}"' in page and f'href="{adv}"' in page, f["id"]
            for x in f["devices"]:
                assert x["status"] == {"findings": "affected", "unconfirmed": "unconfirmed",
                                       "not_affected": "not affected"}[sec]
                assert x["proof"]["version"] and x["proof"]["condition"]
    assert seen == {"findings", "unconfirmed", "not_affected"}


# ---------- a platform with no depth setting (spec #16 story 16) ----------
def test_a_platform_with_no_depth_is_at_version_depth():
    import advisories
    plats = vulnscan.load_platforms()
    unset = [p for p, c in plats.items() if "depth" not in c and c.get("cve_matching") != "manual"]
    assert {"juniper_junos", "arista_eos", "dell_os10", "extreme_exos"} <= set(unset)
    for p in unset:
        assert advisories.for_device(plats[p], {})["depth"] == "version", p


def test_version_matches_on_a_platform_with_no_depth_are_unconfirmed(tmp_path):
    """Junos, Dell OS10 and EXOS set no depth: every match is unconfirmed, never affected on the
    version alone, with the would-be priority, a lead where the config shows the feature, and the
    vendor advisory to check against where the scan has no check command."""
    shutil.copytree(FX / "advisories", tmp_path / "advisories")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    rep = json.loads(json.dumps(vulnscan.build(args), default=str))
    unset = {"srx-01", "dell-sw-01", "exos-sw-01"}
    assert not [x for f in rep["findings"] if f["type"] == "cve" for x in f["devices"] if x["device"] in unset]
    got = {(f["id"], x["device"]): x for f in rep["unconfirmed"] for x in f["devices"] if x["device"] in unset}
    assert {d for _, d in got} == unset
    for x in got.values():
        assert x["proof"]["condition"].startswith("version match only: ")
    srx = got[("CVE-2023-36845", "srx-01")]
    assert srx["priority"] == "P1" and srx["lead"] == "affected" and "J-Web looks on" in srx["proof"]["condition"]
    assert got[("CVE-2024-37125", "dell-sw-01")]["check_commands"] == []
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    unc = md[md.index("## Unconfirmed"):]
    assert "  - Check: " + vulnscan.report.NO_CHECK in unc
    gaps = {g["key"]: g for g in rep["coverage"]["gaps"]}
    # none of the three has check commands in conditions.yaml; dell-sw-01 and exos-sw-01 have no config
    # reader either, so their CVEs sit under that gap (test_coverage.py)
    assert "vendor advisory" in gaps["by_hand:version:srx-01"]["fix"]
    for n in ("dell-sw-01", "exos-sw-01"):
        assert "vendor advisory" in gaps[f"parser:{n}"]["fix"] and gaps[f"parser:{n}"]["cves"], n
        assert f"by_hand:version:{n}" not in gaps
