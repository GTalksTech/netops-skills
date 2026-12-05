# Tests for FortiOS at full depth (issue #34): every version match on a FortiGate gets an affected,
# unconfirmed or not-affected call from the vendor's condition and the saved show output, at the
# scan-run seam (spec #16, seam 1): a snapshot folder and a recorded advisory cache in, the report
# JSON out.
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
LAB = FX / "lab-v2" / "fw-01"
# The four FortiOS CVEs that list 8.0.1, as the scan cached them on 2026-11-26 (live fetch).
LAB_RECORDS = FX / "lab-v2" / "fortios-advisories"


def scan(tmp_path, extra=()):
    """The lab FortiGate's saved output at site 'lab'; extra: CVE records added to the cache."""
    repo = tmp_path / "repo"
    shutil.copytree(LAB, repo / "lab" / "fw-01")
    (repo / "inventory.yaml").write_text("defaults: {device_type: fortinet}\ndevices:\n"
                                         "  - {name: fw-01, site: lab}\n", encoding="utf-8")
    cache = tmp_path / "out" / "advisories"
    shutil.copytree(FX / "advisories", cache)
    idx = json.loads((cache / "index.json").read_text(encoding="utf-8"))
    for rec in [json.loads(p.read_text(encoding="utf-8")) for p in sorted(LAB_RECORDS.glob("*.json"))] + list(extra):
        (cache / "cve" / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
        idx["platform_cves"]["fortinet"].append(rec["id"])
    (cache / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    args = type("A", (), {"repo": str(repo), "out": str(tmp_path / "out"), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), default=str))


def calls(rep):
    return {f["id"]: (sec, x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
            if f.get("type", "cve") == "cve" for x in f["devices"]}


VERSION = "get-system-status.txt: Version: FortiGate-VM64 v8.0.1,build0245,260909 (GA.F)"


def test_lab_fortigate_calls_checked_by_hand(tmp_path):
    """The sanitized lab v2 FortiGate (FortiOS 8.0.1, CML), every call checked by hand 2026-11-26
    against its saved show.txt and each Fortinet advisory:
    - CVE-2026-126256 (FG-IR-26-270, kernel, crafted packets): the advisory names no condition, so
      affected on the version alone.
    - CVE-2026-126253 (FG-IR-26-267, ospf daemon): show.txt has no 'config router' section at all,
      although hq-edge-rtr-01 and hq-dist-sw-01 run OSPF on the subnets of port2 and port3: the
      snapshot account (accprofile cli-readonly) most likely cannot see routing. Unconfirmed: needs
      'show router ospf' on the live device. By the neighbours' configs it is most likely affected.
    - CVE-2026-126254 (FG-IR-26-268, iBGP neighbor): the same hidden routing: unconfirmed, needs
      'show router bgp'. The edge router's BGP is eBGP to the ISP, none toward the FortiGate.
    - CVE-2026-126255 (FG-IR-26-269, sshd, only with GCP OS Login): OS Login is Google Cloud
      instance metadata, never in the config: unconfirmed. By hand: the lab runs on CML (KVM),
      not Google Cloud, so not affected, but no saved output proves it.
    No cached CVE from before (FG-IR-22-377, 24-015, 24-036, 24-535) lists 8.0.1."""
    got = calls(scan(tmp_path))
    assert {cid: sec for cid, (sec, _) in got.items()} == {
        "CVE-2026-126256": "findings", "CVE-2026-126253": "unconfirmed",
        "CVE-2026-126254": "unconfirmed", "CVE-2026-126255": "unconfirmed"}
    for _, x in got.values():
        assert x["proof"]["version"] == VERSION and "lead" not in x
        assert x["proof"]["basis"] == "vendor advisory condition (conditions.yaml)"

    _, x = got["CVE-2026-126256"]
    assert x["status"] == "affected" and x["proof"]["lines"] == []
    assert x["proof"]["condition"].startswith("the advisory names no configuration condition")
    assert x["matched_by"] == "CVE.org"

    expect = {"CVE-2026-126253": ("ospf", ["show router ospf", "get router info ospf neighbor"], "OSPF is configured"),
              "CVE-2026-126254": ("ibgp", ["show router bgp", "get router info bgp summary"], "BGP has an iBGP"),
              "CVE-2026-126255": ("gcp_os_login", ["get system status"], 'Fortinet: "The product is impacted only')}
    for cid, (feat, checks, cond) in expect.items():
        _, x = got[cid]
        assert x["status"] == "unconfirmed" and x["unknown"] == [feat], cid
        assert x["check_commands"] == checks and x["conditions"].startswith(cond), cid
        # Fortinet publishes no workaround for these three: the call points to the advisory
        assert x["workaround"] == "see the workarounds section of the advisory", cid
    assert "config router ospf" in got["CVE-2026-126253"][1]["proof"]["condition"]
    assert "Google Cloud instance metadata" in got["CVE-2026-126255"][1]["proof"]["condition"]
    assert got["CVE-2026-126253"][1]["matched_by"] == "Fortinet PSIRT CSAF FG-IR-26-267"


def _rec(cid, title):
    """A FortiOS CVE listing 8.0.1 whose text names one feature (keyword match, no advisory map)."""
    return {"id": cid, "title": title, "description": f"{title} in FortiOS may allow a remote attacker in.",
            "published": "2026-11-01", "cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            "ssvc": {}, "affected": [{"product": "FortiOS", "versions": [
                {"version": "8.0.0", "lessThanOrEqual": "8.0.1", "status": "affected"}]}],
            "cpe": [], "refs": [f"https://fortiguard.fortinet.com/psirt/FG-IR-26-9{cid[-2:]}"], "configurations": "",
            "sig_ids": [], "vendor_exploited": None, "kev_adp": None}


def test_lab_not_affected_calls_show_the_config_lines_that_rule_them_out(tmp_path):
    """On the lab config, a feature that is off is shown by the lines that rule it out: every
    allowaccess line (none has fgfm) and the SSL VPN section (no source-interface). These CVEs are
    matched by keywords in their text, not a mapped vendor condition, so an off feature leaves the
    call unconfirmed with those lines as the lead (review 2026-12-05). The admin web UI is on (https
    on port1, the mgmt port), not on the internet-facing port2."""
    rep = scan(tmp_path, [_rec("CVE-2026-99901", "Heap overflow in fgfmd"),
                          _rec("CVE-2026-99902", "Out-of-bounds write in sslvpnd"),
                          _rec("CVE-2026-99903", "Authentication bypass in the administrative interface")])
    got = calls(rep)
    sec, x = got["CVE-2026-99901"]
    assert sec == "unconfirmed" and x["status"] == "unconfirmed"
    assert x["proof"]["condition"] == ("the CVE text names FortiManager access (fgfm), which is off (no interface "
                                       "allows fgfm (allowaccess on port1, port2, port3, fortilink)), but the "
                                       "vendor's condition is not mapped yet: check the advisory's vulnerable "
                                       "products section")
    assert x["proof"]["lines"] == ["port1: set allowaccess ping https ssh", "port2: set allowaccess ping",
                                   "port3: set allowaccess ping", "fortilink: set allowaccess ping fabric"]
    sec, x = got["CVE-2026-99902"]
    assert sec == "unconfirmed"
    assert "SSL VPN, which is off (no source-interface under 'config vpn ssl settings')" in x["proof"]["condition"]
    assert x["proof"]["lines"] == ["config vpn ssl settings", "set banned-cipher SHA1 SHA256 SHA384",
                                   "set servercert ''", "set port 443"]
    sec, x = got["CVE-2026-99903"]
    assert sec == "findings" and x["proof"]["lines"] == ["port1: set allowaccess ping https ssh"]
    assert not x["inputs"]["publicly_exposed"]
    assert x["why"]["publicly_exposed"] == "the admin web interface is on, but not on an internet-facing interface"
    # keyword-only calls stay out of the not-affected appendix: they are in the unconfirmed section
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    appendix = md.split("## Appendix: not affected", 1)[1]
    assert "CVE-2026-99901" not in appendix and "CVE-2026-99901" in md
