# Tests for version matching on the other Cisco platforms (issue #27): classic IOS, NX-OS, ASA,
# IOS XR and ISE are matched against Cisco's sources (Cisco CSAF, then CVE.org; openVuln with the
# user's key where Cisco's Software Checker covers the OS). Every match is the model's to judge
# (ADR 0002); on a platform that is not lab-tested its not-affected call is held as unconfirmed.
# IOS XE, which shares the cisco_ios profile with classic IOS, is lab-tested.
# Offline: Cisco CSAF and CVE.org responses are recorded in tests/fixtures/vendor-advisories
# (fetched 2026-11-26; CSAF files saved under the advisory ID's last part for the Windows path limit).
import json
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402
import credentials  # noqa: E402  (on the path through vulnscan's pluginlib)

REC = HERE / "fixtures" / "vendor-advisories"
SETTINGS = yaml.safe_load((HERE.parent / "settings" / "platforms.yaml").read_text(encoding="utf-8"))
PLATFORMS = vulnscan.load_platforms()
CSAF = {"CVE-2025-20352": "x4LPhte", "CVE-2024-20399": "xD9OhyOP", "CVE-2025-20115": "O7stePhX",
        "CVE-2025-20281": "ZAd2GnJ6", "CVE-2024-20359": "FLsNXF4h"}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def record(cid, platform):
    vendor = advisories.from_cisco_csaf(load(REC / "cisco" / f"{CSAF[cid]}.json"), cid,
                                        PLATFORMS[platform]["cna_product"])
    return advisories.trim(load(REC / "cveorg" / f"{cid}.json"), vendor=vendor)


def state(rec, ver, platform):
    return versions.affected_by(ver, rec["affected"], PLATFORMS[platform]["cna_product"])[0]


# ---------- settings: Cisco's sources are named in platforms.yaml ----------
def test_cisco_sources_are_settings_not_code_defaults():
    assert not hasattr(advisories, "CISCO_DEFAULTS")
    want = {"cisco_ios": "ios_or_iosxe", "cisco_asa": "asa", "cisco_nxos": "nxos",
            "cisco_xr": None, "cisco_ise": None}   # Cisco's Software Checker covers neither IOS XR nor ISE
    for p, os_ in want.items():
        assert SETTINGS[p]["advisory_source"] == "cisco_csaf", p
        assert SETTINGS[p].get("openvuln_os") == os_, p
        assert advisories.is_cisco(PLATFORMS[p]), p


def test_lab_tested_per_platform_and_per_os():
    """Issue #61: no depth setting is left (it chose the table path); profile_status says how far
    the model's calls are proven."""
    assert not [p for p, c in SETTINGS.items() if "depth" in c or "depth" in (c.get("by_os") or {}).get("IOS", {})]
    assert advisories.lab_tested(advisories.for_device(PLATFORMS["cisco_ios"], {"os": "IOS XE"}))
    assert not advisories.lab_tested(advisories.for_device(PLATFORMS["cisco_ios"], {"os": "IOS"}))
    for p in ("cisco_asa", "cisco_nxos", "cisco_xr", "cisco_ise"):
        assert not advisories.lab_tested(advisories.for_device(PLATFORMS[p], {})), p


# ---------- version matching on recorded advisories ----------
def test_classic_ios_is_matched_from_cisco_csaf_ios_family():
    rec = record("CVE-2025-20352", "cisco_ios")
    assert rec["source"] == "Cisco CSAF cisco-sa-snmp-x4LPhte"
    assert state(rec, "15.2(7)E8", "cisco_ios") == "affected"
    assert state(rec, "17.09.04a", "cisco_ios") == "affected"
    assert state(rec, "15.2(7)E99", "cisco_ios") == "unaffected"


def test_nxos_is_matched_from_cisco_csaf():
    rec = record("CVE-2024-20399", "cisco_nxos")
    assert rec["source"] == "Cisco CSAF cisco-sa-nxos-cmd-injection-xD9OhyOP"
    assert state(rec, "9.3(8)", "cisco_nxos") == "affected"
    assert state(rec, "10.4(3)", "cisco_nxos") == "unaffected"
    assert rec["workarounds"] == "There are no workarounds that address this vulnerability."


def test_ios_xr_csaf_without_releases_gives_cisco_text_and_cve_org_versions():
    # Cisco's IOS XR and ISE CSAF name the product only: no release list. The versions come from
    # CVE.org; the condition, workaround and exploitation text from Cisco's advisory.
    rec = record("CVE-2025-20115", "cisco_xr")
    assert rec["source"] == "CVE.org (text from Cisco CSAF cisco-sa-iosxr-bgp-dos-O7stePhX)"
    assert "cve_org_affected" not in rec
    assert rec["configurations"].startswith("At the time of publication, this vulnerability affected Cisco "
                                            "IOS XR Software if it had BGP confederation configured.")
    assert rec["workarounds"].startswith("There is a workaround that addresses this vulnerability.")
    assert state(rec, "7.9.2", "cisco_xr") == "affected"
    assert state(rec, "25.1.1", "cisco_xr") == "unaffected"


def test_ise_releases_and_patches_are_matched():
    rec = record("CVE-2025-20281", "cisco_ise")
    assert rec["source"].startswith("CVE.org (text from Cisco CSAF cisco-sa-ise-unauth-rce-ZAd2GnJ6")
    assert "regardless of device configuration" in rec["configurations"]
    assert state(rec, "3.3 Patch 2", "cisco_ise") == "affected"
    assert state(rec, "3.3", "cisco_ise") == "affected"          # 3.3.0 on CVE.org
    assert state(rec, "3.3 Patch 7", "cisco_ise") == "unaffected"
    assert state(rec, "3.2 Patch 4", "cisco_ise") == "unaffected"


def test_a_product_only_csaf_for_another_product_gives_nothing():
    doc = load(REC / "cisco" / "ZAd2GnJ6.json")
    assert advisories.from_cisco_csaf(doc, "CVE-2025-20281", PLATFORMS["cisco_xr"]["cna_product"]) is None


def test_ise_nvd_cpe_is_an_application_cpe():
    # NVD files ISE under cpe:2.3:a (an application), not :o: the fallback still matches it
    assert "a:cisco:identity_services_engine" in SETTINGS["cisco_ise"]["cpe"]
    rec = {"id": "CVE-2099-0001", "affected": [], "source": "CVE.org", "cpe": [
        {"criteria": "cpe:2.3:a:cisco:identity_services_engine:3.1:patch1:*:*:*:*:*:*", "vulnerable": True},
        {"criteria": "cpe:2.3:a:cisco:identity_services_engine:*:*:*:*:*:*:*:*", "vulnerable": True,
         "versionStartIncluding": "3.2", "versionEndExcluding": "3.4"}]}
    cache = {"platform_cves": {"cisco_ise": ["CVE-2099-0001"]}, "records": {"CVE-2099-0001": rec}}
    hits, _ = advisories.match({"platform": "cisco_ise", "version": "3.3 Patch 2"}, PLATFORMS["cisco_ise"], cache)
    assert [h["matched_by"] for h in hits] == ["NVD CPE data"]


# ---------- the scan: unconfirmed calls with Cisco's condition and the commands to check it ----------
IOS_CONFIG = "".join(f"{line}\n" for line in (
    "version 15.2", "service password-encryption", "hostname {n}", "no ip domain-lookup", "ip routing",
    "spanning-tree mode rapid-pvst", "vlan 10", " name users", "interface GigabitEthernet0/1",
    " ip address 10.0.0.1 255.255.255.0", "interface Vlan10", " ip address 10.0.10.1 255.255.255.0",
    "no ip http server", "no ip http secure-server", "no vstack", "snmp-server community s3cr3t RO",
    "line vty 0 4", " transport input ssh", "end"))
DEVICES = {  # name: (device_type, show-version.txt, running config or None)
    "ios-01": ("cisco_ios", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, "
                            "RELEASE SOFTWARE (fc1)\ncisco WS-C2960X-48FPD-L (APM86XXX) processor with 524288K\n",
               IOS_CONFIG),
    "xe-01": ("cisco_ios", "Cisco IOS XE Software, Version 17.09.04a\ncisco C9300-48P (X86) processor with 1K\n",
              IOS_CONFIG),
    "nx-01": ("cisco_nxos", "Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)\n"
                            "  cisco Nexus9000 C93180YC-FX Chassis\n", None),
    "asa-01": ("cisco_asa", "Cisco Adaptive Security Appliance Software Version 9.18(3)56\nHardware:   ASA5516\n",
               None),
    "xr-01": ("cisco_xr", "Cisco IOS XR Software, Version 7.9.2\n", None),
    "ise-01": ("cisco_ise", "Cisco Identity Services Engine\n---------------------------------------------\n"
                            "Version      : 3.3.0.430\n\nCisco Identity Services Engine Patch\n"
                            "---------------------------------------------\nVersion      : 2\n", None),
}
CONFIG_FILE = {"cisco_ios": "show-running-config-view-full.txt"}


class FakeNet:
    """Serves the recorded Cisco CSAF and CVE.org responses by URL."""

    def get(self, url, headers=None, tries=4):
        if url == advisories.KEV_URL:
            return json.dumps({"catalogVersion": "2026.11.26", "vulnerabilities": []}).encode()
        if url.startswith(advisories.EPSS_URL):
            return b'{"data": []}'
        if url.startswith(advisories.CVE_URL):
            f = REC / "cveorg" / f"{url.rsplit('/', 1)[1]}.json"
        elif url.startswith("https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/"):
            f = REC / "cisco" / f"{url.rsplit('/', 1)[1][:-5].rsplit('-', 1)[1]}.json"
        else:
            raise AssertionError(f"unexpected URL {url}")
        return f.read_bytes() if f.exists() else None


@pytest.fixture(scope="module")
def rep(tmp_path_factory):
    root = tmp_path_factory.mktemp("scan")
    repo, out = root / "repo", root / "out"
    for name, (platform, text, config) in DEVICES.items():
        (repo / "lab" / name).mkdir(parents=True)
        (repo / "lab" / name / "show-version.txt").write_text(text, encoding="utf-8")
        if config:
            (repo / "lab" / name / CONFIG_FILE[platform]).write_text(config.format(n=name), encoding="utf-8")
    (repo / "inventory.yaml").write_text(yaml.safe_dump({"devices": [
        {"name": n, "host": "192.0.2.10", "site": "lab", "device_type": t} for n, (t, _, _) in DEVICES.items()]}),
        encoding="utf-8")
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(advisories, "http_get", FakeNet().get)
        mp.setattr(credentials.keyring, "get_password", lambda *a: None)
        for n in advisories.PSIRT_KEY:
            mp.delenv(credentials.env_name(n), raising=False)
        advisories.fetch(PLATFORMS, sorted({t for t, _, _ in DEVICES.values()}), out / "advisories",
                         only=sorted(CSAF), log=lambda *a: None)
    finally:
        mp.undo()
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), default=str))


def calls(rep, device):
    return {f["id"]: (sec, x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
            if f.get("type", "cve") == "cve" for x in f["devices"] if x["device"] == device}


EXPECT = {"ios-01": {"CVE-2025-20352"}, "nx-01": {"CVE-2024-20399"}, "asa-01": {"CVE-2024-20359"},
          "xr-01": {"CVE-2025-20115"}}


def test_every_match_on_every_cisco_platform_waits_for_the_models_call(rep):
    # the model judges on every platform (issue #60): with no call yet, each match is unconfirmed
    for dev, cves in EXPECT.items():
        got = calls(rep, dev)
        assert set(got) == cves, (dev, sorted(got))
        for cid, (sec, x) in got.items():
            assert sec == "unconfirmed" and x["status"] == "unconfirmed", (dev, cid)
            assert x["reason"]["code"] == "not judged" and x["model_call"]["state"] == "waiting", (dev, cid)
            assert "version match only" not in json.dumps(x), (dev, cid)
            assert x["conditions"] and x["workaround"], (dev, cid)


def test_classic_ios_and_ios_xe_both_wait_for_the_models_call(rep):
    _, ios = calls(rep, "ios-01")["CVE-2025-20352"]
    assert ios["matched_by"] == "Cisco CSAF cisco-sa-snmp-x4LPhte"
    assert ios["reason"]["code"] == "not judged" and ios["model_call"] == {"state": "waiting"}
    assert ios["check_commands"] == ["show running-config | include snmp-server community",
                                     "show running-config | include snmp-server group", "show snmp user"]
    sec, xe = calls(rep, "xe-01")["CVE-2025-20352"]
    # IOS XE is on the run-time path: until the model has judged the match it is unconfirmed (issue #58)
    assert sec == "unconfirmed" and xe["reason"]["code"] == "not judged" and "lead" not in xe
    assert xe["model_call"] == {"state": "waiting"}


def test_unconfirmed_calls_carry_cisco_conditions_and_check_commands(rep):
    _, x = calls(rep, "xr-01")["CVE-2025-20115"]
    assert x["matched_by"] == "CVE.org (text from Cisco CSAF cisco-sa-iosxr-bgp-dos-O7stePhX)"
    assert "BGP confederation" in x["conditions"]
    assert x["workaround"].startswith("There is a workaround")
    assert "show running-config router bgp" in x["check_commands"]       # Cisco's own command, as Cisco writes it
    _, x = calls(rep, "nx-01")["CVE-2024-20399"]
    assert x["conditions"].startswith("At the time of publication, this vulnerability affected")
    _, x = calls(rep, "asa-01")["CVE-2024-20359"]
    assert x["conditions"].startswith("This vulnerability affects Cisco products if they are running")


def test_ise_cve_with_no_condition_waits_for_the_models_call(rep):
    # Cisco: "regardless of device configuration": the model reads that and calls it affected with
    # no_condition (judging-calls.md); until it has, the match is unconfirmed at its worst case
    sec, x = calls(rep, "ise-01")["CVE-2025-20281"]
    assert sec == "unconfirmed" and x["reason"]["code"] == "not judged"
    assert x["version"] == "3.3 Patch 2"
