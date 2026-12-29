# Tests for Check Point Gaia advisories, CVE.org cross-check, Jumbo Hotfix take reading and
# coverage gaps (issue #32).
# Offline: uses real saved copies from Check Point's public advisory index
# (tests/fixtures/vendor-advisories/checkpoint/getAllActive.json, trimmed from getAllActive fetched
# 2026-12-29), CVE.org (cveorg/CVE-2026-85102.json, fetched 2026-12-29), and the real R82 lab VM
# recording (evals/lab-check/recordings/checkpoint_gaia-R82.json). Clock is pinned for dated checks.
import datetime as dt
import json
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
ROOT = HERE.parents[4]
sys.path.insert(0, str(SKILL / "scripts"))
import advisories  # noqa: E402
import support  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402
import devicefacts  # noqa: E402  (on the path through vulnscan's pluginlib)

REC = HERE / "fixtures" / "vendor-advisories"
LAB_RECORDING = ROOT / "evals" / "lab-check" / "recordings" / "checkpoint_gaia-R82.json"
TODAY = dt.date(2026, 12, 29)
NOW = dt.datetime(2026, 12, 29, 12, 0, tzinfo=dt.timezone.utc)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def index_items():
    return load(REC / "checkpoint" / "getAllActive.json")


def item_by_cve(cid):
    return next(a for a in index_items() if (a.get("cveId") or "").upper() == cid.upper())


def cve_org(cid):
    return load(REC / "cveorg" / f"{cid}.json")


def cp_rx():
    return vulnscan.load_platforms()["checkpoint_gaia"]["cna_product"]


def cp_record(cid):
    item = item_by_cve(cid)
    org_file = REC / "cveorg" / f"{cid}.json"
    org = load(org_file) if org_file.exists() else {
        "cveMetadata": {"cveId": cid, "datePublished": "2026-09-09T00:00:00Z", "state": "PUBLISHED"},
        "containers": {"cna": {"affected": [], "descriptions": [{"lang": "en", "value": item.get("summary", "")}],
                               "references": [{"url": item["url"]}] if item.get("url") else []}},
    }
    return advisories.trim(org, vendor=advisories.from_checkpoint(item, cid, cp_rx()))


def state(rec, ver):
    return versions.affected_by(ver, rec["affected"], cp_rx())[0]


# ---------- Check Point version comparison, trains, and CVE.org prose ----------
def test_checkpoint_version_ordering_and_trains():
    ordered = [
        "R80.40 Take 100", "R81 Take 99", "R81.10 Take 150", "R81.20 Take 65", "R81.20 Take 165",
        "R82", "R82 Take 0", "R82 Take 103", "R82 Take 125", "R82 Take 126",
        "R82.10", "R82.10 Take 0", "R82.10 Take 43", "R82.10 Take 44",
        "R82.20 Take 0", "R82.20 Take 14",
    ]
    for a, b in zip(ordered, ordered[1:]):
        assert versions.cmp(a, b) < 0, (a, b)
        assert versions.cmp(b, a) > 0, (b, a)
    assert versions.train("R82") == versions.train("R82 Take 0") == versions.train("R82 Take 126")
    assert versions.train("R82 Take 126") != versions.train("R82.10 Take 0")
    assert versions.train("R82.10 Take 43") == versions.train("R82.10 Take 44")
    assert versions.first_per_train(["R82 Take 132", "R82 Take 126", "R82.10 Take 44"]) == [
        "R82 Take 126", "R82.10 Take 44"]
    assert versions.clears("R82 Take 130", ["R82 Take 126"])
    assert not versions.clears("R82 Take 125", ["R82 Take 126"])
    assert not versions.clears("R82.10 Take 0", ["R82 Take 126"])


def test_support_train_recognizes_checkpoint_releases():
    assert support.train("R82") == "R82"
    assert support.train("R82 Take 0") == "R82"
    assert support.train("R82 Take 126") == "R82"
    assert support.train("R82.10 Take 44") == "R82.10"
    assert support.train("R81.20 Take 65") == "R81.20"


def test_cve_org_checkpoint_prose_versions_match():
    rec = advisories.trim(cve_org("CVE-2026-85102"))
    assert state(rec, "R82.10 Take 43") == "affected"
    assert state(rec, "R82.10 Take 44") == "unaffected"
    assert state(rec, "R82 Take 0") == "affected"
    assert state(rec, "R82 Take 125") == "affected"
    assert state(rec, "R82 Take 126") == "unaffected"
    assert state(rec, "R81.20 Take 165") == "affected"
    assert state(rec, "R81.20 Take 166") == "unaffected"
    assert state(rec, "R82.20 Take 0") == "unaffected"
    assert versions.from_prose({"version": "R82.10 with Jumbo Hotfix Take 43 or below", "status": "affected"}) == {
        "version": "R82.10", "lessThanOrEqual": "R82.10 Take 43", "status": "affected"}


# ---------- Check Point advisory index parsing (saved getAllActive.json) ----------
@pytest.mark.parametrize("cid,ver,expect", [
    # sk1000117 / CVE-2026-85102: Below take 166 / 126 / 44, EOS All, R82.20 not listed
    ("CVE-2026-85102", "R82 Take 0", "affected"),
    ("CVE-2026-85102", "R82 Take 125", "affected"),
    ("CVE-2026-85102", "R82 Take 126", "unaffected"),
    ("CVE-2026-85102", "R82", "affected"),              # unknown take: never ruled out
    ("CVE-2026-85102", "R82.10 Take 43", "affected"),
    ("CVE-2026-85102", "R82.10 Take 44", "unaffected"),
    ("CVE-2026-85102", "R81.20 Take 165", "affected"),
    ("CVE-2026-85102", "R81.20 Take 166", "unaffected"),
    ("CVE-2026-85102", "R81.10 Take 190", "affected"),  # R81.10 (EOS): All
    ("CVE-2026-85102", "R82.20 Take 0", "unaffected"),
    # sk182336 / CVE-2024-24919: Prior to JHF Take 150 / 65 (Spark rows ignored)
    ("CVE-2024-24919", "R81.10 Take 149", "affected"),
    ("CVE-2024-24919", "R81.10 Take 150", "unaffected"),
    ("CVE-2024-24919", "R81.20 Take 64", "affected"),
    ("CVE-2024-24919", "R81.20 Take 65", "unaffected"),
    ("CVE-2024-24919", "R82 Take 0", "unaffected"),
    # sk1000302 / CVE-2026-109618: Check Point Firewall, "take N and below"
    ("CVE-2026-109618", "R82 Take 130", "affected"),
    ("CVE-2026-109618", "R82 Take 131", "unaffected"),
    ("CVE-2026-109618", "R82.20 Take 10", "affected"),
    ("CVE-2026-109618", "R82.20 Take 11", "unaffected"),
    # sk184992 / CVE-2026-48136: Other "All releases from R81.10 and below" + Prior to JHF Take 141/103/19
    ("CVE-2026-48136", "R80.40 Take 200", "affected"),
    ("CVE-2026-48136", "R81.10 Take 190", "affected"),
    ("CVE-2026-48136", "R81.20 Take 140", "affected"),
    ("CVE-2026-48136", "R81.20 Take 141", "unaffected"),
    ("CVE-2026-48136", "R82 Take 102", "affected"),
    ("CVE-2026-48136", "R82 Take 103", "unaffected"),
    # sk185033 / CVE-2026-50751: Take N or below
    ("CVE-2026-50751", "R82.10 Take 19", "affected"),
    ("CVE-2026-50751", "R82.10 Take 20", "unaffected"),
    # sk183054 / CVE-2024-52887: Mobile Access / SSL VPN
    ("CVE-2024-52887", "R82 Take 13", "affected"),
    ("CVE-2024-52887", "R82 Take 14", "unaffected"),
    # sk1000538 / CVE-2026-151113: All on R81.20..R82.20
    ("CVE-2026-151113", "R82 Take 999", "affected"),
    ("CVE-2026-151113", "R82.20 Take 0", "affected"),
    # sk182145 / CVE-2024-21626: affected = "None" explicitly marks gateway unaffected
    ("CVE-2024-21626", "R82 Take 0", "unaffected"),
])
def test_checkpoint_versions_from_advisory_index(cid, ver, expect):
    assert state(cp_record(cid), ver) == expect


def test_checkpoint_record_carries_source_severity_cvss_fixes_and_condition():
    rec = cp_record("CVE-2026-85102")
    assert rec["source"] == "Check Point Security Advisories sk1000117"
    assert rec["vendor_severity"] == {"rating": "Critical", "source": "Check Point Security Advisories sk1000117"}
    assert rec["cvss"]["score"] == 9.8 and rec["cvss"]["version"] == "3.1"
    assert rec["cvss"]["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert rec["refs"][0] == "https://support.checkpoint.com/results/sk/sk1000117"
    assert rec["ssvc"]["exploitation"] == "active" and rec["kev_adp"] == "2026-09-22"
    assert versions.fix_points(rec["affected"], cp_rx()) == ["R81.20 Take 166", "R82 Take 126", "R82.10 Take 44"]
    adv = rec["advisory"]
    assert adv["id"] == "sk1000117" and adv["url"] == "https://support.checkpoint.com/results/sk/sk1000117"
    assert adv["condition"]["source"] == "Check Point Security Advisories sk1000117, summary"
    assert "VPN negotiation" in adv["condition"]["text"]
    # "take N and below" never invents Take N+1 as a fixed release
    rec302 = cp_record("CVE-2026-109618")
    assert versions.fix_points(rec302["affected"], cp_rx()) == []
    assert rec302["cvss"]["version"] == "4.0"
    # bare CVSS 4.0 vector in sk1000538 is normalized too
    rec538 = cp_record("CVE-2026-151113")
    assert rec538["cvss"]["version"] == "4.0" and rec538["cvss"]["vector"].startswith("CVSS:4.0/AV:N/")


def test_management_only_details_in_sk_and_ambiguous_bare_digits_return_none():
    rx = cp_rx()
    # sk1000171 is Security Management Server only: never matches a gateway
    assert advisories.from_checkpoint(item_by_cve("CVE-2026-93616"), "CVE-2026-93616", rx) is None
    # sk182839 says "Details in SK" for Gaia gateways: fall back to CVE.org
    assert advisories.from_checkpoint(item_by_cve("CVE-2024-0105"), "CVE-2024-0105", rx) is None
    # sk1000118 has ambiguous bare digits ("166", "126", "44"): fall back to CVE.org
    assert advisories.from_checkpoint(item_by_cve("CVE-2026-85103"), "CVE-2026-85103", rx) is None
    # wrong CVE ID
    assert advisories.from_checkpoint(item_by_cve("CVE-2026-85102"), "CVE-2099-0001", rx) is None


def test_cross_check_with_cve_org_agrees_on_supported_and_flags_eos_difference():
    rec = cp_record("CVE-2026-85102")
    pcfg = vulnscan.load_platforms()["checkpoint_gaia"]
    cache = {"platform_cves": {"checkpoint_gaia": ["CVE-2026-85102"]}, "records": {"CVE-2026-85102": rec}}
    hits, stats = advisories.match({"platform": "checkpoint_gaia", "version": "R82 Take 0"}, pcfg, cache)
    assert len(hits) == 1 and hits[0]["matched_by"] == "Check Point Security Advisories sk1000117"
    assert not hits[0]["disagree"] and not stats["disagree"]
    hits, stats = advisories.match({"platform": "checkpoint_gaia", "version": "R82 Take 126"}, pcfg, cache)
    assert hits == [] and not stats["disagree"]
    # R81.10 (EOS) is listed as All in Check Point's index, omitted in CVE.org -> index wins, disagreement noted
    hits, stats = advisories.match({"platform": "checkpoint_gaia", "version": "R81.10 Take 190"}, pcfg, cache)
    assert len(hits) == 1 and stats["disagree"] == ["CVE-2026-85102"]


def test_checkpoint_upgrade_target_picks_highest_required_jhf_take():
    pcfg = vulnscan.load_platforms()["checkpoint_gaia"]
    hits = [{"cve": "CVE-2026-85102", "record": cp_record("CVE-2026-85102")},
            {"cve": "CVE-2026-48136", "record": cp_record("CVE-2026-48136")}]
    fx = vulnscan.fixed_releases(hits, "R82 Take 0", pcfg)
    assert fx["CVE-2026-85102"] == ["R82 Take 126", "R82.10 Take 44"]
    assert fx["CVE-2026-48136"] == ["R82 Take 103", "R82.10 Take 19"]
    assert versions.upgrade_target("R82 Take 0", fx)["target"] == "R82 Take 126"


# ---------- fetch: vendor index first, CVE.org fallback (offline) ----------
class FakeNet:
    def __init__(self, down=()):
        self.down, self.seen = tuple(down), []

    def get(self, url, headers=None, tries=4):
        self.seen.append(url)
        if url.startswith(self.down):
            raise RuntimeError(f"{url}: URLError (after 4 tries)")
        if url == advisories.KEV_URL:
            return json.dumps({"catalogVersion": "2026.12.29", "vulnerabilities": [
                {"cveID": "CVE-2026-85102", "vendorProject": "Check Point",
                 "product": "Quantum Security Gateway", "vulnerabilityName": "Check Point VPN RCE",
                 "dateAdded": "2026-09-22"}]}).encode()
        if url.startswith(advisories.EPSS_URL):
            return b'{"data": []}'
        if url == advisories.CP_INDEX:
            return (REC / "checkpoint" / "getAllActive.json").read_bytes()
        if url.startswith(advisories.CP_ADVISORY):
            if url.startswith(self.down):
                raise RuntimeError(f"{url}: URLError (after 2 tries)")
            f = REC / "checkpoint" / "sk" / (url.rsplit("/", 1)[1] + ".html")
            return f.read_bytes() if f.exists() else None
        if url.startswith(advisories.CVE_URL):
            cid = url.rsplit("/", 1)[1]
            f = REC / "cveorg" / f"{cid}.json"
            if f.exists():
                return f.read_bytes()
            return None
        raise AssertionError(f"unexpected URL {url}")


def test_fetch_reads_checkpoint_index_once_and_falls_back_to_cve_org(tmp_path, monkeypatch):
    platforms = vulnscan.load_platforms()
    net = FakeNet()
    monkeypatch.setattr(advisories, "http_get", net.get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    idx = advisories.fetch(platforms, ["checkpoint_gaia"], tmp_path / "adv", only=["CVE-2026-85102"],
                           log=lambda *a: None)
    rec = load(tmp_path / "adv" / "cve" / "CVE-2026-85102.json")
    assert rec["source"] == "Check Point Security Advisories sk1000117"
    assert idx["sources"]["vendor"] == {"checkpoint_advisories": 1}
    assert net.seen.count(advisories.CP_INDEX) == 1

    # When Check Point index is down, falls back to CVE.org and retries on next fetch
    down = FakeNet(down=(advisories.CP_INDEX,))
    monkeypatch.setattr(advisories, "http_get", down.get)
    out2 = tmp_path / "adv2"
    idx2 = advisories.fetch(platforms, ["checkpoint_gaia"], out2, only=["CVE-2026-85102"], log=lambda *a: None)
    rec2 = load(out2 / "cve" / "CVE-2026-85102.json")
    assert rec2["source"] == "CVE.org" and rec2["vendor_retry"] is True
    assert idx2["sources"]["cve_org_fallback"] == 1 and idx2["sources"]["errors"]
    assert state(rec2, "R82 Take 125") == "affected" and state(rec2, "R82 Take 126") == "unaffected"
    # Next run with index back upgrades the cached record
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    advisories.fetch(platforms, ["checkpoint_gaia"], out2, only=["CVE-2026-85102"], log=lambda *a: None)
    rec2_after = load(out2 / "cve" / "CVE-2026-85102.json")
    assert rec2_after["source"] == "Check Point Security Advisories sk1000117"
    assert "vendor_retry" not in rec2_after


# ---------- Jumbo Hotfix take reading from real lab VM recording and snapshot files ----------
def write_snapshot(repo, site, name, files):
    folder = repo / site / name
    folder.mkdir(parents=True, exist_ok=True)
    for fname, content in files.items():
        (folder / fname).write_text(content, encoding="utf-8")


def lab_files():
    """Real outputs from evals/lab-check/recordings/checkpoint_gaia-R82.json (pass 1)."""
    rec = load(LAB_RECORDING)
    outs = rec["passes"][0]["outputs"]
    return {
        "show-version-all.txt": "\n".join(outs["show version all"]) + "\n",
        "show-installer-packages-installed.txt": "\n".join(
            ln for ln in outs["show installer packages installed"] if not ln.startswith("** ")
        ) + "\n",
        "show-installer-cpinfo.txt": "\n".join(outs["show installer cpinfo"]) + "\n",
        "show-asset-all.txt": "\n".join(outs["show asset all"]) + "\n",
    }


def test_real_lab_recording_reads_r82_take_0_and_ignores_autoupdate_bundles(tmp_path):
    write_snapshot(tmp_path, "lab", "cp-lab", lab_files())
    rec = devicefacts.read_device({"name": "cp-lab", "site": "lab", "device_type": "checkpoint_gaia"},
                                  tmp_path, devicefacts.load_platforms())
    assert rec["version"] == "R82 Take 0"
    assert rec["model"] == "VMware Virtual Platform"
    assert "show-version-all.txt:" in rec["version_evidence"]
    assert "show-installer-cpinfo.txt:" in rec["version_evidence"]
    assert "no Jumbo Hotfix" in rec["version_evidence"]
    assert not any("Jumbo Hotfix take" in n for n in rec["notes"])


def test_jumbo_take_is_read_from_cpinfo_and_packages_installed(tmp_path):
    files = lab_files()
    files["show-installer-cpinfo.txt"] = files["show-installer-cpinfo.txt"].replace(
        "[CPUpdates]\n", "[CPUpdates]\n\tBUNDLE_R82_JUMBO_HF_MAIN\tTake:  126\n", 1)
    write_snapshot(tmp_path, "hq", "cp-cpinfo", files)
    rec = devicefacts.read_device({"name": "cp-cpinfo", "site": "hq", "device_type": "checkpoint_gaia"},
                                  tmp_path, devicefacts.load_platforms())
    assert rec["version"] == "R82 Take 126"
    assert "BUNDLE_R82_JUMBO_HF_MAIN" in rec["version_evidence"]

    # Fallback: show-installer-packages-installed.txt alone (no cpinfo file)
    write_snapshot(tmp_path, "hq", "cp-pkg", {
        "show-version-all.txt": files["show-version-all.txt"],
        "show-installer-packages-installed.txt": "Check_Point_R82_JUMBO_T91.tgz    Installed\n",
    })
    rec2 = devicefacts.read_device({"name": "cp-pkg", "site": "hq", "device_type": "checkpoint_gaia"},
                                   tmp_path, devicefacts.load_platforms())
    assert rec2["version"] == "R82 Take 91"
    assert "show-installer-packages-installed.txt:" in rec2["version_evidence"]

    # Fallback: show-installer-packages-installed.txt with no packages installed -> Take 0
    write_snapshot(tmp_path, "hq", "cp-pkg0", {
        "show-version-all.txt": files["show-version-all.txt"],
        "show-installer-packages-installed.txt": "Show packages: no packages to display\n",
    })
    rec3 = devicefacts.read_device({"name": "cp-pkg0", "site": "hq", "device_type": "checkpoint_gaia"},
                                   tmp_path, devicefacts.load_platforms())
    assert rec3["version"] == "R82 Take 0"
    assert "no Jumbo Hotfix" in rec3["version_evidence"]


def test_management_api_fallback_gives_major_version_and_reports_missing_take(tmp_path):
    # Management API returns major version only (no Jumbo Hotfix field)
    write_snapshot(tmp_path, "branch", "cp-api-only", {
        "management-server-vpn-communities.txt": (
            '# VPN settings of this gateway on the Check Point management server "cp-mgmt", read over its web API\n'
            'gateway "cp-api-only"\n'
            ' type simple-gateway\n'
            ' version R82.10\n'
            ' ipv4-address 192.0.2.10\n'
        ),
    })
    rec = devicefacts.read_device({"name": "cp-api-only", "site": "branch", "device_type": "checkpoint_gaia"},
                                  tmp_path, devicefacts.load_platforms())
    assert rec["version"] == "R82.10"
    assert "management-server-vpn-communities.txt:" in rec["version_evidence"]
    assert any("Jumbo Hotfix take not found" in n for n in rec["notes"])


# ---------- end-to-end scan and coverage gaps ----------
def build_scan(tmp_path, monkeypatch, devices_cfg, snap_files, snap_report=None):
    monkeypatch.setattr(vulnscan, "_today", lambda: TODAY)
    monkeypatch.setattr(vulnscan, "_now", lambda: NOW)
    repo, out = tmp_path / "repo", tmp_path / "out"
    for name, files in snap_files.items():
        site = next(d["site"] for d in devices_cfg if d["name"] == name)
        write_snapshot(repo, site, name, files)
    (repo / "inventory.yaml").write_text(yaml.safe_dump({"devices": devices_cfg}), encoding="utf-8")
    if snap_report is not None:
        (repo / ".snapshot").mkdir(exist_ok=True)
        (repo / ".snapshot" / "last-report.json").write_text(json.dumps(snap_report), encoding="utf-8")
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    advisories.fetch(vulnscan.load_platforms(), ["checkpoint_gaia"], out / "advisories",
                     only=["CVE-2026-85102"], log=lambda *a: None)
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), default=str))


def test_scan_matches_lab_r82_take_0_and_rules_out_take_126_without_take_gap(tmp_path, monkeypatch):
    patched = lab_files()
    patched["show-installer-cpinfo.txt"] = patched["show-installer-cpinfo.txt"].replace(
        "[CPUpdates]\n", "[CPUpdates]\n\tBUNDLE_R82_JUMBO_HF_MAIN\tTake:  126\n", 1)
    devs = [
        {"name": "cp-lab", "host": "192.0.2.10", "site": "lab", "device_type": "checkpoint_gaia"},
        {"name": "cp-patched", "host": "192.0.2.11", "site": "lab", "device_type": "checkpoint_gaia"},
    ]
    rep = build_scan(tmp_path, monkeypatch, devs, {"cp-lab": lab_files(), "cp-patched": patched})
    # cp-lab (R82 Take 0) matches CVE-2026-85102 (unconfirmed: waiting for model call, never Lab-tested yet)
    unc = {x["device"]: x for f in rep["unconfirmed"] if f["id"] == "CVE-2026-85102" for x in f["devices"]}
    assert set(unc) == {"cp-lab"}
    assert unc["cp-lab"]["version"] == "R82 Take 0"
    assert unc["cp-lab"]["fixed_releases"] == ["R82 Take 126", "R82.10 Take 44"]
    # cp-patched (R82 Take 126) is ruled out by version
    ruled = {r["device"]: r for r in rep["not_affected_by_version"]}
    assert ruled["cp-patched"]["version"] == "R82 Take 126"
    assert [c["id"] for c in ruled["cp-patched"]["cves"]] == ["CVE-2026-85102"]
    # Neither device has a Jumbo Hotfix take gap
    gap_keys = {g["key"] for g in rep["coverage"]["gaps"]}
    assert not any("jumbo-take" in k for k in gap_keys)


def test_missing_or_rejected_jumbo_take_creates_coverage_gap_naming_readonly_permission(tmp_path, monkeypatch):
    devs = [
        {"name": "cp-notake", "host": "192.0.2.12", "site": "lab", "device_type": "checkpoint_gaia"},
        {"name": "cp-rejected", "host": "192.0.2.13", "site": "lab", "device_type": "checkpoint_gaia"},
    ]
    ver_only = {"show-version-all.txt": lab_files()["show-version-all.txt"]}
    snap = {"taken": "2026-12-29 10:00", "target": "all", "commit": "abc1234",
            "devices_ok": ["cp-notake", "cp-rejected"], "failures": [],
            "unsupported_commands": {"cp-rejected": ["show installer cpinfo", "show installer packages installed"]},
            "command_errors": {}}
    rep = build_scan(tmp_path, monkeypatch, devs, {"cp-notake": ver_only, "cp-rejected": ver_only}, snap_report=snap)
    gaps = {g["key"]: g for g in rep["coverage"]["gaps"]}
    # cp-notake: neither method produced a take -> coverage gap names read-only clish role permission and Mgmt API
    g1 = gaps["output:cp-notake:jumbo-take"]
    assert g1["kind"] == "output" and g1["devices"] == ["cp-notake"]
    assert "show installer packages installed" in g1["fix"] and "show installer cpinfo" in g1["fix"]
    assert "installer" in g1["fix"] and "Management API" in g1["fix"]
    assert "expert" in g1["fix"].lower() and "never expert" in g1["fix"].lower()
    # cp-rejected: both commands were rejected -> rejected gaps name the Gaia clish role permission
    r1 = gaps["rejected:cp-rejected:show installer cpinfo"]
    r2 = gaps["rejected:cp-rejected:show installer packages installed"]
    assert "installer" in r1["fix"] and "readonly-features" in r1["fix"]
    assert "installer" in r2["fix"] and "readonly-features" in r2["fix"]


# ---------- sk articles (saved copies of the public sk pages, archived snapshots) ----------
def sk_page(aid):
    return (REC / "checkpoint" / "sk" / f"{aid}.html").read_bytes()


def test_sk_articles_give_fixed_jumbo_takes_workaround_and_check_commands():
    sk = advisories.parse_checkpoint_sk(sk_page("sk1000117"))
    assert sk["id"] == "sk1000117" and sk["updated"] == "2026-09-24"
    assert sk["fixed_takes"] == {"R82.10": 44, "R82": 126, "R81.20": 166, "R81.10": 190}
    assert "Jumbo Hotfix Accumulator for R82 starting from Take 126" in sk["solution"]
    # older table layout: "The fix is included in these Jumbo Hotfix Accumulators"
    assert advisories.parse_checkpoint_sk(sk_page("sk182336"))["fixed_takes"] == {
        "R81.20": 65, "R81.10": 150, "R81": 99}
    assert advisories.parse_checkpoint_sk(sk_page("sk185033"))["fixed_takes"] == {
        "R82.10": 24, "R82": 107, "R81.20": 146, "R81.10": 187}
    # a maintenance page is not an sk article
    assert advisories.parse_checkpoint_sk(b"<html><title>Under Maintenance</title></html>") is None


def test_fetch_lays_sk_workaround_on_the_index_record(tmp_path, monkeypatch):
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    advisories.fetch(vulnscan.load_platforms(), ["checkpoint_gaia"], tmp_path / "adv",
                     only=["CVE-2026-85102"], log=lambda *a: None)
    rec = load(tmp_path / "adv" / "cve" / "CVE-2026-85102.json")
    work = rec["advisory"]["workaround"]
    assert work["source"] == "Check Point Security Advisories sk1000117, sk solution"
    assert work["url"] == "https://support.checkpoint.com/results/sk/sk1000117"
    assert "starting from Take 126" in work["text"]
    assert "vendor_retry" not in rec
    # index ranges stay authoritative
    assert state(rec, "R82 Take 125") == "affected" and state(rec, "R82 Take 126") == "unaffected"


def test_sk_fixed_takes_used_when_index_gives_bare_numbers(monkeypatch):
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    cp = advisories._CheckPoint(log=lambda *a: None)
    vendor = cp.vendor("CVE-2026-85103", cp_rx())
    assert vendor["source"] == "Check Point Security Advisories sk1000118 (sk article)"
    rec = {"affected": vendor["affected"]}
    assert state(rec, "R82 Take 125") == "affected" and state(rec, "R82 Take 126") == "unaffected"
    assert state(rec, "R82.10 Take 43") == "affected" and state(rec, "R82.10 Take 44") == "unaffected"
    assert state(rec, "R81.20 Take 165") == "affected" and state(rec, "R81.20 Take 166") == "unaffected"
    assert sorted(versions.fix_points(rec["affected"], cp_rx())) == [
        "R81.20 Take 166", "R82 Take 126", "R82.10 Take 44"]
    # the index rows it can read stand: every take of the end-of-support releases is affected
    for ver in ("R81 Take 0", "R81 Take 99", "R81.10 Take 189", "R81.10 Take 190"):
        assert state(rec, ver) == "affected", ver
    # management-server-only advisory stays unmatched even with its sk article saved
    assert cp.vendor("CVE-2026-93616", cp_rx()) is None


def test_unreadable_sk_page_keeps_index_data_and_asks_again(tmp_path, monkeypatch):
    monkeypatch.setattr(advisories, "http_get",
                        FakeNet(down=("https://support.checkpoint.com/results/sk/",)).get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    advisories.fetch(vulnscan.load_platforms(), ["checkpoint_gaia"], tmp_path / "adv",
                     only=["CVE-2026-85102"], log=lambda *a: None)
    rec = load(tmp_path / "adv" / "cve" / "CVE-2026-85102.json")
    assert rec["source"] == "Check Point Security Advisories sk1000117"
    assert rec["vendor_retry"] is True
    assert state(rec, "R82 Take 125") == "affected"


def test_a_release_only_the_sk_article_names_is_affected_below_its_fixed_take(monkeypatch):
    # sk182336 fixes R81 in Take 99; the index lists only R81.10 and R81.20 for this CVE
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    vendor = advisories._CheckPoint(log=lambda *a: None).vendor("CVE-2024-24919", cp_rx())
    rec = {"affected": vendor["affected"]}
    assert state(rec, "R81 Take 98") == "affected" and state(rec, "R81 Take 99") == "unaffected"
    assert state(rec, "R81.20 Take 64") == "affected" and state(rec, "R81.20 Take 65") == "unaffected"


def test_an_unreadable_release_the_sk_article_does_not_fix_is_never_called_unaffected():
    row = {"name": "Security Gateway", "affected": "Details in SK"}
    item = {"products": [{**row, "version": "R82"}, {**row, "version": "R81.20"}]}
    assert advisories.checkpoint_from_sk({"fixed_takes": {"R82": 126}}, item, cp_rx()) is None     # CVE.org decides
    none = {"products": [{**row, "version": "R82", "affected": "None"}]}
    assert advisories.checkpoint_from_sk({"fixed_takes": {"R82": 126}}, none, cp_rx()) == []       # 'None' stands


def test_the_sk_article_corrects_an_index_range_that_ends_too_early():
    # CVE-2026-62145 (sk185153), seen live 2026-12-29: the index had the two releases' takes swapped
    item = {"cveId": "CVE-2026-62145", "skId": "sk185153", "summary": "x", "products": [
        {"name": "Security Gateway", "version": "R81.20", "affected": "Take 36 or below"},
        {"name": "Security Gateway", "version": "R82.10", "affected": "Take 158 or below"},
        {"name": "Security Gateway", "version": "R81", "affected": "All"}]}
    rec = advisories.from_checkpoint(item, "CVE-2026-62145", cp_rx())
    assert advisories.checkpoint_reconcile(rec["affected"], {"fixed_takes": {"R81.20": 158, "R82.10": 36, "R81": 99}})
    for ver, want in (("R81.20 Take 37", "affected"), ("R81.20 Take 157", "affected"), ("R81.20 Take 158", "unaffected"),
                      ("R82.10 Take 35", "affected"), ("R82.10 Take 100", "affected"),   # they disagree: not cleared
                      ("R81 Take 120", "affected")):
        assert state(rec, ver) == want, ver


def test_a_take_and_below_range_gets_the_fixed_take_the_sk_article_names(monkeypatch):
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    vendor = advisories._CheckPoint(log=lambda *a: None).vendor("CVE-2026-109618", cp_rx())
    assert vendor["source"] == "Check Point Security Advisories sk1000302 (index and sk article)"
    assert sorted(versions.fix_points(vendor["affected"], cp_rx())) == [
        "R81.20 Take 174", "R82 Take 132", "R82.10 Take 52", "R82.20 Take 14"]


def test_a_release_the_index_leaves_out_is_not_called_unaffected(monkeypatch):
    # The index lists R81.10 and R81.20 only; sk182336 has separate hotfixes for R80.40 and older
    monkeypatch.setattr(advisories, "http_get", FakeNet().get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    rec = {"affected": advisories._CheckPoint(log=lambda *a: None).vendor("CVE-2024-24919", cp_rx())["affected"]}
    for ver in ("R80.40", "R80.40 Take 0", "R80.40 Take 211", "R80.20 Take 5", "R77.30"):
        assert state(rec, ver) == "affected", ver
    assert state(rec, "R80 Take 0") == "unknown"            # skipped by the list and the article
    assert state(rec, "R82.20 Take 0") == "unaffected"      # newer than the list
    # the same with no hotfix named: CVE.org and NVD decide, not a missing row
    rec = {"affected": advisories._CheckPoint(log=lambda *a: None).vendor("CVE-2026-109618", cp_rx())["affected"]}
    assert state(rec, "R81 Take 0") == "unknown" and state(rec, "R81.20 Take 174") == "unaffected"


def test_an_sk_article_with_several_fixes_uses_the_last_take_and_reads_the_apache_table():
    def page(solution):
        data = {"props": {"pageProps": {"data": {"id": "sk1", "solution": solution}}}}
        return f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(data)}</script>'
    two = "<p>Jumbo Hotfix Accumulator for R81.20 starting from Take 89</p>" \
          "<p>Jumbo Hotfix Accumulator for R81.20 starting from Take 90</p>"             # sk182516
    assert advisories.parse_checkpoint_sk(page(two))["fixed_takes"] == {"R81.20": 90}
    table = "<p>This upgraded Apache HTTP Server is integrated into Jumbo Hotfix Accumulators:</p><p>Check Point Version</p>" \
            "<p>Jumbo Hotfix Take</p><p>R81</p><p>Take 51</p><p>R80.40</p><p>Take 138</p><p>R80.30 3.10</p>" \
            "<p>Take 241</p><p>For lower takes a hotfix is offered:</p><p>R81</p><p>Take 44</p>"    # sk176113
    assert advisories.parse_checkpoint_sk(page(table))["fixed_takes"] == {"R81": 51, "R80.40": 138, "R80.30": 241}


def test_an_entry_with_only_none_rows_takes_nothing_from_the_article():
    item = {"products": [{"name": "Security Gateway", "version": "R81.20", "affected": "None"}]}
    sk = {"fixed_takes": {"R81": 51}, "hotfix_releases": ["R80.40"]}
    assert advisories.checkpoint_from_sk(sk, item, cp_rx()) == []


def test_cves_the_list_skips_a_release_for_are_a_coverage_gap(tmp_path, monkeypatch):
    skips = {"CVE-2026-85102": {"id": "CVE-2026-85102", "source": "Check Point", "cpe": [], "affected": [
        {"product": "Security Gateway", "x_listed": ["R81.20", "R82"], "defaultStatus": "unaffected",
         "versions": [{"version": "R82", "lessThan": "R82 Take 126", "status": "affected"}]}],
        # CVE.org leaves the release out as well: that does not rule it out
        "cve_org_affected": [{"product": "Security Gateway", "defaultStatus": "unaffected",
                              "versions": [{"version": "R82 with Jumbo Hotfix Take 125 or below", "status": "affected"}]}]}}
    cache = {"platform_cves": {"checkpoint_gaia": list(skips)}, "records": skips}
    pcfg = vulnscan.load_platforms()["checkpoint_gaia"]
    hits, stats = advisories.match({"platform": "checkpoint_gaia", "version": "R80.40 Take 0"}, pcfg, cache)
    assert hits == [] and stats["ruled_out"] == [] and stats["not_listed"] == ["CVE-2026-85102"]
    hits, stats = advisories.match({"platform": "checkpoint_gaia", "version": "R82 Take 0"}, pcfg, cache)
    assert [h["cve"] for h in hits] == ["CVE-2026-85102"] and "not_listed" not in stats

    monkeypatch.setattr(advisories, "match", lambda *a, **k: ([], {
        "checked": 1, "no_version_data": 1, "disagree": [], "ruled_out": [], "not_listed": ["CVE-2026-85102"]}))
    devs = [{"name": "cp-old", "host": "192.0.2.10", "site": "lab", "device_type": "checkpoint_gaia"}]
    rep = build_scan(tmp_path, monkeypatch, devs, {"cp-old": lab_files()})
    gap = next(g for g in rep["coverage"]["gaps"] if g["key"] == "advisories:not_listed:cp-old")
    assert gap["cves"] == ["CVE-2026-85102"] and "1 CVE(s) could not be decided for cp-old" in gap["what"]
    assert "could not be decided for cp-old" in vulnscan.report.html_report(rep, [])
