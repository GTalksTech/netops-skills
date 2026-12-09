# Tests for FTD versions through FMC (issues #30, #67): network-snapshot's FMC collector reads the FTD
# devices an FMC manages (a token, then GETs only) and saves them in the snapshot repo; the scan reads
# them from there, contacts nothing, turns them into device facts and matches them to Cisco
# advisories like any Cisco platform that is not lab-tested; what network-snapshot could not get from
# FMC is a coverage gap with the change that closes it.
# Offline. The snapshot data is made by network-snapshot's own collector from SYNTHETIC FMC answers
# (network-snapshot/tests/fixtures/fmc, built from Cisco's published FMC REST API schema, not
# recorded from a real FMC: no FMC was available); the clock is pinned. The Cisco advisory is
# recorded: CVE-2024-20359 (cisco-sa-asaftd-persist-rce-FLsNXF4h, CSAF and CVE.org, fetched 2026-11-26).
import datetime as dt
import json
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import coverage  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402
import credentials  # noqa: E402  (on the path through vulnscan's pluginlib)
import devicefacts  # noqa: E402
import snapshotfiles  # noqa: E402

sys.path.append(str(HERE.parent.parent / "network-snapshot" / "tests"))   # network-snapshot's collector and fakes
from api_fakes import FMC_ENTRY as ENTRY, FMC_SECRET as SECRET, Creds, FakeFMC  # noqa: E402  (puts its scripts on the path)
import api_collectors  # noqa: E402
import fmc_api  # noqa: E402

REC = HERE / "fixtures" / "vendor-advisories"
PLATFORMS = vulnscan.load_platforms()
SETTINGS = yaml.safe_load((HERE.parent / "settings" / "platforms.yaml").read_text(encoding="utf-8"))
NOW = dt.datetime(2026, 11, 26, 10, 0, tzinfo=dt.timezone.utc)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def snapshot_fmc(repo, fake=None, creds=None, entry=ENTRY, when=NOW):
    """network-snapshot's read of one FMC into the snapshot repo; returns its status."""
    return api_collectors.read_fmc(entry, repo, creds or Creds(), when, transport=fake or FakeFMC(),
                                   sleep=lambda s: None)


def collect(fake=None, entry=ENTRY):
    """FMC's answer as the collector reads it (what network-snapshot saves)."""
    fake = fake or FakeFMC()
    return fmc_api.collect(entry, Creds(), transport=fake, now=NOW, sleep=lambda s: None), fake


def no_device_calls(monkeypatch):
    """The scan contacts nothing: any API call it made would fail the test."""
    def refuse(*a, **kw):
        raise AssertionError("the scan called a device API")
    monkeypatch.setattr(fmc_api, "urllib_transport", refuse)


# ---------- settings ----------
def test_ftd_is_a_cisco_platform_that_is_not_lab_tested():
    s = SETTINGS["cisco_ftd"]
    assert s["advisory_source"] == "cisco_csaf" and s["openvuln_os"] == "ftd"
    assert not advisories.lab_tested(advisories.for_device(PLATFORMS["cisco_ftd"], {}))
    assert "a:cisco:firepower_threat_defense" in s["cpe"]
    assert "cisco_ftd" in PLATFORMS and PLATFORMS["cisco_ftd"]["source"] == "fmc"
    assert "cisco_ftd" in advisories.openvuln_platforms()
    assert advisories.openvuln_version("ftd", "7.2.5.1") == "7.2.5.1"


def test_with_defaults_is_gone():
    assert not hasattr(advisories, "with_defaults")


# ---------- matching on the recorded Cisco advisory ----------
def ftd_record():
    vendor = advisories.from_cisco_csaf(load(REC / "cisco" / "FLsNXF4h.json"), "CVE-2024-20359",
                                        PLATFORMS["cisco_ftd"]["cna_product"])
    return advisories.trim(load(REC / "cveorg" / "CVE-2024-20359.json"), vendor=vendor)


def test_ftd_releases_come_from_the_ftd_family_of_a_shared_asa_ftd_advisory():
    rec = ftd_record()
    assert rec["source"] == "Cisco CSAF cisco-sa-asaftd-persist-rce-FLsNXF4h"
    assert "Cisco Secure Firewall Threat Defense (FTD) Software" in [b["product"] for b in rec["affected"]]
    state = lambda v, p="cisco_ftd": versions.affected_by(v, rec["affected"], PLATFORMS[p]["cna_product"])[0]  # noqa: E731
    assert state("7.2.5") == "affected" and state("7.0.6.1") == "affected"
    assert state("7.4.2") == "unaffected"
    assert state("9.18.3.56") == "unaffected"       # an ASA release is not an FTD release
    # and the ASA platform still reads only the ASA family of the same advisory
    assert state("9.18.3.56", "cisco_asa") == "affected" and state("7.2.5", "cisco_asa") == "unaffected"


# ---------- inventory and device facts ----------
def test_fmc_entries_are_read_from_the_inventory_and_bad_ones_named():
    inv = {"fmc": [ENTRY, {"name": "x", "host": "h"}, {"name": "../y", "host": "h", "username": "u"}]}
    entries, problems = devicefacts.fmc.entries(inv)
    assert [e["name"] for e in entries] == ["hq-fmc"]
    assert len(problems) == 2 and "no username" in problems[0]


def test_ftd_device_facts_carry_the_fmc_proof_and_inventory_tags():
    saved, _ = collect()
    entry = {**ENTRY, "ftd": {"hq-ftd-01": {"criticality": "essential", "exposure": "public"},
                              "dc-ftd-01": {"exposure": "internal"}}}
    recs = {r["name"]: r for r in devicefacts.fmc.read(entry, saved, PLATFORMS)}
    hq = recs["hq-ftd-01"]
    assert hq["platform"] == "cisco_ftd" and hq["version"] == "7.2.5" and hq["site"] == "hq"
    assert hq["version_evidence"].startswith("FMC hq-fmc device record (domain Global), read ")
    assert hq["version_evidence"].endswith(": sw_version 7.2.5")
    assert hq["internet_facing"] and hq["exposure_reason"] == "set in inventory (exposure: public)"
    assert not recs["dc-ftd-01"]["internet_facing"]
    assert "assumed internet-facing" in recs["east-ftd-01"]["exposure_reason"]
    assert devicefacts.fmc.ftd_entry(entry, "hq-ftd-01")["criticality"] == "essential"


def test_an_ftd_listed_under_devices_says_to_use_fmc():
    rec = devicefacts.read_device({"name": "f", "device_type": "cisco_ftd"}, Path("."), devicefacts.load_platforms())
    assert rec["version"] is None and "read from FMC" in rec["notes"][0]


# ---------- the scan ----------
class FakeNet:
    """The recorded Cisco CSAF and CVE.org answers, by URL."""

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


def make_repo(root, entry=ENTRY):
    repo = root / "repo"
    repo.mkdir()
    (repo / "inventory.yaml").write_text(yaml.safe_dump({"devices": [], "fmc": [entry]}), encoding="utf-8")
    return repo


def args_for(repo, out, **kw):
    return type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                          "bucket_minutes": 60, "no_cves": False, "offline": False, **kw})()


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    root = tmp_path_factory.mktemp("ftd")
    repo, out = make_repo(root), root / "out"
    snapshot_fmc(repo)
    mp = pytest.MonkeyPatch()
    try:
        no_device_calls(mp)
        mp.setattr(advisories, "http_get", FakeNet().get)
        mp.setattr(credentials.keyring, "get_password", lambda *a: None)
        for n in advisories.PSIRT_KEY:
            mp.delenv(credentials.env_name(n), raising=False)
        a = args_for(repo, out, cves=["CVE-2024-20359"], max_age_days=30)
        vulnscan.refresh_advisories(a, PLATFORMS)
        rep = vulnscan.build(args_for(repo, out))
    finally:
        mp.undo()
    return json.loads(json.dumps(rep, default=str)), repo, out


def calls(rep, device):
    return {f["id"]: (sec, x) for sec in ("findings", "unconfirmed", "not_affected") for f in rep[sec]
            if f.get("type", "cve") == "cve" for x in f["devices"] if x["device"] == device}


def test_ftds_from_fmc_are_scanned_and_matched_unconfirmed(scanned):
    rep, _, _ = scanned
    assert {d["name"] for d in rep["devices"]} == {"hq-ftd-01", "dc-ftd-01", "east-ftd-01"}
    for dev in ("hq-ftd-01", "east-ftd-01"):
        sec, x = calls(rep, dev)["CVE-2024-20359"]
        assert sec == "unconfirmed" and x["matched_by"] == "Cisco CSAF cisco-sa-asaftd-persist-rce-FLsNXF4h"
        assert "No specific configuration is required" in x["conditions"]
        # every platform is on the run-time path (issue #60): the match waits for the model's call
        assert x["reason"]["code"] == "not judged" and x["model_call"]["state"] == "waiting"
    assert "CVE-2024-20359" not in {k for k, (s, _) in calls(rep, "dc-ftd-01").items() if s != "not_affected"}
    f = rep["fmc"][0]
    assert f["name"] == "hq-fmc" and f["devices"] == 3 and f["tried"] and f["error"] is None
    assert f["read_at"] == "2026-11-26T10:00:00+00:00" and f["server_version"] == "7.4.2 (build 172)"
    [hq] = [d for d in rep["devices"] if d["name"] == "hq-ftd-01"]
    assert hq["version_evidence"] == "FMC hq-fmc device record (domain Global), read 2026-11-26 10:00: sw_version 7.2.5"


def test_ftd_versions_are_what_openvuln_would_be_asked_about(scanned):
    _, repo, _ = scanned
    ftd = vulnscan.ftd_facts(vulnscan.load_inventory(repo), repo, PLATFORMS)
    assert sorted(vulnscan.cisco_versions([], repo, PLATFORMS, ftd)["cisco_ftd"]) == ["7.0.6.1", "7.2.5", "7.4.2"]


def test_the_reports_render_ftds_and_fmc_gaps(scanned, tmp_path):
    rep, _, _ = scanned
    import report
    out, stamp = vulnscan.write_reports(rep, vulnscan.load_checks(), tmp_path)
    md = (out / f"{stamp}.md").read_text(encoding="utf-8")
    assert "hq-ftd-01" in md and "CVE-2024-20359" in md
    assert "hq-ftd-01" in report.html_report(rep, vulnscan.load_checks())
    hist = coverage.load_history(tmp_path)
    assert "hq-fmc" in hist["runs"][-1]["devices"]          # the FMC read counts as checked


def test_a_device_filter_picks_one_ftd(scanned, monkeypatch):
    _, repo, out = scanned
    no_device_calls(monkeypatch)
    rep = vulnscan.build(args_for(repo, out, device="hq-ftd-01", no_cves=True))
    assert [d["name"] for d in rep["devices"]] == ["hq-ftd-01"]


def test_the_scan_reads_the_fmc_records_from_the_snapshot_repo(scanned):
    _, repo, out = scanned
    assert snapshotfiles.fmc_records_path(repo, "hq", "hq-fmc").exists()
    assert not (out / "fmc").exists()                      # the scan keeps no FMC copy of its own
    assert not hasattr(vulnscan, "fmc_step") and not hasattr(vulnscan, "fmc_api")


def test_a_device_filter_on_an_inventory_device_leaves_the_fmcs_out():
    inv = {"devices": [{"name": "r1", "site": "hq", "device_type": "cisco_ios"}], "fmc": [ENTRY]}
    assert vulnscan.fmc_entries(inv, device="r1")[0] == []
    assert [e["name"] for e in vulnscan.fmc_entries(inv, device="hq-ftd-01")[0]] == ["hq-fmc"]


# ---------- coverage gaps: each FMC problem with the change that closes it ----------
def down(kind):
    """A transport that fails the way the network does: FMC unreachable, or its certificate refused."""
    def transport(*a):
        raise fmc_api.FMCError(kind, "x")
    return transport


def gaps_for(tmp_path, fake=None, creds=None, saved=True, entry=ENTRY):
    """The scan's gaps after network-snapshot read the FMC well once (saved) and then failed."""
    repo, out = make_repo(tmp_path, entry), tmp_path / "out"
    if saved:
        snapshot_fmc(repo)
    if fake or creds:
        snapshot_fmc(repo, fake, creds, when=NOW + dt.timedelta(days=1))
    rep = vulnscan.build(args_for(repo, out, no_cves=True))
    return {g["key"]: g for g in rep["coverage"]["gaps"]}, rep


@pytest.mark.parametrize("fake, creds, key, words", [
    (None, Creds({}), "key:fmc:hq-fmc", ["python snapshot.py --set-credential fmc-ro", "NETOPS_SECRET_FMC_RO"]),
    (down("unreachable"), None, "unreachable:fmc:hq-fmc", ["fmc.example.net reachable over HTTPS (TCP 443)",
                                                          "network-snapshot"]),
    (down("tls"), None, "unreachable:fmc:hq-fmc", ["ca_file"]),
    (FakeFMC(token_status=401), None, "api_access:fmc:hq-fmc", ["REST API Preferences", "dedicated API user"]),
    (FakeFMC(records_status=403), None, "api_access:fmc:hq-fmc", ["Device Management", "clear every Modify permission"]),
])
def test_missing_fmc_access_is_a_gap_with_its_fix(tmp_path, monkeypatch, fake, creds, key, words):
    no_device_calls(monkeypatch)        # the collector gets its own transport; the scan may not call any
    gaps, rep = gaps_for(tmp_path, fake, creds)
    g = gaps[key]
    assert g["devices"] == ["hq-fmc"] and g["source"] == "fmc"
    for w in words:
        assert w in g["fix"], (w, g["fix"])
    assert "The scan used the FTD versions read 2026-11-26 10:00" in g["what"]
    assert len(rep["devices"]) == 3                     # the last good read is still used


def test_an_fmc_that_lists_no_device_is_a_gap(tmp_path):
    repo, out = make_repo(tmp_path), tmp_path / "out"
    path = snapshotfiles.fmc_records_path(repo, "hq", "hq-fmc")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"fmc": "hq-fmc", "devices": []}), encoding="utf-8")
    status = snapshotfiles.api_state_path(repo, "hq", "hq-fmc", snapshotfiles.FMC_STATUS)
    status.parent.mkdir(parents=True)
    status.write_text(json.dumps({"fmc": "hq-fmc", "attempted_at": "2026-11-26T10:00:00+00:00",
                                  "read_at": "2026-11-26T10:00:00+00:00", "devices": 0, "error": None}),
                      encoding="utf-8")
    rep = vulnscan.build(args_for(repo, out, no_cves=True))
    g = {g["key"]: g for g in rep["coverage"]["gaps"]}["api_access:fmc:hq-fmc"]
    assert "listed no managed device" in g["what"] and "Domains" in g["fix"]


def test_an_fmc_never_read_is_a_gap_and_is_fixed_only_once_read(tmp_path):
    gaps, rep = gaps_for(tmp_path, saved=False)
    g = gaps["no_snapshot:fmc:hq-fmc"]
    assert "run network-snapshot" in g["fix"] and not rep["fmc"][0]["tried"]
    hist = {"gaps": {"unreachable:fmc:hq-fmc": {"status": "open", "first_seen": "x",
                                             "gap": {"key": "unreachable:fmc:hq-fmc", "kind": "unreachable",
                                                     "devices": ["hq-fmc"], "source": "fmc"}}}}
    fmc = [{"name": "hq-fmc", "tried": False}]
    cov = coverage.compare([], hist, vulnscan.scope([], fmc), None, "now")
    assert cov["fixed"] == []                   # network-snapshot never tried it: not fixed
    cov = coverage.compare([], hist, vulnscan.scope([], [{"name": "hq-fmc", "tried": True}]), None, "now")
    assert [g["key"] for g in cov["fixed"]] == ["unreachable:fmc:hq-fmc"]
