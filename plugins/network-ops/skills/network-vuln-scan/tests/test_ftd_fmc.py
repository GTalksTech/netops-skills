# Tests for FTD versions through FMC (issue #30): the FTD devices an FMC manages are read from its
# REST API (a token, then GETs only), saved, turned into device facts and matched to Cisco
# advisories like any Cisco platform that is not lab-tested; what the run could not get from FMC is a
# coverage gap with the change that closes it.
# Offline. FMC answers are SYNTHETIC (tests/fixtures/fmc, built from Cisco's published FMC REST API
# schema, not recorded from a real FMC: no FMC was available). The Cisco advisory is recorded:
# CVE-2024-20359 (cisco-sa-asaftd-persist-rce-FLsNXF4h, CSAF and CVE.org, fetched 2026-11-26).
import json
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import coverage  # noqa: E402
import fmc_api  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402
import credentials  # noqa: E402  (on the path through vulnscan's pluginlib)
import devicefacts  # noqa: E402

FIX = HERE / "fixtures" / "fmc"
REC = HERE / "fixtures" / "vendor-advisories"
PLATFORMS = vulnscan.load_platforms()
SETTINGS = yaml.safe_load((HERE.parent / "settings" / "platforms.yaml").read_text(encoding="utf-8"))
GLOBAL, EAST = "e276abec-e0f2-11e3-8169-6d9ed49b625f", "5c1d4a0e-7d3b-4a43-9a64-0a1b2c3d4e5f"
SECRET = "s3cr3t-fmc-pass"
ENTRY = {"name": "hq-fmc", "host": "fmc.example.net", "site": "hq", "username": "svc-vulnscan",
         "credential": "fmc-ro"}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


class FakeFMC:
    """Serves the synthetic FMC answers by method and path; records every request."""

    def __init__(self, token_status=None, records_status=None):
        self.token_status, self.records_status, self.requests = token_status, records_status, []

    def __call__(self, method, url, headers, context):
        self.requests.append((method, url, dict(headers)))
        path = url.split("fmc.example.net", 1)[1]
        if method == "POST":
            assert path == fmc_api.TOKEN_PATH
            if self.token_status:
                return self.token_status, {}, b""
            t = load(FIX / "token.json")
            return t["status"], t["headers"], b""
        assert method == "GET" and headers["X-auth-access-token"] == "00000000-test-token-0000-000000000000"
        if path.startswith(fmc_api.VERSION_PATH):
            return 200, {}, (FIX / "serverversion.json").read_bytes()
        if self.records_status:
            return self.records_status, {}, b""
        if path.startswith(f"/api/fmc_config/v1/domain/{GLOBAL}/devices/devicerecords?"):
            assert "expanded=true" in path
            page = "2" if "offset=2" in path else "1"
            return 200, {}, (FIX / f"devicerecords-global-{page}.json").read_bytes()
        if path.startswith(f"/api/fmc_config/v1/domain/{EAST}/devices/devicerecords?"):
            return 200, {}, (FIX / "devicerecords-east.json").read_bytes()
        raise AssertionError(f"unexpected {method} {path}")


class Creds:
    def __init__(self, secrets):
        self.secrets, self.asked = secrets, []

    def get(self, name):
        self.asked.append(name)
        if name not in self.secrets:
            raise credentials.CredentialError(f"no password found for '{name}': tried environment variable "
                                              f"{credentials.env_name(name)} (not set)")
        return self.secrets[name]


def collect(fake=None, entry=ENTRY):
    fake = fake or FakeFMC()
    return fmc_api.collect(entry, Creds({"fmc-ro": SECRET}), transport=fake, sleep=lambda s: None), fake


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


# ---------- the collector: read-only, recorded answers ----------
def test_collector_reads_every_domain_and_page_and_keeps_each_device_once():
    saved, _ = collect()
    assert [(d["name"], d["sw_version"], d["domain"]) for d in saved["devices"]] == [
        ("dc-ftd-01", "7.4.2", "Global"), ("east-ftd-01", "7.0.6.1", "East"), ("hq-ftd-01", "7.2.5", "Global")]
    assert saved["domains"] == ["Global", "Global/East"]
    assert saved["server_version"] == "7.4.2 (build 172)"
    assert saved["devices"][2]["model"] == "Cisco Secure Firewall 3110 Threat Defense"
    assert set(saved["devices"][0]) == {"id", "name", "domain", "sw_version", "model", "model_number", "ftd_mode"}


def test_collector_only_posts_for_the_token_and_never_keeps_the_password():
    saved, fake = collect()
    methods = [(m, u.split("fmc.example.net", 1)[1].split("?", 1)[0]) for m, u, _ in fake.requests]
    assert methods[0] == ("POST", fmc_api.TOKEN_PATH)
    assert all(m == "GET" for m, _ in methods[1:]) and len(methods) == 5
    assert "Authorization" in fake.requests[0][2]
    assert all("Authorization" not in h for _, _, h in fake.requests[1:])     # basic auth only for the token
    text = json.dumps(saved)
    assert SECRET not in text and "test-token" not in text and "192.0.2." not in text


def test_the_client_refuses_anything_but_get_after_the_token():
    c = fmc_api.Client(ENTRY, SECRET, transport=FakeFMC())
    for method, path in (("POST", "/api/fmc_config/v1/domain/x/devices/devicerecords"), ("PUT", "/x"),
                         ("DELETE", "/x"), ("POST", "/api/fmc_platform/v1/auth/revokeaccess")):
        with pytest.raises(fmc_api.FMCError, match="refused"):
            c._call(method, path, {})
    assert SECRET not in repr(c)


def test_rate_limited_requests_are_retried():
    answers = iter([(429, {"Retry-After": "1"}, b""), (200, {}, b'{"items": []}')])
    waits = []
    c = fmc_api.Client(ENTRY, SECRET, transport=lambda *a: next(answers), sleep=waits.append)
    c.token = "t"
    assert c.get(fmc_api.VERSION_PATH) == {"items": []} and waits == [1.0]


@pytest.mark.parametrize("fake, kind", [(FakeFMC(token_status=401), "auth"), (FakeFMC(records_status=403), "permission"),
                                        (FakeFMC(records_status=500), "api")])
def test_fmc_refusals_are_named_by_kind(fake, kind):
    with pytest.raises(fmc_api.FMCError) as e:
        collect(fake)
    assert e.value.kind == kind and SECRET not in str(e.value)


def test_a_missing_password_is_a_key_error_and_nothing_is_sent():
    fake = FakeFMC()
    with pytest.raises(fmc_api.FMCError) as e:
        fmc_api.collect(ENTRY, Creds({}), transport=fake)
    assert e.value.kind == "key" and "NETOPS_SECRET_FMC_RO" in str(e.value) and not fake.requests


def test_host_must_be_https():
    with pytest.raises(fmc_api.FMCError):
        fmc_api.base_url({**ENTRY, "host": "http://fmc.example.net"})
    assert fmc_api.base_url({**ENTRY, "port": 8443}) == "https://fmc.example.net:8443"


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
    saved, _ = collect()
    fmc_api.save(saved, out)
    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(advisories, "http_get", FakeNet().get)
        mp.setattr(credentials.keyring, "get_password", lambda *a: None)
        for n in advisories.PSIRT_KEY:
            mp.delenv(credentials.env_name(n), raising=False)
        a = args_for(repo, out, cves=["CVE-2024-20359"], max_age_days=30)
        vulnscan.refresh_advisories(a, PLATFORMS)
    finally:
        mp.undo()
    rep = vulnscan.build(args_for(repo, out, fmc_status={"hq-fmc": {"tried": True, "error": None}}))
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
    assert rep["fmc"][0]["name"] == "hq-fmc" and rep["fmc"][0]["devices"] == 3


def test_ftd_versions_are_what_openvuln_would_be_asked_about(scanned):
    _, repo, out = scanned
    ftd = vulnscan.ftd_facts(vulnscan.load_inventory(repo), out, PLATFORMS)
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


def test_a_device_filter_picks_one_ftd(scanned):
    _, repo, out = scanned
    rep = vulnscan.build(args_for(repo, out, device="hq-ftd-01", no_cves=True))
    assert [d["name"] for d in rep["devices"]] == ["hq-ftd-01"]


# ---------- coverage gaps: each FMC problem with the change that closes it ----------
def gaps_for(tmp_path, status, saved=True, entry=ENTRY):
    repo, out = make_repo(tmp_path, entry), tmp_path / "out"
    if saved:
        fmc_api.save(collect()[0], out)
    rep = vulnscan.build(args_for(repo, out, no_cves=True, fmc_status=status))
    return {g["key"]: g for g in rep["coverage"]["gaps"]}, rep


@pytest.mark.parametrize("kind, key, words", [
    ("key", "key:fmc:hq-fmc", ["python snapshot.py --set-credential fmc-ro", "NETOPS_SECRET_FMC_RO"]),
    ("unreachable", "unreachable:fmc:hq-fmc", ["fmc.example.net reachable over HTTPS (TCP 443)"]),
    ("tls", "unreachable:fmc:hq-fmc", ["ca_file"]),
    ("auth", "api_access:fmc:hq-fmc", ["REST API Preferences", "dedicated API user"]),
    ("permission", "api_access:fmc:hq-fmc", ["Device Management", "clear every Modify permission"]),
])
def test_missing_fmc_access_is_a_gap_with_its_fix(tmp_path, kind, key, words):
    gaps, _ = gaps_for(tmp_path, {"hq-fmc": {"tried": True, "error": {"kind": kind, "text": "x"}}})
    g = gaps[key]
    assert g["devices"] == ["hq-fmc"] and g["source"] == "fmc"
    for w in words:
        assert w in g["fix"], (w, g["fix"])
    assert "The scan used the FTD versions read" in g["what"]


def test_an_fmc_that_lists_no_device_is_a_gap(tmp_path):
    repo, out = make_repo(tmp_path), tmp_path / "out"
    fmc_api.save({"fmc": "hq-fmc", "host": "fmc.example.net", "collected": "2026-11-26T10:00:00+00:00",
                  "devices": []}, out)
    rep = vulnscan.build(args_for(repo, out, no_cves=True, fmc_status={"hq-fmc": {"tried": True, "error": None}}))
    g = {g["key"]: g for g in rep["coverage"]["gaps"]}["api_access:fmc:hq-fmc"]
    assert "listed no managed device" in g["what"] and "Domains" in g["fix"]


def test_an_fmc_never_read_is_a_gap_and_an_offline_run_does_not_call_old_gaps_fixed(tmp_path):
    gaps, rep = gaps_for(tmp_path, None, saved=False)
    assert "no_snapshot:fmc:hq-fmc" in gaps and "without --offline" in gaps["no_snapshot:fmc:hq-fmc"]["fix"]
    hist = {"gaps": {"unreachable:fmc:hq-fmc": {"status": "open", "first_seen": "x",
                                             "gap": {"key": "unreachable:fmc:hq-fmc", "kind": "unreachable",
                                                     "devices": ["hq-fmc"], "source": "fmc"}}}}
    fmc = [{"name": "hq-fmc", "tried": False}]
    cov = coverage.compare([], hist, vulnscan.scope([], fmc), None, "now")
    assert cov["fixed"] == []                   # not read this run: not fixed
    cov = coverage.compare([], hist, vulnscan.scope([], [{"name": "hq-fmc", "tried": True}]), None, "now")
    assert [g["key"] for g in cov["fixed"]] == ["unreachable:fmc:hq-fmc"]


def test_fmc_step_saves_on_success_and_keeps_the_last_records_on_failure(tmp_path, monkeypatch):
    repo, out = make_repo(tmp_path), tmp_path / "out"
    inv = vulnscan.load_inventory(repo)
    a = args_for(repo, out)
    monkeypatch.setenv(credentials.env_name("fmc-ro"), SECRET)
    real = fmc_api.collect
    monkeypatch.setattr(fmc_api, "collect", lambda e, c: real(e, c, transport=FakeFMC(), sleep=lambda s: None))
    assert vulnscan.fmc_step(a, repo, inv) == {"hq-fmc": {"tried": True, "error": None}}
    first = fmc_api.load(out, "hq-fmc")
    assert len(first["devices"]) == 3
    monkeypatch.setattr(fmc_api, "collect", lambda e, c: real(e, c, transport=FakeFMC(token_status=401)))
    st = vulnscan.fmc_step(a, repo, inv)
    assert st["hq-fmc"]["error"]["kind"] == "auth"
    assert fmc_api.load(out, "hq-fmc") == first
    assert vulnscan.fmc_step(args_for(repo, out, offline=True), repo, inv) == {}


# ---------- review fixes ----------
def test_a_redirect_is_never_followed_and_fails_the_token_request():
    assert fmc_api._NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://evil.example") is None
    with pytest.raises(fmc_api.FMCError) as e:
        collect(FakeFMC(token_status=302))
    assert e.value.kind == "api"


@pytest.mark.parametrize("entry", [{**ENTRY, "port": "abc"}, {**ENTRY, "host": "https://fmc.example.net:abc"},
                                   {**ENTRY, "port": 70000}])
def test_a_bad_host_or_port_is_an_fmc_error_not_a_crash(entry):
    with pytest.raises(fmc_api.FMCError):
        fmc_api.base_url(entry)


def test_a_device_filter_on_an_inventory_device_leaves_the_fmcs_out(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    inv = {"devices": [{"name": "r1", "site": "hq", "device_type": "cisco_ios"}], "fmc": [ENTRY]}
    assert vulnscan.fmc_entries(inv, device="r1")[0] == []
    assert [e["name"] for e in vulnscan.fmc_entries(inv, device="hq-ftd-01")[0]] == ["hq-fmc"]
    assert vulnscan.fmc_step(args_for(repo, tmp_path / "out", device="r1"), repo, inv) == {}


def test_the_saved_records_hold_no_fmc_address():
    saved, _ = collect()
    assert "host" not in saved and "fmc.example.net" not in json.dumps(saved)
