# Tests for the monthly advisory source health check (issue #39): every configured advisory source is
# fetched and read with the scan's own readers on one known advisory, and a failure opens ONE issue
# (a later failure comments on it, a clean run closes it).
# Offline: vendor answers are the recordings in tests/fixtures/vendor-advisories; the CVE.org, NVD,
# KEV and EPSS answers are small stand-ins built here.
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import source_health  # noqa: E402

REC = HERE / "fixtures" / "vendor-advisories"


def ok(n=1):
    return [{"probe": f"p{i}", "source": "cve-org-api", "vendor": "All", "status": "pass", "detail": "read"}
            for i in range(n)]


def failed():
    return ok(2) + [{"probe": "sonicwall-detail", "source": "sonicwall-psirt", "vendor": "SonicWall",
                     "status": "fail", "detail": "HTTP 404 (not found)"}]


def issue(number, title=source_health.ISSUE_TITLE, labels=(source_health.ISSUE_LABEL,)):
    return {"number": number, "title": title, "labels": [{"name": n} for n in labels]}


# ---------- one issue, never duplicates ----------
def test_first_failure_opens_an_issue():
    assert source_health.plan(failed(), [issue(3, "Something else", ())]) == ("create", None)


def test_a_failure_with_an_open_issue_comments_on_it():
    assert source_health.plan(failed(), [issue(3, "Something else", ()), issue(12)]) == ("comment", 12)


def test_the_issue_is_found_by_title_when_its_label_was_removed():
    assert source_health.plan(failed(), [issue(12, labels=())]) == ("comment", 12)


def test_the_issue_is_found_by_label_when_its_title_was_edited():
    assert source_health.plan(failed(), [issue(12, title="Fortinet feed moved")]) == ("comment", 12)


def test_with_two_open_issues_the_oldest_gets_the_comment():
    assert source_health.plan(failed(), [issue(30), issue(12)]) == ("comment", 12)


def test_a_clean_run_closes_the_open_issue():
    assert source_health.plan(ok(3), [issue(12)]) == ("close", 12)


def test_a_clean_run_with_no_issue_does_nothing():
    assert source_health.plan(ok(3), []) == ("none", None)


def test_no_results_counts_as_a_failure():
    # The check crashed before writing its results: that is worth an issue too.
    assert source_health.plan(None, []) == ("create", None)
    assert source_health.plan([], [issue(5)]) == ("comment", 5)


# ---------- every source fetched and read ----------
PLATFORMS = yaml.safe_load((HERE.parent / "settings" / "platforms.yaml").read_text(encoding="utf-8"))
CID = "CVE-2024-3400"


def raw(*parts):
    return (REC.joinpath(*parts)).read_bytes()


def recorded_web():
    """URL -> body, as each source answered when recorded (vendor files) or a minimal stand-in."""
    aruba_index = raw("aruba", "index.txt")
    aruba_path = advisories.aruba_csaf_path(aruba_index.decode("utf-8"), "HPESBNW04888")
    fortinet_csaf = advisories.fortinet_csaf_url_from_page(raw("fortinet", "FG-IR-24-015.html").decode("utf-8"))
    return {
        advisories.CVE_URL + CID: raw("cveorg", f"{CID}.json"),
        f"{advisories.NVD_URL}?cveId={CID}": json.dumps({"vulnerabilities": [{"cve": {"id": CID}}]}).encode(),
        advisories.KEV_URL: json.dumps({"vulnerabilities": [{"cveID": "CVE-2023-20198"}, {"cveID": CID}]}).encode(),
        advisories.EPSS_URL + CID: json.dumps({"data": [{"cve": CID, "epss": "0.94"}]}).encode(),
        advisories.PAN_URL + CID: raw("paloalto", f"{CID}.json"),
        advisories.FORTINET_RSS: raw("fortinet", "ir.xml"),
        advisories.FORTINET_ADVISORY + "FG-IR-24-015": raw("fortinet", "FG-IR-24-015.html"),
        fortinet_csaf: raw("fortinet", "FG-IR-24-015.csaf.json"),
        advisories.ARUBA_CSAF + "index.txt": aruba_index,
        advisories.ARUBA_CSAF + aruba_path: raw("aruba", "HPESBNW04888.json"),
        advisories.SNWL_LIST: raw("sonicwall", "list.json"),
        advisories.SNWL_DETAIL + "SNWLID-2024-0015": raw("sonicwall", "SNWLID-2024-0015.json"),
        advisories.CISCO_CSAF.format(id="cisco-sa-iosxe-webui-privesc-j22SaA4z"): raw("cisco", "j22SaA4z.json"),
    }


class Web:
    """A stand-in for the internet: a body, None for a 404, or an exception to raise."""

    def __init__(self, **changes):
        self.pages = recorded_web()
        self.pages.update(changes)
        self.token_status = 401

    def get(self, url):
        if url not in self.pages:
            raise AssertionError(f"the check asked for an unexpected URL: {url}")
        body = self.pages[url]
        if isinstance(body, Exception):
            raise body
        return body

    def post(self, url, fields):
        assert url == advisories.OPENVULN_TOKEN and "client_secret" not in fields
        if isinstance(self.token_status, Exception):
            raise self.token_status
        return self.token_status


def run(web=None, platforms=PLATFORMS):
    web = web or Web()
    return {r["probe"]: r for r in source_health.run(get=web.get, post=web.post, platforms=platforms)}


def test_every_source_passes_as_recorded():
    results = run()
    assert {p: r["status"] for p, r in results.items() if r["status"] != "pass"} == {}
    # One probe per source key the scan reads, two for the vendors with two ways in.
    assert sorted(results) == sorted([
        "cve-org", "nvd", "cisa-kev", "first-epss", "paloalto-json", "fortinet-rss", "fortinet-csaf",
        "aruba-index", "aruba-csaf", "sonicwall-list", "sonicwall-detail", "cisco-csaf", "cisco-openvuln-token"])
    assert source_health.plan(list(results.values()), []) == ("none", None)


def test_every_configured_advisory_source_has_a_probe():
    configured = {c.get("advisory_source") for c in PLATFORMS.values()} - {None}
    probed = {p["advisory_source"] for p in source_health.PROBES if p.get("advisory_source")}
    assert configured <= probed


def test_an_advisory_source_with_no_probe_fails():
    # e.g. Check Point in v1.1: setting advisory_source without adding a probe is caught here.
    platforms = {**PLATFORMS, "checkpoint_gaia": {"advisory_source": "checkpoint_json"}}
    r = run(platforms=platforms)["checkpoint_json-no-probe"]
    assert r["status"] == "fail" and "no health probe" in r["detail"]


@pytest.mark.parametrize("url_of,probes", [
    (lambda: advisories.SNWL_DETAIL + "SNWLID-2024-0015", ["sonicwall-detail"]),
    (lambda: advisories.PAN_URL + CID, ["paloalto-json"]),
    # The CSAF files are found through index.txt, so both HPE probes fail with it.
    (lambda: advisories.ARUBA_CSAF + "index.txt", ["aruba-csaf", "aruba-index"]),
])
def test_a_moved_source_fails_its_own_probes_only(url_of, probes):
    results = run(Web(**{url_of(): None}))
    assert sorted(p for p, r in results.items() if r["status"] != "pass") == probes
    assert all("404" in results[p]["detail"] for p in probes)


def test_a_dead_source_fails_with_the_error():
    results = run(Web(**{advisories.KEV_URL: RuntimeError("cisa.gov: ConnectionResetError (after 3 tries)")}))
    assert results["cisa-kev"]["status"] == "fail"
    assert "ConnectionResetError" in results["cisa-kev"]["detail"]


def test_an_answer_the_reader_cannot_use_fails():
    # Fortinet's CSAF moved to a new layout: the file comes back, but the scan's reader finds no
    # FortiOS versions in it (it would fall back to CVE.org for every FortiOS CVE).
    page = raw("fortinet", "FG-IR-24-015.html").decode("utf-8")
    url = advisories.fortinet_csaf_url_from_page(page)
    results = run(Web(**{url: json.dumps({"document": {}, "vulnerabilities": []}).encode()}))
    assert results["fortinet-csaf"]["status"] == "fail"
    assert "reader" in results["fortinet-csaf"]["detail"]


def test_a_page_that_is_not_json_fails():
    results = run(Web(**{advisories.CISCO_CSAF.format(id="cisco-sa-iosxe-webui-privesc-j22SaA4z"): b"<html>moved</html>"}))
    assert results["cisco-csaf"]["status"] == "fail" and "JSON" in results["cisco-csaf"]["detail"]


def test_fortinet_advisory_page_without_a_csaf_link_fails():
    results = run(Web(**{advisories.FORTINET_ADVISORY + "FG-IR-24-015": b"<html>new site</html>"}))
    assert results["fortinet-csaf"]["status"] == "fail" and "CSAF link" in results["fortinet-csaf"]["detail"]


def test_kev_without_the_known_entry_fails():
    results = run(Web(**{advisories.KEV_URL: json.dumps({"vulnerabilities": []}).encode()}))
    assert results["cisa-kev"]["status"] == "fail"


def test_openvuln_needs_no_key_only_an_answer():
    web = Web()
    web.token_status = 401          # no key sent: Cisco refuses, which proves the service answers
    assert run(web)["cisco-openvuln-token"]["status"] == "pass"
    assert "needs a key" in run(web)["cisco-openvuln-token"]["detail"]
    web.token_status = 503
    assert run(web)["cisco-openvuln-token"]["status"] == "fail"
    web.token_status = RuntimeError("id.cisco.com: URLError")
    assert run(web)["cisco-openvuln-token"]["status"] == "fail"


def test_failure_text_cannot_break_the_issue_table():
    results = run(Web(**{advisories.KEV_URL: RuntimeError("bad | pipe\nnew line `tick`")}))
    md = source_health.markdown(list(results.values()))
    row = next(l for l in md.splitlines() if "cisa-kev" in l)
    assert row.count("|") == 7 and "`tick`" not in row


# ---------- the issue text ----------
def test_issue_body_names_the_failed_source_and_the_run():
    body = source_health.issue_body(failed(), ("create", None), run_url="https://example.invalid/run/1")
    assert "sonicwall-detail" in body and "https://example.invalid/run/1" in body
    assert "research/sources.md" in body


def test_closing_comment_says_all_sources_pass():
    body = source_health.issue_body(ok(3), ("close", 12), run_url="")
    assert "All 3 sources pass" in body


def test_cli_plan_prints_the_action_and_writes_the_body(tmp_path, capsys):
    res, iss, body = tmp_path / "health.json", tmp_path / "issues.json", tmp_path / "body.md"
    res.write_text(json.dumps(failed()), encoding="utf-8")
    iss.write_text(json.dumps([issue(12)]), encoding="utf-8")
    assert source_health.main(["plan", "--results", str(res), "--issues", str(iss), "--body", str(body)]) == 0
    assert capsys.readouterr().out.strip() == "comment 12"
    assert "sonicwall-detail" in body.read_text(encoding="utf-8")


def test_cli_plan_with_no_results_file_opens_an_issue(tmp_path, capsys):
    iss, body = tmp_path / "issues.json", tmp_path / "body.md"
    iss.write_text("[]", encoding="utf-8")
    source_health.main(["plan", "--results", str(tmp_path / "missing.json"), "--issues", str(iss), "--body", str(body)])
    assert capsys.readouterr().out.strip() == "create"
    assert "did not finish" in body.read_text(encoding="utf-8")


def test_the_script_runs_as_the_action_runs_it(tmp_path):
    # The Action calls the file as a script, not as an imported module.
    res, iss, body = tmp_path / "health.json", tmp_path / "issues.json", tmp_path / "body.md"
    res.write_text(json.dumps(failed()), encoding="utf-8")
    iss.write_text(json.dumps([issue(7)]), encoding="utf-8")
    script = str(Path(source_health.__file__))
    out = subprocess.run([sys.executable, script, "plan", "--results", str(res), "--issues", str(iss),
                          "--body", str(body)], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "comment 7"
    assert subprocess.run([sys.executable, script, "status", "--results", str(res)], capture_output=True).returncode == 1


def test_cli_status_fails_the_run_on_a_failed_source(tmp_path):
    res = tmp_path / "health.json"
    res.write_text(json.dumps(failed()), encoding="utf-8")
    assert source_health.main(["status", "--results", str(res)]) == 1
    res.write_text(json.dumps(ok(2)), encoding="utf-8")
    assert source_health.main(["status", "--results", str(res)]) == 0


# ---------- the GitHub Action ----------
WORKFLOW = HERE.parents[4] / ".github" / "workflows" / source_health.WORKFLOW


def test_action_runs_monthly_and_by_hand():
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    on = wf.get("on", wf.get(True))     # PyYAML reads a bare `on:` key as True
    assert "workflow_dispatch" in on
    minute, hour, day, month, weekday = on["schedule"][0]["cron"].split()
    assert day.isdigit() and (month, weekday) == ("*", "*")


def test_action_uses_least_privilege_and_pinned_actions():
    text = WORKFLOW.read_text(encoding="utf-8")
    wf = yaml.safe_load(text)
    assert wf["permissions"] == {}
    assert wf["jobs"]["check"]["permissions"] == {"contents": "read", "issues": "write"}
    uses = [s["uses"] for s in wf["jobs"]["check"]["steps"] if "uses" in s]
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses)
    assert "secrets." not in text


def test_action_and_script_agree_on_the_issue():
    env = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["check"]["env"]
    assert env["ISSUE_TITLE"] == source_health.ISSUE_TITLE
    assert env["ISSUE_LABEL"] == source_health.ISSUE_LABEL
    assert (HERE.parents[4] / env["SCRIPT"]).resolve() == Path(source_health.__file__).resolve()


# ---------- the per-vendor source table ----------
def vendor_sources(path):
    """Vendor -> [sources] from the 'Advisory sources per vendor' table in research/sources.md."""
    text = Path(path).read_text(encoding="utf-8")
    m = re.search(r"^## Advisory sources per vendor\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    out = {}
    for line in (m.group(1) if m else "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|") or len(cells) < 2 or cells[0] == "Vendor" or set(cells[0]) <= {"-"}:
            continue
        out[cells[0]] = [s.strip() for s in cells[1].split(";") if s.strip()]
    return out


def test_sources_table_names_at_least_two_sources_per_vendor():
    rows = vendor_sources(HERE.parent / "research" / "sources.md")
    assert {"Cisco", "Fortinet", "Palo Alto Networks", "HPE Aruba Networking", "SonicWall"} <= set(rows)
    short = {v: s for v, s in rows.items() if len(s) < 2 and v != "Check Point"}
    assert short == {}
