# Tests for the priority engine (issue #21, spec #16 stories 19-25, 15, 38): P1 to P4 from fixed
# rules on internet exposure, active exploitation (CISA KEV or vendor-confirmed) and targeting,
# and a 0-100 score that only orders findings inside one priority, EPSS only as the tie-breaker.
# Seams: the priority engine's interface (scoring.priority / scoring.prioritize) and the scan run
# (spec seam 1: a fixture snapshot folder and a recorded advisory cache in, the report JSON out).
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import scoring  # noqa: E402

# (exposed, actively exploited, automatable, total control, targeted) -> priority, from the rules in
# spec #16: P1 actively exploited and internet-reachable, or targeted; P2 actively exploited
# internal, or internet-reachable and automatable and total; P3 any other internet-reachable, or
# internal total; P4 the rest.
RULES = [
    ((True, True, True, True, False), "P1"),
    ((True, True, True, False, False), "P1"),
    ((True, True, False, True, False), "P1"),
    ((True, True, False, False, False), "P1"),
    ((True, False, True, True, False), "P2"),
    ((True, False, True, False, False), "P3"),
    ((True, False, False, True, False), "P3"),
    ((True, False, False, False, False), "P3"),
    ((False, True, True, True, False), "P2"),
    ((False, True, True, False, False), "P2"),
    ((False, True, False, True, False), "P2"),
    ((False, True, False, False, False), "P2"),
    ((False, False, True, True, False), "P3"),
    ((False, False, True, False, False), "P4"),
    ((False, False, False, True, False), "P3"),
    ((False, False, False, False, False), "P4"),
    ((False, False, False, False, True), "P1"),     # targeted on this network
    ((True, False, False, False, True), "P1"),
]


@pytest.mark.parametrize("answers,expected", RULES)
def test_priority_rules(answers, expected):
    assert scoring.priority(*answers)["priority"] == expected


def test_scores_stay_inside_nist_800_30_bands_and_never_cross_priorities():
    bands = {"P1": (96, 100), "P2": (80, 95), "P3": (21, 79), "P4": (0, 20)}
    for answers, p in RULES:
        for sev in (0.0, 0.5, 1.0):
            for epss in (0.0, 1.0):
                s = scoring.prioritize(*answers, magnitude=sev, epss=epss)
                lo, hi = bands[p]
                assert s["priority"] == p and lo <= s["score"] <= hi, (answers, sev, s)


def test_epss_never_changes_priority_or_score():
    for answers, _ in RULES:
        low = scoring.prioritize(*answers, magnitude=0.7, epss=0.0)
        high = scoring.prioritize(*answers, magnitude=0.7, epss=1.0)
        assert (low["priority"], low["score"]) == (high["priority"], high["score"])
        assert scoring.sort_key(high) < scoring.sort_key(low)      # but it breaks the tie


def test_drivers_name_exposure_and_exploitation():
    s = scoring.prioritize(True, True, False, False, False, magnitude=0.5)
    assert s["drivers"]["exposure"] == "reachable from the internet"
    assert s["drivers"]["exploitation"] == "actively exploited"
    assert "actively exploited and reachable from the internet" in s["rule"]
    t = scoring.prioritize(False, False, False, False, True, magnitude=0.5)
    assert t["drivers"]["exploitation"] == "targeted on this network" and "targeted" in t["rule"]


def test_cap_never_raises_a_priority():
    assert scoring.prioritize(True, True, True, True, False, cap="P3")["priority"] == "P3"
    assert scoring.prioritize(False, False, False, False, False, cap="P3")["priority"] == "P4"


# ---------- the scan run (seam 1) ----------
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402

import vulnscan  # noqa: E402
import fake_model  # noqa: E402
import modelcalls_lab  # noqa: E402


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """Dated fixtures pin the clock (the advisory cache was fetched 2026-11-07): the scan reads
    2026-12-08 09:00 as now, never the real date, so the cache's age in the report never changes."""
    modelcalls_lab.pin_clock(monkeypatch)

FX = HERE / "fixtures"
EVENTS = [str(p) for p in sorted((FX / "events").iterdir())]

# The sample network (fixtures/snapshots + the recorded advisory cache), the model's calls made by
# the stand-in model (fake_model.SAMPLE), each priority worked out by hand from its inputs (exposure
# from the config, CISA KEV, Vulnrichment):
SAMPLE = {
    "P1": [("CVE-2023-20198", "hq-edge-rtr-01"), ("CVE-2023-20273", "hq-edge-rtr-01"),
           # SSL VPN listens on wan1, in CISA KEV
           ("CVE-2024-21762", "fw-01"),
           ("CVE-2025-20352", "hq-edge-rtr-01")],
    # in CISA KEV, internal: SNMP with an ACL on the switches
    "P2": [("CVE-2025-20352", "hq-core-sw-01"), ("CVE-2025-20352", "hq-acc-sw-01")],
    "P3": [],
    "P4": [],
}
# The matches the stand-in model leaves unjudged (PAN-OS, ASA, ArubaOS-Switch) or whose cached record
# predates the vendor text (Junos, Dell OS10, EXOS, CVE-2025-20162) are unconfirmed, ranked by the
# priority they would have if confirmed (the ASA P2 is an ASA flaw needing local access).
# CVE-2024-26010 on fw-01 (no fgfm in any allowaccess) is not affected.
SAMPLE_UNCONFIRMED = {
    "P1": [("CVE-2024-0012", "pa-fw-01"), ("CVE-2024-3400", "pa-fw-01"), ("CVE-2024-9474", "pa-fw-01"),
           ("CVE-2025-20333", "asa-01"), ("CVE-2024-20353", "asa-01"), ("CVE-2025-20362", "asa-01"),
           ("CVE-2023-36844", "srx-01"), ("CVE-2023-36845", "srx-01")],
    # CVE-2025-20162 (DHCP snooping) and -20196 (IOx): cached before the vendor text, so at their
    # worst case on every IOS XE device: P2 on the internet-facing router, P3 on the switches
    "P2": [("CVE-2024-20359", "asa-01"), ("CVE-2025-20162", "hq-edge-rtr-01"), ("CVE-2025-20196", "hq-edge-rtr-01")],
    "P3": [("CVE-2023-43119", "exos-sw-01"), ("CVE-2026-63695", "dell-sw-01"), ("CVE-2024-38486", "dell-sw-01"),
           ("CVE-2025-20162", "hq-acc-sw-01"), ("CVE-2025-20162", "hq-core-sw-01"), ("CVE-2025-20196", "hq-core-sw-01")],
    "P4": [("CVE-2023-39267", "hp-sw-01"), ("CVE-2024-37125", "dell-sw-01")],
}


def scan(tmp_path, events=None, epss=None):
    shutil.copytree(FX / "advisories", tmp_path / "advisories")
    if epss is not None:
        idx_path = tmp_path / "advisories" / "index.json"
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
        idx["epss"] = {c: {**v, "epss": epss, "percentile": epss} for c, v in idx["epss"].items()}
        idx_path.write_text(json.dumps(idx), encoding="utf-8")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path), "site": None, "device": None,
                          "events": events, "bucket_minutes": 60, "no_cves": False})()
    rep, _ = fake_model.scan_judged(args)
    return json.loads(json.dumps(rep, sort_keys=True, default=str))


def by_priority(rep, section="findings"):
    out = {p: [] for p in scoring.PRIORITIES}
    for f in rep[section]:
        if f["type"] == "cve":
            for x in f["devices"]:
                out[x["priority"]].append((f["id"], x["device"]))
    return {p: sorted(v) for p, v in out.items()}


@pytest.mark.parametrize("events", [None, EVENTS])
def test_sample_network_priorities(tmp_path, events):
    rep = scan(tmp_path, events)
    assert by_priority(rep) == {p: sorted(v) for p, v in SAMPLE.items()}
    assert by_priority(rep, "unconfirmed") == {p: sorted(v) for p, v in SAMPLE_UNCONFIRMED.items()}
    for f in rep["findings"]:
        assert "deadline" not in f
        for x in f.get("devices") or [f]:
            lo, hi = scoring.PRIORITY_BANDS[x["priority"]]
            assert lo <= x["score"] <= hi and x["rule"] and x["drivers"]
    # findings come in priority order, and counts are per priority
    ranks = [scoring.PRIORITIES.index(f["priority"]) for f in rep["findings"]]
    assert ranks == sorted(ranks)
    assert set(rep["counts"]) == set(scoring.PRIORITIES)


@pytest.mark.parametrize("events", [None, EVENTS])
def test_a_cve_is_filed_under_each_devices_own_priority(tmp_path, events):
    """Spec #16 stories 19 and 52: CVE-2025-20352 is P1 on hq-edge-rtr-01 and P2 on the two switches,
    so it is listed under P1 with the router and under P2 with the switches; the summary counts the
    problems the sections list, and every band a top action names has a count."""
    rep = scan(tmp_path, events)
    for f in rep["findings"]:
        if f["type"] == "cve":
            assert {x["priority"] for x in f["devices"]} == {f["priority"]}, f["id"]
    snmp = {f["priority"]: [x["device"] for x in f["devices"]] for f in rep["findings"]
            if f["id"] == "CVE-2025-20352"}
    assert snmp == {"P1": ["hq-edge-rtr-01"], "P2": ["hq-core-sw-01", "hq-acc-sw-01"]}
    assert rep["counts"]["P2"] >= 1
    assert rep["counts"] == {p: sum(1 for f in rep["findings"] if f["priority"] == p) for p in scoring.PRIORITIES}
    assert all(rep["counts_unique"][a["priority"]] for a in rep["summary"]["top_actions"])
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    found = md[md.index("## Findings by priority"):md.index("## Unconfirmed")]
    for p in scoring.PRIORITIES:
        n = rep["counts_unique"][p]
        assert (f"### {p}," in found) == bool(n) and (not n or re.search(rf"^### {p},.*\({n}\)$", found, re.M)), p
    p2 = found[found.index("### P2,"):].split("\n### ", 1)[0]
    assert "CVE-2025-20352" in p2 and "hq-core-sw-01" in p2 and "hq-edge-rtr-01" not in p2


def test_actively_exploited_internet_reachable_is_always_p1(tmp_path):
    rep = scan(tmp_path)
    for f in rep["findings"]:
        for x in f.get("devices") or []:
            if x["inputs"]["actively_exploited"] and x["inputs"]["publicly_exposed"]:
                assert x["priority"] == "P1", (f["id"], x["device"])
                assert x["drivers"]["exploitation"] == "actively exploited"


def test_attempts_in_the_logs_mark_a_cve_targeted(tmp_path):
    rep = scan(tmp_path, EVENTS)
    f = next(f for f in rep["findings"] if f["id"] == "CVE-2023-20198")
    x = f["devices"][0]
    assert x["inputs"]["targeted"] and x["priority"] == "P1" and "targeted" in x["rule"]
    assert x["why"]["targeted"] == "attack attempts seen in your IPS events"
    assert x["why"]["actively_exploited"] == "CISA KEV"
    ev = [e for e in rep["findings"] if e["id"] == "EV-TARGETS-VULNERABLE"]
    assert ev and all(e["priority"] == "P1" for e in ev)
    # the same CVE without events is P1 on exploitation and exposure alone, one score lower in the band
    plain = next(f for f in scan(tmp_path / "plain")["findings"] if f["id"] == "CVE-2023-20198")["devices"][0]
    assert not plain["inputs"]["targeted"] and plain["priority"] == "P1" and plain["score"] <= x["score"]


def test_epss_orders_but_never_sets_a_priority(tmp_path):
    low, high = scan(tmp_path / "low", epss=0.0), scan(tmp_path / "high", epss=1.0)
    for a, b in ((low, high), (high, scan(tmp_path / "real"))):
        pa = {(f["id"], x["device"]): (x["priority"], x["score"]) for f in a["findings"] for x in f.get("devices", [])}
        pb = {(f["id"], x["device"]): (x["priority"], x["score"]) for f in b["findings"] for x in f.get("devices", [])}
        assert pa == pb


def test_report_leads_with_priorities_and_shows_drivers(tmp_path):
    rep = scan(tmp_path, EVENTS)
    checks = vulnscan.load_checks()
    md = vulnscan.report.markdown(rep, checks)
    assert "## Findings by priority" in md and "Findings by deadline" not in md
    summary = md.split("## Summary", 1)[1].split("### Top actions", 1)[0]
    for p in scoring.PRIORITIES:
        assert f"| {p}" in summary
    assert "3 days" not in md and "BOD 26-04 Table 1" not in md.split("## Summary")[0]
    top = md.split("### Top actions", 1)[1].split("\n## ", 1)[0]
    assert top.lstrip().startswith("1. **P1**")
    p1 = md.split("### P1", 1)[1].split("\n### ", 1)[0]
    assert "actively exploited and reachable from the internet" in p1
    page = vulnscan.report.html_report(rep, checks)
    assert 'class="tag b-p1"' in page and "Findings by priority" in page


def test_an_event_at_a_cve_no_device_here_has_is_never_p1():
    """House rule 6a: an unblocked attempt at a CISA KEV CVE, from the internet, that no device here
    is affected by is network monitoring, not a vulnerability on this network: at most P2."""
    summ = {"cve_events": {}, "signature_spikes": [], "source_spikes": [],
            "not_blocked": {"SIG-1": {"severity": "critical", "count": 5, "actions": ["detected"],
                                      "targets": [("10.0.0.9", 5)], "public_source": True,
                                      "cves": ["CVE-2024-3400"], "sources": []}}}
    cache = {"kev": {"CVE-2024-3400": {}}}
    [f] = vulnscan.event_findings(summ, vulnscan.load_checks(), {}, {}, cache)
    assert f["id"] == "EV-NOT-BLOCKED" and f["inputs"]["actively_exploited"]
    assert f["priority"] == "P2" and "capped at P2" in f["rule"]


def test_report_shows_the_drivers_of_each_priority(tmp_path):
    rep = scan(tmp_path)
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    # an unconfirmed call (Cisco ASA, left unjudged here) shows the drivers of the priority
    # it would have if confirmed
    line = next(x for x in md.splitlines() if x.startswith("- **CVE-2024-20359**"))
    assert "If confirmed: P2" in line
    assert ("because actively exploited, not reachable from the internet (drivers: not reachable from the "
            "internet; actively exploited; automatable: no; partial)") in line
