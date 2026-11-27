# Tests for the network-vuln-scan run (seam 1 in the spec, issue #16): a fixture snapshot folder
# and a recorded advisory cache in, the report JSON out.
#
# fixtures/cve-findings-before-rename.json is the CVE part of a full run on the same fixtures,
# captured from network-security-check before it became network-vuln-scan (issue #17). The scan
# must make the same device calls with the same scores; since issue #20 those whose feature was off
# are "not affected" and leave the findings for the appendix.
import json
import re
from collections import Counter
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
BEFORE = json.loads((FX / "cve-findings-before-rename.json").read_text(encoding="utf-8"))
EVENTS = [str(p) for p in sorted((FX / "events").iterdir())]


def scan(tmp_path, events=None):
    shutil.copytree(FX / "advisories", tmp_path / "advisories")
    args = type("A", (), {"repo": str(FX / "snapshots"), "out": str(tmp_path), "site": None, "device": None,
                          "events": events, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), sort_keys=True, default=str))


# PAN-OS (issue #28) and ArubaOS-Switch (issue #29) are at depth: version: every match on them is
# unconfirmed. FortiOS has full depth since issue #34: its calls are back to affected / not affected.
# Cisco ASA is at depth: version since issue #27. Junos, Dell OS10 and EXOS set no depth, which means
# depth: version (spec #16 story 16).
VERSION_ONLY = {"pa-fw-01", "hp-sw-01", "asa-01", "srx-01", "dell-sw-01", "exos-sw-01"}


def _answers(i):
    """The decision inputs as the deadline model had them: since issue #21 attempts in your own logs
    are 'targeted' instead of counting as known exploited."""
    exploited = i.get("known_exploited", i.get("actively_exploited")) or i.get("targeted", False)
    return json.dumps([i["publicly_exposed"], exploited, i["automatable"], i["technical_impact"]])


def calls(findings, off=None, devices=None):
    """(CVE, device, inputs) per device call, optionally only feature_off ones, and only on these
    devices (default: every device but the version-only ones)."""
    return sorted((f["id"], x["device"], _answers(x["inputs"]))
                  for f in findings if f["type"] == "cve" for x in f["devices"]
                  if (off is None or x["feature_off"] == off)
                  and (x["device"] in devices if devices else x["device"] not in VERSION_ONLY))


# Calls the capture had as affected that a vendor condition mapped since rules out. Issue #34:
# CVE-2024-26010 (FG-IR-24-036) needs fgfm in an interface's allowaccess; fw-01 has none.
RULED_OUT_SINCE = {("CVE-2024-26010", "fw-01")}


def before_calls(label):
    """The captured CVE findings, with RULED_OUT_SINCE marked feature_off."""
    return [{**f, "devices": [{**x, "feature_off": x["feature_off"] or (f["id"], x["device"]) in RULED_OUT_SINCE}
                              for x in f["devices"]]} for f in BEFORE[label]["cve_findings"]]


@pytest.mark.parametrize("label,events", [("with_events", EVENTS), ("no_events", None)])
def test_same_cve_calls_as_before_the_rename(tmp_path, label, events):
    """Issue #20: every device call from before the rename is kept, now split by the call. Those whose
    feature was off are not affected (appendix only), the rest stay affected with the same inputs
    (issue #21 replaced the deadline and score with a priority: test_priority.py).
    Issue #28: on PAN-OS and ArubaOS-Switch every call is unconfirmed; those whose saved config does
    not suggest the feature is off keep their inputs (ranked as if confirmed).
    Issue #34: FortiOS has full depth, so fw-01's calls are affected or not affected again; the one
    change from the capture is RULED_OUT_SINCE."""
    rep = scan(tmp_path, events)
    before = before_calls(label)
    assert calls(rep["findings"]) == calls(before, off=False)
    assert [(c[0], c[1]) for c in calls(rep["not_affected"])] == [(c[0], c[1]) for c in calls(before, off=True)]
    assert calls(rep["unconfirmed"]) == []
    assert not calls(rep["findings"], devices=VERSION_ONLY) and not calls(rep["not_affected"], devices=VERSION_ONLY)
    assert [(c[0], c[1]) for c in calls(rep["unconfirmed"], devices=VERSION_ONLY)] == \
        [(c[0], c[1]) for c in calls(before, devices=VERSION_ONLY)]
    unproven_on = [{**f, "devices": [x for x in f["devices"] if x.get("lead") != "not affected"]}
                   for f in rep["unconfirmed"]]
    assert set(calls(unproven_on, devices=VERSION_ONLY)) <= set(calls(before, off=False, devices=VERSION_ONLY))
    plan = {r["device"]: (r["cves"], r["kev"], r["worst"]) for r in rep["upgrade_plan"]}
    ruled_out = Counter(d for _, d in RULED_OUT_SINCE)
    old = {r["device"]: (r["cves"] - r["feature_off"] - ruled_out.get(r["device"], 0), r["kev"])
           for r in BEFORE[label]["upgrade_plan"] if r["device"] not in VERSION_ONLY}
    assert {d: v[:2] for d, v in plan.items()} == old


def test_config_checks_are_not_run(tmp_path):
    rep = scan(tmp_path, EVENTS)
    assert {f["type"] for f in rep["findings"]} <= {"cve", "event"}
    assert not rep["hygiene"] and not rep["accepted_risk"]
    for d in rep["devices"]:
        assert not d.get("results"), d["name"]
    parked = set(vulnscan.load_all_checks()) - set(vulnscan.load_checks())
    assert "IOS-HTTP-SERVER" in parked and "LIFECYCLE-EOS" in parked
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    page = vulnscan.report.html_report(rep, vulnscan.load_checks())
    assert not [c for c in parked if re.search(rf"\b{re.escape(c)}\b", md + page + json.dumps(rep))]
    notes = rep["notes"] + [n for d in rep["devices"] for n in d["notes"]]
    assert not [n for n in notes if "config check" in n.lower()]
    for text in (md, page):
        assert "Network vulnerability scan" in text
        assert "Config check results" not in text and "Posture by plane" not in text


def test_parked_check_modules_are_never_called(tmp_path, monkeypatch):
    import fgt_hardening
    import ios_cp
    import ios_crypto
    import ios_edge
    import ios_l2
    import ios_mgmt
    import ios_routing
    import lifecycle

    def parked(*a, **k):
        raise AssertionError("the vulnerability scan called a parked config check")
    for mod, fn in ((ios_cp, "check"), (ios_crypto, "check"), (ios_edge, "check"), (ios_l2, "check"),
                    (ios_mgmt, "check"), (ios_routing, "check"), (fgt_hardening, "analyze"),
                    (lifecycle, "apply"), (lifecycle, "evaluate")):
        monkeypatch.setattr(mod, fn, parked)
    rep = scan(tmp_path, EVENTS)
    assert calls(rep["findings"]) == calls(before_calls("with_events"), off=False)


def test_skill_md_is_a_short_table_of_contents():
    text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    assert len(text.splitlines()) < 500
    assert re.search(r"^name: network-vuln-scan$", text, re.M)
    refs = sorted(set(re.findall(r"\(?`?(references/[a-z0-9-]+\.md)`?", text)))
    assert len(refs) >= 5, refs
    for r in refs:
        f = SKILL / r
        assert f.exists(), r
        # one level deep: a reference file never sends the reader to another reference file
        assert "references/" not in f.read_text(encoding="utf-8"), r


# ---------- shared device facts (issue #18) ----------
def _cve(text):
    return {"record": {"id": "CVE-X", "title": text, "description": "",
                       "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                       "ssvc": {"automatable": "yes", "technical_impact": "total"}}}


def _feat(state, internet=False):
    return {"state": state, "internet": None if state == "unknown" else internet, "where": None,
            "evidence": [], "detail": ""}


PCFG = {"features": {"smart_install": "smart install", "http_server": "web ui"}}
DEV = {"internet_facing": True, "exposure_reason": "public IP on Gi0/0"}


@pytest.mark.parametrize("feats", [
    {"smart_install": _feat("unknown")},                                     # the only named feature unknown
    {"smart_install": _feat("unknown"), "http_server": _feat("off")},        # one off, one unknown
    {"http_server": _feat("off")},                                           # one off, one not read at all
    {"smart_install": _feat("unknown"), "http_server": _feat("on")},         # one on but internal, one unknown
])
def test_unknown_feature_is_never_taken_as_off(feats):
    exposed, *_, why, off, named = vulnscan.cve_inputs(_cve("Smart Install and the web UI"), {**DEV, "features": feats},
                                                       PCFG, {"kev": {}}, set())
    assert off is False and exposed is True
    assert why["publicly_exposed"] == DEV["exposure_reason"]


def test_known_features_still_decide():
    hit = _cve("Smart Install and the web UI")
    off_all = {"smart_install": _feat("off"), "http_server": _feat("off")}
    exposed, *_, off, _ = vulnscan.cve_inputs(hit, {**DEV, "features": off_all}, PCFG, {"kev": {}}, set())
    assert off is True and exposed is False
    on_one = {"smart_install": _feat("unknown"), "http_server": _feat("on", internet=True)}
    exposed, *_, why, off, _ = vulnscan.cve_inputs(hit, {**DEV, "features": on_one}, PCFG, {"kev": {}}, set())
    assert off is False and exposed is True and "internet-facing" in why["publicly_exposed"]


def test_scan_devices_carry_facts_with_proof(tmp_path):
    rep = scan(tmp_path)
    devs = {d["name"]: d for d in rep["devices"]}
    for d in rep["devices"]:
        assert "_parsed" not in d, d["name"]
        assert not d["version"] or d["version_evidence"], d["name"]
        for i in d["internet_interfaces"]:
            assert i["why"] and i["evidence"], (d["name"], i)
        for name, f in d["features"].items():
            assert f["state"] in ("on", "off", "unknown"), (d["name"], name)
            assert f["evidence"] or f["detail"], (d["name"], name)
            if f["state"] == "unknown":
                assert f["internet"] is None
    assert devs["hq-edge-rtr-01"]["internet_interfaces"][0]["name"] == "GigabitEthernet0/0/0"
    assert devs["asa-01"]["internet_interfaces"][0]["evidence"][1] == "nameif outside"
    assert devs["hq-core-sw-01"]["features"]["smart_install"]["evidence"] == ["no vstack"]
    assert devs["hq-edge-rtr-01"]["features"]["smart_install"]["state"] == "unknown"