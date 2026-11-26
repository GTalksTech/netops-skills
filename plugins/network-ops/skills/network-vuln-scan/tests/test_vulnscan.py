# Tests for the network-vuln-scan run (seam 1 in the spec, issue #16): a fixture snapshot folder
# and a recorded advisory cache in, the report JSON out.
#
# fixtures/cve-findings-before-rename.json is the CVE part of a full run on the same fixtures,
# captured from network-security-check before it became network-vuln-scan (issue #17). The scan
# must report exactly those CVE findings and that upgrade plan.
import json
import re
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


@pytest.mark.parametrize("label,events", [("with_events", EVENTS), ("no_events", None)])
def test_same_cve_findings_as_before_the_rename(tmp_path, label, events):
    rep = scan(tmp_path, events)
    assert [f for f in rep["findings"] if f["type"] == "cve"] == BEFORE[label]["cve_findings"]
    assert rep["upgrade_plan"] == BEFORE[label]["upgrade_plan"]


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
    assert [f for f in rep["findings"] if f["type"] == "cve"] == BEFORE["with_events"]["cve_findings"]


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
