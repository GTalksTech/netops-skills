# Tests for asset criticality and tag suggestions (issue #22, spec #16 stories 26-31): a device's
# asset criticality (essential, support, minimal) moves a priority by at most one level and never
# drops an actively exploited, internet-reachable P1; untagged devices are listed in every report;
# the scan suggests exposure and criticality tags with their evidence, asks when it lacks it, and
# writes a tag to the inventory only through the separate, approved tag command.
# Seams: the priority engine (scoring.prioritize), the scan run (fixture snapshots and the recorded
# advisory cache in, the report JSON and markdown/HTML out) and the tag command (vulnscan.py tag).
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import scoring  # noqa: E402

LEVELS = ["P1", "P2", "P3", "P4"]
# (exposed, actively exploited, automatable, total control, targeted) -> priority before criticality
RULES = [
    ((True, True, False, False, False), "P1"),
    ((False, False, False, False, True), "P1"),
    ((True, False, True, True, False), "P2"),
    ((False, True, False, False, False), "P2"),
    ((True, False, False, False, False), "P3"),
    ((False, False, False, True, False), "P3"),
    ((False, False, False, False, False), "P4"),
]


# ---------- the priority engine ----------
@pytest.mark.parametrize("answers,base", RULES)
def test_criticality_moves_a_priority_by_at_most_one_level(answers, base):
    for crit in ("essential", "support", "minimal", None):
        p = scoring.prioritize(*answers, criticality=crit)["priority"]
        assert abs(LEVELS.index(p) - LEVELS.index(base)) <= 1, (answers, crit, p)


def test_essential_raises_one_level_and_minimal_lowers_one():
    internal_kev = (False, True, False, False, False)                   # P2 on its own
    assert scoring.prioritize(*internal_kev, criticality="essential")["priority"] == "P1"
    assert scoring.prioritize(*internal_kev, criticality="minimal")["priority"] == "P3"
    assert scoring.prioritize(*internal_kev, criticality="support")["priority"] == "P2"
    assert scoring.prioritize(*internal_kev)["priority"] == "P2"         # untagged: no change
    internal_partial = (False, False, False, False, False)              # P4 on its own
    assert scoring.prioritize(*internal_partial, criticality="essential")["priority"] == "P3"
    assert scoring.prioritize(*internal_partial, criticality="minimal")["priority"] == "P4"


def test_an_actively_exploited_internet_reachable_p1_is_never_dropped():
    s = scoring.prioritize(True, True, False, False, False, criticality="minimal")
    assert s["priority"] == "P1" and 96 <= s["score"] <= 100
    assert "minimal" in s["rule"]
    # attempts on this network: also kept at P1 (house rule)
    assert scoring.prioritize(False, False, False, False, True, criticality="minimal")["priority"] == "P1"


def test_criticality_never_lifts_a_finding_past_its_cap():
    # a not-affected call is held at P4, whatever the device's criticality
    assert scoring.prioritize(True, True, True, True, False, criticality="essential", cap="P4")["priority"] == "P4"


def test_the_shift_is_explained_and_scored_in_the_new_band():
    s = scoring.prioritize(False, True, False, False, False, magnitude=0.5, criticality="essential")
    assert s["priority"] == "P1" and 96 <= s["score"] <= 100
    assert "raised" in s["rule"] and "essential" in s["rule"]
    assert s["inputs"]["criticality"] == "essential" and s["drivers"]["criticality"] == "essential"
    m = scoring.prioritize(False, True, False, False, False, magnitude=0.5, criticality="minimal")
    assert m["priority"] == "P3" and "lowered" in m["rule"] and 21 <= m["score"] <= 79
    u = scoring.prioritize(False, True, False, False, False)
    assert u["inputs"]["criticality"] is None and u["drivers"]["criticality"] == "not tagged"


def test_an_unknown_criticality_is_refused():
    with pytest.raises(ValueError):
        scoring.prioritize(False, True, False, False, False, criticality="high")


# ---------- the scan run ----------
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402

import vulnscan  # noqa: E402

FX = HERE / "fixtures"


def tagged_repo(tmp_path, tags):
    """The sample network's snapshots with extra inventory keys per device: {name: 'key: value, ...'}."""
    repo = tmp_path / "snapshots"
    shutil.copytree(FX / "snapshots", repo)
    inv = repo / "inventory.yaml"
    text = inv.read_text(encoding="utf-8")
    for name, extra in tags.items():
        text, n = re.subn(rf"(\{{name: {re.escape(name)},[^}}]*)\}}", rf"\1, {extra}}}", text)
        assert n == 1, name
    inv.write_text(text, encoding="utf-8")
    return repo


def scan(tmp_path, repo=None):
    out = tmp_path / "out"
    shutil.copytree(FX / "advisories", out / "advisories")
    args = type("A", (), {"repo": str(repo or FX / "snapshots"), "out": str(out), "site": None, "device": None,
                          "events": None, "bucket_minutes": 60, "no_cves": False})()
    return json.loads(json.dumps(vulnscan.build(args), sort_keys=True, default=str))


def call(rep, cve, device):
    for section in ("findings", "unconfirmed", "not_affected"):
        for f in rep[section]:
            if f["id"] == cve:
                for x in f["devices"]:
                    if x["device"] == device:
                        return x
    raise AssertionError(f"{cve} on {device} not found")


def test_inventory_criticality_moves_the_cve_calls_on_that_device(tmp_path):
    repo = tagged_repo(tmp_path, {"hq-core-sw-01": "criticality: essential",       # P2 -> P1
                                  "asa-01": "criticality: minimal",                # P1 stays, P2 -> P3
                                  "hq-edge-rtr-01": "criticality: minimal"})       # exploited, exposed: P1 stays
    rep = scan(tmp_path, repo)
    core = call(rep, "CVE-2025-20352", "hq-core-sw-01")
    assert core["priority"] == "P1" and "essential" in core["rule"]
    assert core["why"]["criticality"] == "set in inventory (criticality: essential)"
    assert call(rep, "CVE-2025-20352", "hq-acc-sw-01")["priority"] == "P2"            # untagged: unchanged
    assert call(rep, "CVE-2024-20359", "asa-01")["priority"] == "P3"
    assert call(rep, "CVE-2025-20333", "asa-01")["priority"] == "P1"
    assert call(rep, "CVE-2023-20198", "hq-edge-rtr-01")["priority"] == "P1"
    devs = {d["name"]: d for d in rep["devices"]}
    assert devs["hq-core-sw-01"]["criticality"] == "essential" and devs["hq-acc-sw-01"]["criticality"] is None


def test_a_bad_criticality_in_the_inventory_is_reported_and_left_untagged(tmp_path):
    rep = scan(tmp_path, tagged_repo(tmp_path, {"hq-core-sw-01": "criticality: high"}))
    d = next(d for d in rep["devices"] if d["name"] == "hq-core-sw-01")
    assert d["criticality"] is None and any("criticality" in n and "high" in n for n in d["notes"])
    assert call(rep, "CVE-2025-20352", "hq-core-sw-01")["priority"] == "P2"


# ---------- untagged devices and suggestions ----------
def untagged(rep):
    return {u["device"]: u for u in rep["untagged"]}


def test_every_untagged_device_is_listed_with_the_tags_it_lacks(tmp_path):
    repo = tagged_repo(tmp_path, {"hq-core-sw-01": "criticality: support, exposure: internal",
                                  "hq-acc-sw-01": "criticality: minimal"})
    u = untagged(scan(tmp_path, repo))
    assert "hq-core-sw-01" not in u
    assert u["hq-acc-sw-01"]["missing"] == ["exposure"]
    assert u["hq-edge-rtr-01"]["missing"] == ["criticality", "exposure"]
    assert len(u) == 11


def test_suggestions_carry_the_evidence_they_were_drawn_from(tmp_path):
    u = untagged(scan(tmp_path))
    edge = u["hq-edge-rtr-01"]["suggest"]
    assert edge["exposure"]["value"] == "public" and edge["exposure"]["evidence"]
    assert any(line.startswith("interface ") for line in edge["exposure"]["evidence"])
    assert edge["criticality"]["value"] == "essential" and edge["criticality"]["evidence"]
    assert "internet" in edge["criticality"]["why"]
    core = u["hq-core-sw-01"]["suggest"]
    assert core["exposure"]["value"] == "internal" and "no interface with a public IP" in core["exposure"]["why"]
    assert core["exposure"]["evidence"] and "addresses read" in core["exposure"]["evidence"][0]


def test_without_evidence_it_asks_instead_of_guessing(tmp_path):
    repo = tagged_repo(tmp_path, {})
    inv = repo / "inventory.yaml"
    inv.write_text(inv.read_text(encoding="utf-8") + "  - {name: ghost-01, host: 192.0.2.99, site: hq}\n",
                   encoding="utf-8")
    u = untagged(scan(tmp_path, repo))
    core = u["hq-core-sw-01"]["suggest"]["criticality"]       # an internal switch: business use unknown
    assert core["value"] is None and "essential" in core["ask"] and "minimal" in core["ask"]
    dell = u["dell-sw-01"]["suggest"]["exposure"]             # no config parser: exposure assumed
    assert dell["value"] is None and "internet" in dell["ask"]
    ghost = u["ghost-01"]["suggest"]
    assert ghost["exposure"]["value"] is None and "network-snapshot" in ghost["exposure"]["ask"]
    assert ghost["criticality"]["value"] is None


def test_the_report_lists_untagged_devices_with_suggestions_and_questions(tmp_path):
    rep = scan(tmp_path)
    checks = vulnscan.load_checks()
    md = vulnscan.report.markdown(rep, checks)
    sec = md.split("## Untagged devices (12)", 1)[1].split("\n## ", 1)[0]
    edge = next(x for x in sec.splitlines() if x.startswith("- **hq-edge-rtr-01**"))
    assert "suggested exposure: public" in edge and "suggested criticality: essential" in edge
    assert "`interface " in sec                                      # the evidence lines are shown
    assert "How much does the business depend on hq-core-sw-01" in sec
    assert "nothing is written to the inventory until you approve" in sec.lower()
    assert "vulnscan.py tag" in sec
    page = vulnscan.report.html_report(rep, checks)
    assert "Untagged devices (12)" in page and "hq-edge-rtr-01" in page.split("Untagged devices (12)", 1)[1]


def test_a_fully_tagged_network_says_so(tmp_path):
    names = [ln.split("name: ")[1].split(",")[0] for ln in (FX / "snapshots" / "inventory.yaml")
             .read_text(encoding="utf-8").splitlines() if "{name:" in ln]
    rep = scan(tmp_path, tagged_repo(tmp_path, {n: "criticality: support, exposure: internal" for n in names}))
    assert rep["untagged"] == []
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert "## Untagged devices (0)" in md and "Every device has" in md


def test_the_scan_never_writes_the_inventory(tmp_path):
    repo = tagged_repo(tmp_path, {})
    before = (repo / "inventory.yaml").read_bytes()
    scan(tmp_path, repo)
    assert (repo / "inventory.yaml").read_bytes() == before


# ---------- the tag command (writes only when approved) ----------
import yaml  # noqa: E402

BLOCK_INVENTORY = """# my network
defaults:
  device_type: cisco_ios
devices:
  - name: edge-01          # the internet router
    host: 192.0.2.1
    site: hq
  - host: 192.0.2.2
    name: core-01
    site: hq
    criticality: support
  - {name: acc-01, host: 192.0.2.3, site: hq}   # access
"""


def tag(monkeypatch, capsys, repo, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "tag", "--repo", str(repo), *argv])
    code = vulnscan.main()
    return code, json.loads(capsys.readouterr().out)


def inventory(tmp_path, text=BLOCK_INVENTORY):
    (tmp_path / "inventory.yaml").write_text(text, encoding="utf-8")
    return tmp_path


def devices(repo):
    inv = yaml.safe_load((repo / "inventory.yaml").read_text(encoding="utf-8"))
    return {d["name"]: d for d in inv["devices"]}


def test_without_write_the_tag_command_only_shows_the_change(tmp_path, monkeypatch, capsys):
    repo = inventory(tmp_path)
    before = (repo / "inventory.yaml").read_bytes()
    code, out = tag(monkeypatch, capsys, repo, "--device", "edge-01", "--criticality", "essential",
                    "--exposure", "public")
    assert not code and out["written"] is False
    assert {"tag": "criticality", "from": None, "to": "essential"} in out["changes"]
    assert (repo / "inventory.yaml").read_bytes() == before


@pytest.mark.parametrize("name,argv,expect", [
    ("edge-01", ["--criticality", "essential", "--exposure", "public"],
     {"criticality": "essential", "exposure": "public"}),                        # block entry, name first
    ("core-01", ["--criticality", "minimal"], {"criticality": "minimal"}),      # block, replaces a value
    ("acc-01", ["--exposure", "internal"], {"exposure": "internal"}),           # flow entry on one line
])
def test_with_write_only_that_device_changes_and_comments_stay(tmp_path, monkeypatch, capsys, name, argv, expect):
    repo = inventory(tmp_path)
    before = devices(repo)
    code, out = tag(monkeypatch, capsys, repo, "--device", name, *argv, "--write")
    assert not code and out["written"] is True
    after = devices(repo)
    assert after[name] == {**before[name], **expect}
    assert {k: v for k, v in after.items() if k != name} == {k: v for k, v in before.items() if k != name}
    text = (repo / "inventory.yaml").read_text(encoding="utf-8")
    assert "# my network" in text and "# the internet router" in text and "# access" in text


@pytest.mark.parametrize("argv", [["--device", "nope-01", "--criticality", "essential"],
                                  ["--device", "edge-01", "--criticality", "high"],
                                  ["--device", "edge-01"]])
def test_the_tag_command_refuses_what_it_cannot_do_and_writes_nothing(tmp_path, monkeypatch, capsys, argv):
    repo = inventory(tmp_path)
    before = (repo / "inventory.yaml").read_bytes()
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "tag", "--repo", str(repo), *argv, "--write"])
    with pytest.raises(SystemExit) as e:
        vulnscan.main()
    assert e.value.code not in (0, None)
    assert (repo / "inventory.yaml").read_bytes() == before


def test_windows_line_endings_are_kept(tmp_path, monkeypatch, capsys):
    repo = tmp_path
    (repo / "inventory.yaml").write_bytes(BLOCK_INVENTORY.replace("\n", "\r\n").encode("utf-8"))
    tag(monkeypatch, capsys, repo, "--device", "edge-01", "--criticality", "essential", "--write")
    raw = (repo / "inventory.yaml").read_bytes()
    assert raw.count(b"\r\n") == raw.count(b"\n") and b"criticality: essential\r\n" in raw
    assert devices(repo)["edge-01"]["criticality"] == "essential"


def test_an_entry_it_cannot_edit_safely_is_refused_with_a_message(tmp_path, monkeypatch, capsys):
    repo = inventory(tmp_path, "devices:\n  - {name: r1,\n     host: 192.0.2.1}\n")
    before = (repo / "inventory.yaml").read_bytes()
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "tag", "--repo", str(repo), "--device", "r1",
                                      "--criticality", "minimal", "--write"])
    with pytest.raises(SystemExit) as e:
        vulnscan.main()
    assert e.value.code == 2 and "by hand" in capsys.readouterr().err
    assert (repo / "inventory.yaml").read_bytes() == before


def test_a_tagged_device_leaves_the_untagged_list(tmp_path, monkeypatch, capsys):
    repo = tagged_repo(tmp_path, {})
    tag(monkeypatch, capsys, repo, "--device", "hq-edge-rtr-01", "--criticality", "essential",
        "--exposure", "public", "--write")
    rep = scan(tmp_path, repo)
    assert "hq-edge-rtr-01" not in untagged(rep)
    assert call(rep, "CVE-2025-20352", "hq-edge-rtr-01")["why"]["criticality"] == \
        "set in inventory (criticality: essential)"
