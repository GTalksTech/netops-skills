# Tests for coverage gaps and run history (issue #25, spec #16 stories 40-45): every run lists what
# it could not get at the top of the report, each gap with the exact change that closes it; gaps are
# compared with the last run (new, still open, fixed); a condition left unconfirmed for lack of a
# show command gets a proposal for the network-snapshot profile, applied only by the approved
# profile command.
# Seams: the scan run (fixture snapshots, network-snapshot's last-report.json and the recorded
# advisory cache in; the report JSON, markdown and HTML out; the history file across runs), the gap
# builder (coverage.gaps on device facts and unconfirmed calls) and the profile command.
import json
import shutil
import sys
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
import coverage  # noqa: E402
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
FEATURE_LABELS = vulnscan.FEATURE_LABELS
# a cache refreshed with the Cisco PSIRT key: no key gap among the gaps these tests look at
PSIRT_USED = {"status": "used", "why": None}


def repo_with(tmp_path, snap=None):
    """The sample network's snapshots, with network-snapshot's last-report.json when given."""
    repo = tmp_path / "snapshots"
    if not repo.exists():
        shutil.copytree(FX / "snapshots", repo)
    if snap is not None:
        (repo / ".snapshot").mkdir(exist_ok=True)
        (repo / ".snapshot" / "last-report.json").write_text(json.dumps(snap), encoding="utf-8")
    return repo


def snap_report(failures=(), rejected=None, errors=None, ok=None):
    names = [ln.split("name: ")[1].split(",")[0].strip() for ln in (FX / "snapshots" / "inventory.yaml")
             .read_text(encoding="utf-8").splitlines() if "{name:" in ln]
    failed = {f["device"] for f in failures}
    return {"taken": "2026-11-25 09:00", "target": "all", "commit": "abc1234",
            "devices_ok": ok if ok is not None else [n for n in names if n not in failed],
            "failures": list(failures), "unsupported_commands": rejected or {}, "command_errors": errors or {}}


def args(repo, out, device=None):
    return type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": device, "events": None,
                          "bucket_minutes": 60, "no_cves": False})()


def run(tmp_path, repo, device=None, write=True):
    """One scan run; with write, the reports and the history are written as 'run' does."""
    out = tmp_path / "out"
    if not (out / "advisories").exists():
        shutil.copytree(FX / "advisories", out / "advisories")
    rep = vulnscan.build(args(repo, out, device))
    if write:
        vulnscan.write_reports(rep, vulnscan.load_checks(), out)
    return json.loads(json.dumps(rep, default=str))


def gaps(rep):
    return {g["key"]: g for g in rep["coverage"]["gaps"]}


# ---------- what the run could not get, each with its fix ----------
FAILURES = [{"device": "hq-edge-rtr-01", "error": "TCP connection to device failed. Common causes: timed out"},
            {"device": "asa-01", "error": "no password found for 'claude-ro': tried environment variable "
                                          "NETOPS_PW_CLAUDE_RO (not set). Run --set-credential claude-ro"},
            {"device": "srx-01", "error": "Authentication to device failed."}]


def test_devices_the_last_snapshot_did_not_reach_are_gaps_with_the_fix(tmp_path):
    rep = run(tmp_path, repo_with(tmp_path, snap_report(FAILURES)), write=False)
    g = gaps(rep)
    edge = g["unreachable:hq-edge-rtr-01"]
    assert edge["kind"] == "unreachable" and edge["devices"] == ["hq-edge-rtr-01"]
    assert "192.0.2.231" in edge["fix"] and "SSH" in edge["fix"] and "network-snapshot" in edge["fix"]
    assert "--set-credential claude-ro" in g["unreachable:asa-01"]["fix"]
    assert "refused the account 'claude-ro'" in g["unreachable:srx-01"]["fix"]
    assert "2026-11-25 09:00" in edge["what"]


def test_a_rejected_command_the_scan_needs_is_a_gap_with_the_role_change(tmp_path):
    snap = snap_report(rejected={"hq-acc-sw-01": ["show running-config view full", "show vlan brief"]})
    rep = run(tmp_path, repo_with(tmp_path, snap), write=False)
    g = gaps(rep)
    rej = g["rejected:hq-acc-sw-01:show running-config view full"]
    assert "privilege exec level" in rej["fix"] and "show running-config view full" in rej["fix"]
    # show vlan brief is not read by the vulnerability scan: not its gap
    assert not [k for k in g if "show vlan brief" in k]


def test_a_command_that_timed_out_gets_a_longer_timeout(tmp_path):
    snap = snap_report(errors={"fw-01": [{"cmd": "show", "error": "Pattern not detected in 90 seconds"}]})
    g = gaps(run(tmp_path, repo_with(tmp_path, snap), write=False))
    assert "timeout: 300" in g["command_failed:fw-01:show"]["fix"]


def test_every_gap_states_a_specific_fix(tmp_path):
    snap = snap_report(FAILURES, rejected={"hq-acc-sw-01": ["show running-config view full"]},
                       errors={"fw-01": [{"cmd": "show", "error": "timed out"}]})
    repo = repo_with(tmp_path, snap)
    inv = repo / "inventory.yaml"
    inv.write_text(inv.read_text(encoding="utf-8") + "  - {name: ghost-01, host: 192.0.2.99, site: hq}\n",
                   encoding="utf-8")
    rep = run(tmp_path, repo, write=False)
    kinds = {g["kind"] for g in rep["coverage"]["gaps"]}
    assert {"unreachable", "no_snapshot", "rejected", "command_failed", "advisories", "by_hand"} <= kinds
    for g in rep["coverage"]["gaps"]:
        assert g["fix"] and g["what"] and g["fix"] != g["what"], g
        assert g["kind"] in coverage.KIND_LABEL
    assert "snapshot.py --device ghost-01" in gaps(rep)["no_snapshot:ghost-01"]["fix"]


def test_a_platform_with_no_config_reader_is_a_gap_at_the_top(tmp_path):
    """Spec #16 story 40: dell-sw-01 and exos-sw-01 have no config reader, so their config is not
    read: a gap with its fix, listed at the top with the others and tracked across runs."""
    repo = repo_with(tmp_path, snap_report())
    first = run(tmp_path, repo)
    g = gaps(first)
    for n, plat in (("dell-sw-01", "dell_os10"), ("exos-sw-01", "extreme_exos")):
        gap = g[f"parser:{n}"]
        assert gap["kind"] == "parser" and gap["devices"] == [n] and gap["since"] == "new"
        assert "not read" in gap["what"] and "assumed internal" in gap["what"]
        assert "exposure: public" in gap["fix"] and "test report" in gap["fix"] and "by hand" in gap["fix"]
        assert plat in gap["fix"]
    assert not [k for k in g if k.startswith("parser:") and k.split(":")[1] in ("hq-edge-rtr-01", "srx-01")]
    # where conditions.yaml has a check command, the fix names it; huawei's CVEs are matched by hand anyway
    assert "'show running-config'" in g["parser:hp-sw-01"]["fix"] and g["parser:hp-sw-01"]["cves"]
    assert "Unconfirmed" not in g["parser:huawei-sw-01"]["fix"] and "test report" in g["parser:huawei-sw-01"]["fix"]
    md = (tmp_path / "out" / "reports" / "last-report.json").read_text(encoding="utf-8")
    assert "parser:dell-sw-01" in md
    hist = coverage.load_history(tmp_path / "out")
    assert hist["gaps"]["parser:dell-sw-01"]["status"] == "open"
    assert gaps(run(tmp_path, repo))["parser:dell-sw-01"]["since"] == "still open"


def test_a_missing_advisory_cache_is_a_gap(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    rep = json.loads(json.dumps(vulnscan.build(args(FX / "snapshots", out)), default=str))
    assert "vulnscan.py fetch" in gaps(rep)["advisories:cache"]["fix"]


# ---------- gaps compared with the last run ----------
def test_gaps_are_tracked_across_runs(tmp_path):
    repo = repo_with(tmp_path, snap_report(FAILURES[:2]))
    first = run(tmp_path, repo)
    assert first["coverage"]["previous_run"] is None
    assert {g["since"] for g in first["coverage"]["gaps"]} == {"new"}
    hist = coverage.load_history(tmp_path / "out")
    assert hist["gaps"]["unreachable:asa-01"]["status"] == "open" and len(hist["runs"]) == 1

    # asa-01 now reached, srx-01 newly failing, hq-edge-rtr-01 still failing
    repo_with(tmp_path, snap_report([FAILURES[0], FAILURES[2]]))
    second = run(tmp_path, repo)
    g = gaps(second)
    assert second["coverage"]["previous_run"] == first["generated"]
    assert g["unreachable:hq-edge-rtr-01"]["since"] == "still open"
    assert g["unreachable:hq-edge-rtr-01"]["first_seen"] == first["generated"]
    assert g["unreachable:srx-01"]["since"] == "new"
    assert [f["key"] for f in second["coverage"]["fixed"]] == ["unreachable:asa-01"]
    assert second["coverage"]["counts"]["fixed"] == 1
    hist = coverage.load_history(tmp_path / "out")
    assert hist["gaps"]["unreachable:asa-01"]["status"] == "fixed" and len(hist["runs"]) == 2

    # a gap that comes back is new again
    repo_with(tmp_path, snap_report(FAILURES))
    assert gaps(run(tmp_path, repo))["unreachable:asa-01"]["since"] == "new"


def test_a_run_on_one_device_leaves_the_other_gaps_alone(tmp_path):
    repo = repo_with(tmp_path, snap_report(FAILURES[:2]))
    run(tmp_path, repo)
    one = run(tmp_path, repo, device="hq-acc-sw-01")
    assert one["coverage"]["fixed"] == []
    assert not [g for g in one["coverage"]["gaps"] if g["key"].startswith("unreachable:")]
    later = run(tmp_path, repo)
    assert gaps(later)["unreachable:asa-01"]["since"] == "still open"


def test_a_device_the_last_snapshot_did_not_try_keeps_its_gap(tmp_path):
    repo = repo_with(tmp_path, snap_report(FAILURES[:1]))
    run(tmp_path, repo)
    # the next snapshot ran on site dc only: hq-edge-rtr-01 was not tried, so not fixed
    repo_with(tmp_path, snap_report(ok=["pa-fw-01"]))
    rep = run(tmp_path, repo)
    edge = gaps(rep)["unreachable:hq-edge-rtr-01"]
    assert edge["since"] == "still open" and "did not try" in edge["carried"]
    assert rep["coverage"]["fixed"] == []


# ---------- the report ----------
def test_gaps_are_at_the_top_of_the_report_with_fixed_since_last_run(tmp_path):
    repo = repo_with(tmp_path, snap_report(FAILURES[:2]))
    run(tmp_path, repo)
    repo_with(tmp_path, snap_report(FAILURES[:1]))
    rep = run(tmp_path, repo)
    checks = vulnscan.load_checks()
    md = vulnscan.report.markdown(rep, checks)
    assert md.index("## Coverage gaps") < md.index("## Summary")
    sec = md.split("## Coverage gaps", 1)[1].split("\n## ", 1)[0]
    assert "**still open**, hq-edge-rtr-01: device not reached" in sec and "Fix: make 192.0.2.231" in sec
    assert "Fixed since the last run" in sec and "asa-01" in sec.split("Fixed since the last run", 1)[1]
    assert "1 fixed" in sec
    page = vulnscan.report.html_report(rep, checks)
    assert page.index("Coverage gaps") < page.index("<h2>Summary</h2>")
    assert "g-fixed" in page and "Fixed since the last run" in page


def test_setup_tips_have_a_place_at_the_top(tmp_path):
    # the sample network has Cisco gear and the recorded cache was fetched without a PSIRT key
    rep = run(tmp_path, repo_with(tmp_path), write=False)
    assert [t["id"] for t in rep["setup_tips"]] == ["cisco-psirt-key"]
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert md.index("## Setup tips (1)") < md.index("## Coverage gaps") < md.index("## Summary")
    assert "Setup tips (1)" in vulnscan.report.html_report(rep, vulnscan.load_checks())


def test_an_old_report_without_coverage_still_renders(tmp_path):
    rep = run(tmp_path, repo_with(tmp_path), write=False)
    rep.pop("coverage")
    rep.pop("setup_tips")
    md = vulnscan.report.markdown(rep, vulnscan.load_checks())
    assert "Coverage gaps" not in md and "## Summary" in md


# ---------- conditions the saved output cannot show: profile proposals ----------
def _facts(name, platform, feats, site="hq", notes=()):
    return {"name": name, "site": site, "platform": platform, "version": "17.9.4", "notes": list(notes),
            "features": {f: {"state": "unknown", "internet": None, "evidence": [], "detail": d}
                         for f, d in feats.items()}}


def _unconfirmed(cve, device, unknown, checks):
    return {"id": cve, "devices": [{"device": device, "status": "unconfirmed", "unknown": unknown,
                                    "check_commands": checks}]}


def build_gaps(tmp_path, facts, unconfirmed, platforms=None):
    from applicability import load_conditions
    plats = platforms or vulnscan.load_platforms()
    return coverage.gaps(facts, [{"name": d["name"]} for d in facts], unconfirmed,
                         {"fetched": "2999-01-01T00:00:00", "platform_cves": {"cisco_ios": [], "fortinet": []},
                        "cisco_psirt": PSIRT_USED},
                         plats, load_conditions(), None, tmp_path, FEATURE_LABELS)


def test_a_condition_unconfirmed_for_lack_of_a_show_command_gets_a_proposal(tmp_path):
    facts = [_facts("sw-01", "cisco_ios", {"smart_install": "not in the config: needs 'show vstack config'"}),
             _facts("sw-02", "cisco_ios", {"smart_install": "not in the config: needs 'show vstack config'"})]
    unc = [_unconfirmed("CVE-2018-0171", "sw-01", ["smart_install"], ["show vstack config"]),
           _unconfirmed("CVE-2018-0171", "sw-02", ["smart_install"], ["show vstack config"])]
    gl = build_gaps(tmp_path, facts, unc)
    g = {x["key"]: x for x in gl}["condition:sw-01:smart_install"]
    assert g["proposal"] == {"platform": "cisco_ios", "command": "show vstack config"}
    assert "until you approve" in g["fix"] and g["cves"] == ["CVE-2018-0171"]
    props = coverage.proposals(gl)
    assert len(props) == 1
    p = props[0]
    assert p["devices"] == ["sw-01", "sw-02"] and p["features"] == ["smart_install"]
    assert p["apply"].endswith("--write") and not p["show"].endswith("--write")
    assert 'vulnscan.py profile --platform cisco_ios --add-command "show vstack config"' == p["show"]


def test_no_proposal_when_the_snapshot_already_saves_the_output(tmp_path):
    # the IOS http_server check reads the running config, which the profile saves (view full);
    # FortiOS sections are inside the full 'show' the profile saves
    facts = [_facts("rtr-01", "cisco_ios", {"http_server": "config is odd"}),
             _facts("fw-09", "fortinet", {"sslvpn": "not read"})]
    unc = [_unconfirmed("CVE-2023-20198", "rtr-01", ["http_server"], []),
           _unconfirmed("CVE-2024-21762", "fw-09", ["sslvpn"], [])]
    plats = {k: {**v, "depth": "full"} for k, v in vulnscan.load_platforms().items()}
    gl = {x["key"]: x for x in build_gaps(tmp_path, facts, unc, plats)}
    for key in ("condition:rtr-01:http_server", "condition:fw-09:sslvpn"):
        assert "proposal" not in gl[key] and "by hand" in gl[key]["fix"], gl[key]
    assert coverage.proposals(list(gl.values())) == []


def test_a_saved_output_the_scan_does_not_read_is_named_in_the_fix(tmp_path):
    folder = tmp_path / "hq" / "sw-01"
    folder.mkdir(parents=True)
    (folder / "show-vstack-config.txt").write_text("Role: Client (SmartInstall disabled)\n", encoding="utf-8")
    facts = [_facts("sw-01", "cisco_ios", {"smart_install": "not in the config"})]
    unc = [_unconfirmed("CVE-2018-0171", "sw-01", ["smart_install"], ["show vstack config"])]
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "cisco_ios.yaml").write_text(
        "commands:\n  - cmd: show running-config view full\n  - cmd: show vstack config\n", encoding="utf-8")
    from applicability import load_conditions
    gl = coverage.gaps(facts, [{"name": "sw-01"}], unc, {"fetched": "2999-01-01", "platform_cves": {"cisco_ios": []}, "cisco_psirt": PSIRT_USED},
                       vulnscan.load_platforms(), load_conditions(), None, tmp_path, FEATURE_LABELS,
                       profiles=profiles)
    g = gl[0]
    assert "proposal" not in g and "show-vstack-config.txt" in g["fix"] and "does not read it yet" in g["fix"]


def test_a_nearly_empty_config_is_one_gap_that_holds_its_cves(tmp_path):
    facts = [_facts("sw-01", "cisco_ios", {"smart_install": "config is nearly empty"},
                    notes=["config is nearly empty: feature conditions not read"])]
    unc = [_unconfirmed("CVE-2018-0171", "sw-01", ["smart_install"], ["show vstack config"])]
    gl = build_gaps(tmp_path, facts, unc)
    assert [g["kind"] for g in gl] == ["output"]
    assert "privilege exec level" in gl[0]["fix"] and gl[0]["cves"] == ["CVE-2018-0171"]


def test_only_the_config_command_covers_a_shorter_check():
    saved = ["show running-config view full", "show ip interface brief", "show"]
    assert coverage.covered("show running-config | include x", saved, "show running-config view full")
    assert coverage.covered("show ip interface", saved, "show running-config view full") is None
    assert coverage.covered("show vpn ssl settings", ["show", "get system status"], "show") == "show"


def test_an_approved_command_not_yet_snapshotted_says_to_run_the_snapshot(tmp_path):
    facts = [_facts("sw-01", "cisco_ios", {"smart_install": "not in the config"})]
    unc = [_unconfirmed("CVE-2018-0171", "sw-01", ["smart_install"], ["show vstack config"])]
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "cisco_ios.yaml").write_text(
        "commands:\n  - cmd: show running-config view full\n  - cmd: show vstack config\n", encoding="utf-8")
    from applicability import load_conditions
    gl = coverage.gaps(facts, [{"name": "sw-01"}], unc, {"fetched": "2999-01-01", "platform_cves": {"cisco_ios": []}, "cisco_psirt": PSIRT_USED},
                       vulnscan.load_platforms(), load_conditions(), None, tmp_path, FEATURE_LABELS,
                       profiles=profiles)
    assert "proposal" not in gl[0] and "run network-snapshot again for sw-01" in gl[0]["fix"]


def test_a_condition_gap_is_not_called_fixed_when_its_cause_moved_upstream():
    cond = {"key": "condition:sw-01:smart_install", "kind": "condition", "devices": ["sw-01"], "what": "w",
            "fix": "f", "cves": ["CVE-2018-0171"], "source": "scan"}
    hist = {"last_run": "2026-11-20T10:00:00",
            "gaps": {cond["key"]: {"status": "open", "first_seen": "2026-11-20T10:00:00", "gap": cond}}}
    gone = {"key": "no_snapshot:sw-01", "kind": "no_snapshot", "devices": ["sw-01"], "what": "w", "fix": "f",
            "cves": [], "source": "scan", "hides_conditions": True}
    assert coverage.compare([gone], hist, ["sw-01"], None, "2026-11-26T10:00:00")["fixed"] == []
    no_cache = {"key": "advisories:cache", "kind": "advisories", "devices": [], "what": "w", "fix": "f", "cves": [],
                "source": "scan"}
    assert coverage.compare([no_cache], hist, ["sw-01"], None, "2026-11-26T10:00:00")["fixed"] == []
    # with everything read and the gap gone, it is fixed
    assert [f["key"] for f in coverage.compare([], hist, ["sw-01"], None, "x")["fixed"]] == [cond["key"]]


# ---------- the profile command: never applied without approval ----------
PROFILE = """# Cisco IOS / IOS-XE
status: lab-tested        # lab v2
commands:
  # "view full" returns the whole config
  - cmd: show running-config view full
  - cmd: show version
    timeout: 120
health_commands:                       # run only with --health
  - cmd: show logging
strip:
  - '^Building configuration'
"""


@pytest.fixture
def profiles(tmp_path, monkeypatch):
    d = tmp_path / "platforms"
    d.mkdir()
    (d / "cisco_ios.yaml").write_text(PROFILE, encoding="utf-8")
    monkeypatch.setattr(coverage, "PROFILES", d)
    return d


def profile_cmd(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "profile", *argv])
    code = vulnscan.main()
    return code, json.loads(capsys.readouterr().out)


def test_without_write_the_profile_command_only_shows_the_change(profiles, monkeypatch, capsys):
    before = (profiles / "cisco_ios.yaml").read_bytes()
    code, out = profile_cmd(monkeypatch, capsys, "--platform", "cisco_ios", "--add-command", "show vstack config")
    assert not code and out["written"] is False and "show vstack config" in out["change"]
    assert (profiles / "cisco_ios.yaml").read_bytes() == before


def test_with_write_only_that_command_is_added_and_comments_stay(profiles, monkeypatch, capsys):
    before = yaml.safe_load((profiles / "cisco_ios.yaml").read_text(encoding="utf-8"))
    code, out = profile_cmd(monkeypatch, capsys, "--platform", "cisco_ios", "--add-command", "show vstack config",
                            "--write")
    assert not code and out["written"] is True
    text = (profiles / "cisco_ios.yaml").read_text(encoding="utf-8")
    after = yaml.safe_load(text)
    assert after == {**before, "commands": before["commands"] + [{"cmd": "show vstack config"}]}
    assert "# lab v2" in text and '# "view full"' in text and "# run only with --health" in text
    # asked again: already there, nothing changes
    code, out = profile_cmd(monkeypatch, capsys, "--platform", "cisco_ios", "--add-command", "show vstack config",
                            "--write")
    assert out["already"] is True and out["written"] is False
    assert (profiles / "cisco_ios.yaml").read_text(encoding="utf-8") == text


@pytest.mark.parametrize("argv", [
    ["--platform", "cisco_ios", "--add-command", "configure terminal"],          # not read-only
    ["--platform", "cisco_ios", "--add-command", "show clock; reload"],          # two commands
    ["--platform", "../cisco_ios", "--add-command", "show clock"],               # not a profile name
    ["--platform", "nope_os", "--add-command", "show clock"],                    # no such profile
    ["--platform", "cisco_ios"],                                                 # nothing to add
])
def test_the_profile_command_refuses_what_it_cannot_do_and_writes_nothing(profiles, monkeypatch, argv):
    before = (profiles / "cisco_ios.yaml").read_bytes()
    monkeypatch.setattr(sys, "argv", ["vulnscan.py", "profile", *argv, "--write"])
    with pytest.raises(SystemExit) as e:
        vulnscan.main()
    assert e.value.code not in (0, None)
    assert (profiles / "cisco_ios.yaml").read_bytes() == before


def test_the_scan_never_changes_a_snapshot_profile(tmp_path):
    files = sorted(coverage.PROFILES.glob("*.yaml"))
    before = {f.name: f.read_bytes() for f in files}
    run(tmp_path, repo_with(tmp_path, snap_report(FAILURES)))
    assert {f.name: f.read_bytes() for f in files} == before
