"""Shared snapshot file naming: the file network-snapshot saves a command's output to."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import snapshotfiles  # noqa: E402


@pytest.mark.parametrize("cmd,file", [
    ("show running-config", "show-running-config.txt"),
    ("show version", "show-version.txt"),
    ("show configuration | display set", "show-configuration-display-set.txt"),
    ("  Show IP Interface Brief  ", "show-ip-interface-brief.txt"),
    ("get system status", "get-system-status.txt"),
])
def test_slug_is_the_saved_file_name(cmd, file):
    assert snapshotfiles.slug(cmd) == file


def test_both_skills_use_the_one_slug():
    """network-snapshot writes the files, and network-vuln-scan and network-diagram (lib/topology)
    find them by the same name: one function in lib, not a copy in each skill (ADR 0001)."""
    import importlib.util
    skills = Path(__file__).resolve().parents[2] / "skills"
    for script in (skills / "network-snapshot" / "scripts" / "snapshot.py",
                   skills / "network-vuln-scan" / "scripts" / "coverage.py"):
        sys.path.insert(0, str(script.parent))
        try:
            spec = importlib.util.spec_from_file_location(f"_slug_check_{script.stem}", script)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            sys.path.remove(str(script.parent))
        assert mod.slug is snapshotfiles.slug, script
    import topology
    assert topology.snapshotfiles is snapshotfiles


def test_api_collector_files(tmp_path):
    """network-snapshot's API collectors write here and network-vuln-scan reads here (issue #67):
    the FMC device records committed beside the devices, collector state outside git."""
    assert snapshotfiles.fmc_records_path(tmp_path, "hq", "hq-fmc") == tmp_path / "hq" / "hq-fmc" / "fmc-device-records.json"
    assert snapshotfiles.fmc_records_path(tmp_path, None, "x").parent.parent.name == "unassigned"
    log = snapshotfiles.api_state_path(tmp_path, "hq", "fw-01", snapshotfiles.FORTIGATE_IPS_LOG)
    assert log == tmp_path / ".snapshot" / "api" / "hq" / "fw-01" / "fortigate-ips-log.json"
    assert snapshotfiles.read_json(log) is None
    log.parent.mkdir(parents=True)
    log.write_text("[1]", encoding="utf-8")
    assert snapshotfiles.read_json(log) is None         # not a mapping
    log.write_text('{"rows": []}', encoding="utf-8")
    assert snapshotfiles.read_json(log) == {"rows": []}


@pytest.mark.parametrize("cmd", ["show snmp user", "get system status", "display version",
                                 "show running-config | include snmp", "show configuration | display set"])
def test_a_plain_read_passes_the_read_only_rule(cmd):
    assert snapshotfiles.check_command(cmd) == cmd


@pytest.mark.parametrize("cmd", ["copy running-config tftp:", "show run | redirect flash:x", "show run | tee x",
                                 "show run | append x", "show clock; reload", "show ip route > x",
                                 "show version\nreload", "", "sh run"])
def test_anything_else_is_refused_by_the_read_only_rule(cmd):
    with pytest.raises(ValueError):
        snapshotfiles.check_command(cmd)


def test_a_file_of_a_refused_command_is_not_current_until_it_runs_again(tmp_path):
    import json
    folder = tmp_path / "hq" / "fw-01"
    folder.mkdir(parents=True)
    file = folder / "show-version.txt"
    assert not snapshotfiles.is_current(file)
    file.write_text("old\n", encoding="utf-8")
    assert snapshotfiles.is_current(file)               # no report: nothing says otherwise
    state = tmp_path / ".snapshot"
    state.mkdir()

    def report(name, **doc):
        (state / name).write_text(json.dumps(doc), encoding="utf-8")
    report("last-report.json", taken="2026-12-23 08:00", unsupported_commands={"fw-01": ["show version"]})
    assert not snapshotfiles.is_current(file)
    asked = {"fw-01": [{"command": "show version", "file": "show-version.txt"}]}
    report("last-asked-report.json", taken="2026-12-23T07:00:00", saved=asked)
    assert not snapshotfiles.is_current(file)           # it ran before the refusal
    report("last-asked-report.json", taken="2026-12-23T09:00:00", saved=asked)
    assert snapshotfiles.is_current(file)
