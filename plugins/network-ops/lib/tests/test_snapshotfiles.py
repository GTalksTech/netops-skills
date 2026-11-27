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
    """network-snapshot writes the files and network-vuln-scan finds them by the same name: one
    function in lib, not a copy in each skill (ADR 0001)."""
    skills = Path(__file__).resolve().parents[2] / "skills"
    for script in (skills / "network-snapshot" / "scripts" / "snapshot.py",
                   skills / "network-vuln-scan" / "scripts" / "coverage.py"):
        text = script.read_text(encoding="utf-8")
        assert "def slug(" not in text, script
        assert "from snapshotfiles import slug" in text, script
