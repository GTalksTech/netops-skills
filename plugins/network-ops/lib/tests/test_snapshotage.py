# Tests for lib/snapshotage: when each device's saved output was taken.
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import snapshotage  # noqa: E402

DEVICES = [{"name": "a", "site": "hq"}, {"name": "b"}, {"name": "c"}]


def test_the_newer_of_the_last_run_and_the_last_commit_wins_and_no_time_is_none(tmp_path):
    (tmp_path / ".snapshot").mkdir()
    (tmp_path / ".snapshot" / "last-report.json").write_text(
        json.dumps({"taken": "2026-12-01 09:00", "devices_ok": ["a"]}), encoding="utf-8")
    (tmp_path / "unassigned" / "b").mkdir(parents=True)
    (tmp_path / "unassigned" / "b" / "x.txt").write_text("x", encoding="utf-8")
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(git + ["add", "unassigned"], check=True)
    subprocess.run(git + ["commit", "-qm", "x"], check=True,
                   env={**os.environ, "GIT_COMMITTER_DATE": "2026-11-20T09:00:00"})
    got = snapshotage.taken_times(tmp_path, DEVICES, snapshotage.last_report(tmp_path))
    assert got == {"a": dt.datetime(2026, 12, 1, 9), "b": dt.datetime(2026, 11, 20, 9), "c": None}


def test_ages_in_words():
    assert [snapshotage.span(h) for h in (1, 47.9, 73)] == ["1 hour", "47 hours", "3 days"]
