# ============================================================
# Package:      snapshotage
# Purpose:      When each device's saved output was taken, so a skill can say how old the snapshot
#               it reads is.
# Usage:        times = snapshotage.taken_times(repo, devices, snapshotage.last_report(repo))
#               snapshotage.span(73)      # "3 days"
# Author:       G Talks Tech
# Notes:        A device's snapshot time is the newer of: network-snapshot's last run report
#               (<repo>/.snapshot/last-report.json, 'taken', for the devices in 'devices_ok') and the
#               last commit that changed its folder in the snapshot repo. network-snapshot commits
#               only what changed, so an unchanged device can look older than it is, never newer.
#               A commit of a few asked commands (--run-commands) does not count: the rest of the
#               device's output is as old as it was.
#               File times are not used: a git clone or copy resets them.
# ============================================================
import datetime as dt
import subprocess
from pathlib import Path

import snapshotfiles

ASKED = "^snapshot .* asked commands: "      # network-snapshot's commit message for --run-commands


def last_report(repo):
    """network-snapshot's report of its last run, or None when there is none or it can't be read."""
    return snapshotfiles.read_json(Path(repo) / ".snapshot" / "last-report.json")


def _parse(text):
    """A local naive datetime from network-snapshot's 'taken' or a git ISO date, or None."""
    try:
        t = dt.datetime.fromisoformat(str(text).strip())
    except ValueError:
        return None
    return t.astimezone().replace(tzinfo=None) if t.tzinfo else t


def _git_time(repo, folder):
    """When the snapshot repo last changed this device's folder, or None (no repo, no commit)."""
    if not (Path(repo) / ".git").exists():
        return None
    try:
        out = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%cI", "--invert-grep",
                              f"--grep={ASKED}", "--", folder],
                             capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return _parse(out.stdout) if not out.returncode and out.stdout.strip() else None


def taken_times(repo, devices, snap=None):
    """{device name: when its saved output was taken (local time) or None}. snap: network-snapshot's
    last run report (last_report)."""
    snap = snap or {}
    last = _parse(snap.get("taken")) if snap.get("taken") else None
    ok = set(snap.get("devices_ok") or [])
    out = {}
    for d in devices:
        n = d["name"]
        # the folder network-snapshot writes the device's files to (snapshot.py: site, else 'unassigned')
        times = [t for t in (last if n in ok else None, _git_time(repo, f"{d.get('site', 'unassigned')}/{n}")) if t]
        out[n] = max(times) if times else None
    return out


def span(hours):
    """An age in words: '5 hours', '3 days'."""
    hours = int(hours)
    if hours < 48:
        return f"{hours} hour{'s' if hours != 1 else ''}"
    return f"{hours // 24} days"
