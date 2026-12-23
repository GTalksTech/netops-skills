# ============================================================
# Script:       freshness.py
# Purpose:      How old the saved snapshot of each scanned device is, against the network's limit
#               (inventory 'vuln_scan: snapshot_max_age_hours', default 24), and the exact question
#               the model asks when it is older (issue #26). Also runs network-snapshot's own script
#               when the answer is yes, or in unattended mode, with no terminal attached, so a run
#               can never wait on a prompt.
# Author:       G Talks Tech
# Notes:        A device's snapshot time is the newer of: network-snapshot's last run report
#               (<repo>/.snapshot/last-report.json, 'taken', for the devices in 'devices_ok') and the
#               last commit that changed its folder in the snapshot repo. network-snapshot commits
#               only what changed, so an unchanged device snapshotted by an earlier run than the
#               last one can look older than it is: the scan then asks once too often, never too
#               rarely. File times are not used: a git clone or copy resets them.
# ============================================================
import datetime as dt
import subprocess
import sys
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import prereq

DEFAULT_MAX_AGE_HOURS = 24
SETTING = "snapshot_max_age_hours"          # under 'vuln_scan:' in the inventory
SNAPSHOT_TIMEOUT = 3600                     # seconds network-snapshot may take before it is stopped
ANSWERS = {"yes": "--refresh-snapshot", "no": "--keep-snapshot"}


def max_age_hours(inventory):
    """The network's snapshot age limit in hours, and where it came from. Raises ValueError for a
    setting that is not a positive number."""
    v = ((inventory or {}).get("vuln_scan") or {}).get(SETTING)
    if v is None:
        return DEFAULT_MAX_AGE_HOURS, "default"
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
        raise ValueError(f"inventory vuln_scan: {SETTING} must be a number of hours above 0, not {v!r}")
    return v, "inventory"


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
        out = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%cI", "--", folder],
                             capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return _parse(out.stdout) if not out.returncode and out.stdout.strip() else None


def taken_times(repo, devices, snap=None):
    """{device name: when its saved output was taken (local time) or None}. snap: network-snapshot's
    last run report (coverage.load_snapshot_report)."""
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


def _span(hours):
    hours = int(hours)
    if hours < 48:
        return f"{hours} hour{'s' if hours != 1 else ''}"
    return f"{hours // 24} days"


def limit_text(hours):
    """The limit in words: '1 day', '2 days', '6 hours'."""
    if hours % 24 == 0:
        n = int(hours // 24)
        return f"{n} day{'s' if n != 1 else ''}"
    return f"{hours:g} hours"


def age_text(res):
    """'3 days old (taken 2026-11-23 09:00)', or that no time is recorded."""
    if not res.get("oldest") or res.get("age_hours") is None:
        return "no snapshot time recorded"
    return f"{_span(res['age_hours'])} old (taken {res['oldest'].replace('T', ' ')})"


def _names(names, total):
    if len(names) == total:
        return None
    if len(names) <= 3:
        return ", ".join(names[:-1]) + (" and " if len(names) > 1 else "") + names[-1]
    return f"{', '.join(names[:2])} and {len(names) - 2} other devices"


def check(repo, devices, limit_hours, snap=None, now=None, limit_source="default"):
    """The snapshot's freshness for these devices: {max_age_hours, limit_source, oldest, age_hours,
    stale: [names], unknown: [names], is_stale, question (None when fresh)}."""
    now = now or dt.datetime.now()
    times = taken_times(repo, devices, snap)
    unknown = [n for n, t in times.items() if t is None]
    ages = {n: (now - t).total_seconds() / 3600 for n, t in times.items() if t}
    stale = [n for n, a in ages.items() if a > limit_hours]
    oldest = min((times[n] for n in stale), default=None) or min((t for t in times.values() if t), default=None)
    res = {"max_age_hours": limit_hours, "limit_source": limit_source,
           "oldest": oldest.isoformat(timespec="minutes") if oldest else None,
           "age_hours": round((now - oldest).total_seconds() / 3600, 1) if oldest else None,
           "stale": stale, "unknown": unknown, "is_stale": bool(stale or unknown), "question": None}
    if res["is_stale"]:
        res["question"] = question(res, len(devices))
    return res


def question(res, total):
    """The exact question for the model to ask, word for word."""
    parts = []
    if res["stale"]:
        who = _names(res["stale"], total)
        parts.append(f"The saved snapshot{f' of {who}' if who else ''} is {_span(res['age_hours'])} old (taken "
                     f"{res['oldest'].replace('T', ' ')}), older than this network's limit of "
                     f"{limit_text(res['max_age_hours'])}.")
    if res["unknown"]:
        who = _names(res["unknown"], total)
        parts.append(f"No snapshot time is recorded for {who or 'any device'}"
                     f"{'' if res['stale'] else ', so its age is unknown'}.")
    return " ".join(parts) + " Take a fresh snapshot now (read-only, network-snapshot) before the scan?"


def run_snapshot(script, repo, site=None, device=None, timeout=SNAPSHOT_TIMEOUT):
    """Run network-snapshot's script for the same scope, read-only, with no terminal to prompt on.
    Returns {ok, command, error, stopped}; stopped: the error it stopped with when something it needs
    is missing (lib/prereq). Its own report lands in <repo>/.snapshot/last-report.json."""
    argv = [sys.executable, str(script), "--repo", str(repo)]
    if site:
        argv += ["--site", site]
    if device:
        argv += ["--device", device]
    res = {"ok": False, "command": " ".join(["snapshot.py"] + argv[2:]), "error": None, "stopped": None}
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        res["error"] = f"network-snapshot did not finish in {timeout // 60} minutes and was stopped"
        return res
    except OSError as e:
        res["error"] = f"could not start network-snapshot: {type(e).__name__}: {e}"
        return res
    if p.returncode:
        res["stopped"], text = prereq.why_stopped(p.stderr)
        res["error"] = f"network-snapshot stopped: {(text or f'exit code {p.returncode}')[:300]}"
    else:
        res["ok"] = True
    return res
