# ============================================================
# Package:      askedcommands
# Purpose:      Ask network-snapshot to run a few read-only commands the snapshot has no output of,
#               for a skill whose user said yes to them: which command would run, and the run itself.
# Usage:        askedcommands.runnable("sh ip ssh | include KEX")     # "show ip ssh", or ValueError
#               got = askedcommands.run(script, repo, asked_file)      # snapshot.py --run-commands
# Author:       G Talks Tech
# Notes:        Never connects to a device itself. network-snapshot does, and it checks every
#               command again. Asking the user first is the skill's job. asked_file is a JSON file
#               with {"devices": [{"device": name, "commands": ["show ..."]}]}.
# ============================================================
import json
import re
import subprocess
import sys

import prereq
from snapshotfiles import check_command

TIMEOUT = 15 * 60


def runnable(command):
    """The command network-snapshot would run for one command a skill needs: the command without its
    output filter (the filter is applied to the saved file), its first word spelled out ('sh' is
    'show'), spaces squeezed. Saved under the file the skill reads it from (snapshotfiles.slug).
    Raises ValueError when the command is not a plain read: not show, get or display, a pipe that
    writes, a second line, or a template."""
    raw = str(command or "")
    words = raw.split()
    if words and len(words[0]) >= 2 and "show".startswith(words[0].lower()):
        raw = raw.replace(words[0], "show", 1)
    check_command(raw)                  # the whole command, its filter too
    base = " ".join(raw.partition("|")[0].split())
    check_command(base)
    if re.search(r"[{}`$]", base):
        raise ValueError(f"refused, not a plain command: {command!r}")
    return base


def run(script, repo, asked_file, timeout=TIMEOUT):
    """Run network-snapshot's runner on the asked commands, with no terminal to prompt on. Returns
    {ok, command, error, report}: report is the runner's JSON (saved, refused, rejected, failures,
    commit)."""
    argv = [sys.executable, str(script), "--repo", str(repo), "--run-commands", str(asked_file)]
    res = {"ok": False, "command": " ".join(["snapshot.py"] + argv[2:]), "error": None, "report": None}
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        res["error"] = f"network-snapshot did not finish in {timeout // 60} minutes and was stopped"
        return res
    except OSError as e:
        res["error"] = f"could not start network-snapshot: {type(e).__name__}: {e}"
        return res
    if p.returncode:
        text = prereq.why_stopped(p.stderr)[1] or f"exit code {p.returncode}"
        res["error"] = f"network-snapshot stopped: {text[:300]}"
        return res
    try:
        res["report"] = json.loads(p.stdout)
    except ValueError:
        res["error"] = "network-snapshot printed no report"
        return res
    res["ok"] = True
    return res
