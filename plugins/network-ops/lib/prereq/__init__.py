# ============================================================
# Package:      prereq
# Purpose:      What each network-ops skill needs before it can run, and the message it stops with
#               when something is missing: one JSON line on stderr, exit code 3. The one place that
#               says who needs what, so the skills can't disagree.
# Usage:        import pluginlib, prereq
#               prereq.require_packages("network-diagram")      # before the script's `import yaml`
#               inv = prereq.read_inventory("network-snapshot", repo / "inventory.yaml")
#               prereq.stop("network-snapshot", "no_password", names=["svc-ro"])
#               prereq.has_snapshot(repo)       # has network-snapshot saved anything here?
#               gap, text = prereq.why_stopped(stderr)          # another skill's script stopped
# Codes:        missing_packages, no_snapshot_repo, no_inventory, no_password: the message names
#               /network-ops:network-setup, which fixes them. no_snapshot: setup is done but nothing
#               is collected yet; the message names network-snapshot.
# Author:       G Talks Tech
# Notes:        See lib/README.md. Standard library only at import: it runs before the packages are
#               known to be there. Never prompts, so a scheduled run gets the same message.
# ============================================================
import importlib.metadata
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

EXIT_CODE = 3                       # exit status when a prerequisite is missing (argparse uses 2)
SETUP = "/network-ops:network-setup"
# The one list of versions; which skill needs which package is in SKILLS.
REQUIREMENTS = Path(__file__).resolve().parents[2] / "skills" / "network-snapshot" / "requirements.txt"
IMPORT_NAME = {"pyyaml": "yaml"}    # where the import name is not the package name
SSH = ("netmiko", "keyring", "pyyaml")

# packages: what the skill's script imports. needs: what it can stop for ("password" is error
# code no_password, and so on). An optional package or prerequisite is not listed.
SKILLS = {
    # its check.py runs without them, to say which are missing
    "network-setup": {"packages": SSH, "needs": ("snapshot_repo", "inventory", "password")},
    "network-snapshot": {"packages": SSH, "needs": ("snapshot_repo", "inventory", "password")},
    "network-health-check": {"packages": SSH, "needs": ("snapshot_repo", "inventory", "password")},
    "network-push": {"packages": SSH, "needs": ("snapshot_repo", "inventory", "password")},
    # the inventory only to set a tag: a diagram can be drawn without one
    "network-diagram": {"packages": ("pyyaml",), "needs": ("snapshot_repo", "inventory", "snapshot")},
    "network-vuln-scan": {"packages": ("pyyaml",), "needs": ("snapshot_repo", "inventory", "snapshot")},
    "network-pqc-readiness": {"packages": ("pyyaml",), "needs": ("snapshot_repo", "inventory", "snapshot")},
}


def _numbers(version):
    return tuple(int(n) for n in re.findall(r"\d+", version)[:3])


def _installed(module):
    try:
        return importlib.util.find_spec(module) is not None
    except ValueError:      # already loaded, with no __spec__: it is there
        return True


def missing_packages(names=None):
    """The lines of requirements.txt this Python does not satisfy; names: only these packages."""
    out = []
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        m = re.match(r"([A-Za-z0-9_.-]+)\s*(?:>=\s*([\d.]+))?", line.strip())
        if not m or (names is not None and m.group(1).lower() not in names):
            continue
        name, least = m.groups()
        found = _installed(IMPORT_NAME.get(name.lower(), name))
        try:
            old = found and least and _numbers(importlib.metadata.version(name)) < _numbers(least)
        except importlib.metadata.PackageNotFoundError:
            old = False  # importable, but installed some other way: its version is unknown
        if not found or old:
            out.append(line.strip())
    return out


def message(code, skill=None, **detail):
    """What the user is told, in plain words: what is missing and what fixes it."""
    who = skill or "This skill"
    if code == "no_snapshot":
        return f"{who} has no snapshot to read yet. Take one with network-snapshot, then run this again."
    if code == "missing_packages":
        what, then = "Python packages this Python does not have: " + ", ".join(detail["packages"]), "install them"
    elif code == "no_snapshot_repo":
        what, then = "a snapshot repo, the folder your network's snapshots are kept in", "help you choose one"
    elif code == "no_inventory":
        why = f"{detail['inventory']} " + ("lists none" if detail.get("found") else "does not exist")
        what, then = f"an inventory, the list of your devices, and {why}", "help you build it"
    elif code == "no_password" and skill == "network-push":
        what = f"the password of your change account, '{detail['names'][0]}', and none is stored"
        then = "walk you through storing it"
    elif code == "no_password":
        what, then = "a read-only login for your devices", "walk you through it"
    else:
        raise ValueError(f"unknown prerequisite code {code!r}")
    return f"{who} needs {what}. Run {SETUP} and it will {then}."


def stop(skill, code, **detail):
    """Print the error as one JSON line on stderr and exit with EXIT_CODE. skill may be None."""
    if skill and code != "missing_packages" and code[len("no_"):] not in SKILLS[skill]["needs"]:
        raise ValueError(f"{skill} does not need {code[len('no_'):]!r} (prereq.SKILLS)")
    relay({"error": code, "message": message(code, skill, **detail), "skill": skill, **detail})


def relay(error):
    """Stop with an error that is already built, such as the one another skill's script stopped with."""
    print(json.dumps(error), file=sys.stderr)
    sys.exit(EXIT_CODE)


def require_packages(skill):
    """Stop unless every package the skill imports is there."""
    missing = missing_packages(SKILLS[skill]["packages"])
    if missing:
        stop(skill, "missing_packages", packages=missing, python=sys.executable)


def read_inventory(skill, path):
    """The parsed inventory. Stops when there is no file, or it names no device and no FMC."""
    import yaml
    path = Path(path)
    if not path.is_file():
        stop(skill, "no_inventory", inventory=str(path), found=False)
    inv = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(inv, dict) or not (inv.get("devices") or inv.get("fmc")):
        stop(skill, "no_inventory", inventory=str(path), found=True)
    return inv


def has_snapshot(repo):
    """True when a device folder (<repo>/<site>/<device>/) holds anything network-snapshot commits."""
    for folder, subs, files in os.walk(repo):
        subs[:] = [s for s in subs if not s.startswith(".")]
        if len(Path(folder).relative_to(repo).parts) >= 2 and \
                any(f.endswith(".txt") or f == "fmc-device-records.json" for f in files):
            return True
    return False


def why_stopped(stderr):
    """(error, text) from what another skill's script printed on stderr before it stopped: the
    error as a dict when it is one of these, else None, and the reason in words ("" for none)."""
    last = (stderr.strip().splitlines() or [""])[-1]
    try:
        error = json.loads(last)
    except ValueError:
        error = None
    if isinstance(error, dict) and error.get("error") and error.get("message"):
        return error, str(error["message"])
    return None, last
