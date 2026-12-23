# ============================================================
# Package:      snapshotfiles
# Purpose:      Where network-snapshot saves what it collects, so any skill that reads a snapshot
#               finds it by the same name: one file per show command, named from the command, and
#               the files its read-only API collectors write (FMC device records, the FortiGate IPS
#               log). network-snapshot writes them; network-vuln-scan reads them.
# Usage:        from snapshotfiles import slug
#               slug("show running-config")    # "show-running-config.txt"
#               snapshotfiles.fmc_records_path(repo, site, fmc_name)       # committed to git
#               snapshotfiles.api_state_path(repo, site, name, snapshotfiles.FORTIGATE_IPS_LOG)
#               snapshotfiles.read_json(path)                              # dict, or None
#               check_command("show snmp user")   # the command, or ValueError when it is not a plain read
# Author:       G Talks Tech
# Notes:        See lib/README.md. Paths, one reader and the read-only command rule; network-snapshot
#               does the writing.
#               check_command is network-snapshot's read-only rule for every command it sends; a
#               skill that asks network-snapshot to run a command checks it with the same rule first.
# ============================================================
import json
import re
from pathlib import Path

# Committed output of the FMC collector: one FMC's FTD device records, without the read time, so a
# quiet FMC gives an empty diff (<repo>/<site>/<fmc name>/fmc-device-records.json).
FMC_RECORDS = "fmc-device-records.json"
STATE = Path(".snapshot") / "state"             # device state, outside git
# Collector state, outside git (<repo>/.snapshot/api/<site>/<name>/<file>)
API_STATE = Path(".snapshot") / "api"
FMC_STATUS = "fmc-status.json"                  # the last FMC read: when, and its error
FORTIGATE_IPS_LOG = "fortigate-ips-log.json"    # the IPS log rows kept, the read cursor, the last error

READ_VERBS = ("show", "get", "display")
# output pipes and redirects that write a file or chain a second command: never allowed
WRITING_PIPES = re.compile(r"\|\s*(redirect|append|tee|copy|save)\b|[;>]", re.I)  # NX-OS: > >> ;


def check_command(cmd):
    """The command, if it is a plain read: one line, starting with a read verb, with no pipe
    that writes to the device. Raises ValueError otherwise."""
    words = str(cmd or "").split()
    if (not words or words[0].lower() not in READ_VERBS or re.search(r"[\r\n\x00-\x08\x0b-\x1f]", cmd)
            or WRITING_PIPES.search(cmd)):
        raise ValueError(f"refused, not a read-only command: {cmd!r}")
    return cmd


def slug(cmd):
    """The file a command's output is saved to: lower case, every run of other characters as
    one '-', trimmed, plus '.txt'."""
    return re.sub(r"[^a-z0-9]+", "-", cmd.lower()).strip("-") + ".txt"


def fmc_records_path(repo, site, name):
    """The committed FTD device records of one FMC."""
    return Path(repo).expanduser() / (site or "unassigned") / name / FMC_RECORDS


def api_state_path(repo, site, name, file):
    """One API collector's state file for one FMC or FortiGate (not committed)."""
    return Path(repo).expanduser() / API_STATE / (site or "unassigned") / name / file


def state_dir(repo, site, name):
    """This run's device state of one device (not committed). '_taken.txt' holds when the snapshot saved
    it, '_taken-<file>' when an asked command saved that one file later."""
    return Path(repo).expanduser() / STATE / (site or "unassigned") / name


def saved_path(folder, file):
    """One saved file of a device folder (<repo>/<site>/<name>): the committed one, else the one kept as
    device state. The path may not exist."""
    own = Path(folder) / file
    state = state_dir(own.parents[2], own.parents[1].name, own.parent.name) / file
    return state if not own.is_file() and state.is_file() else own


def read_json(path):
    """A collector file as a dict, or None when it is missing or unreadable."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None
