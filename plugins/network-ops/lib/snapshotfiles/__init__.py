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
# Author:       G Talks Tech
# Notes:        See lib/README.md. Paths only, and one reader; network-snapshot does the writing.
# ============================================================
import json
import re
from pathlib import Path

# Committed output of the FMC collector: one FMC's FTD device records, without the read time, so a
# quiet FMC gives an empty diff (<repo>/<site>/<fmc name>/fmc-device-records.json).
FMC_RECORDS = "fmc-device-records.json"
# Collector state, outside git (<repo>/.snapshot/api/<site>/<name>/<file>)
API_STATE = Path(".snapshot") / "api"
FMC_STATUS = "fmc-status.json"                  # the last FMC read: when, and its error
FORTIGATE_IPS_LOG = "fortigate-ips-log.json"    # the IPS log rows kept, the read cursor, the last error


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


def read_json(path):
    """A collector file as a dict, or None when it is missing or unreadable."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None
