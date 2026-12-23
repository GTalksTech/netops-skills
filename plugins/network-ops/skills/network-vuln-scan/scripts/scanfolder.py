# ============================================================
# Script:       scanfolder.py
# Purpose:      Where a network's scan data lives (issue #65, spec #16 "User data"): the fetched
#               advisories, the model's saved calls, the reports and the run history, in one scan
#               folder next to the snapshot repo and outside git. The first interactive run says
#               where and lets the user choose; the choice is kept in the network's inventory
#               ('vuln_scan: scan_folder'), so every later run, scheduled ones too, finds it.
# Author:       G Talks Tech
# Notes:        The default sits beside the snapshot repo: ~/network-snapshots gives
#               ~/network-security, any other <name> gives <name>-security (one folder per network).
#               A folder inside the snapshot repo is refused: network-snapshot commits that repo,
#               and the reports name real weaknesses. Inside another git work tree it is used, with a
#               note to keep it out of that repo. The inventory is edited as text, so its comments
#               and layout stay, and read back: if anything else would change, nothing is written and
#               the run says what to add by hand (lib/datafolder does both).
# ============================================================
from pathlib import Path

import yaml

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import datafolder
from datafolder import FolderError  # noqa: F401  (callers catch it as scanfolder.FolderError)

BLOCK = "vuln_scan"                         # the inventory block this skill's settings sit in
SETTING = "scan_folder"                     # under 'vuln_scan:' in the inventory
DATA = ("advisories", "calls", "reports", "history")    # what a scan keeps in the folder
ANSWER = "--scan-folder"


def default(repo):
    """The scan folder beside the snapshot repo: network-snapshots -> network-security, else
    <name>-security."""
    repo = Path(repo).expanduser().absolute()
    name = repo.name.replace("snapshots", "security") if "snapshots" in repo.name else f"{repo.name}-security"
    return repo.parent / name


def configured(inventory):
    """The scan folder the inventory names (vuln_scan: scan_folder), or None. Raises FolderError
    for a value that is not an absolute path."""
    return datafolder.configured(inventory, BLOCK, SETTING)


def has_data(folder):
    """Whether a scan already keeps data in this folder."""
    return any((Path(folder) / d).exists() for d in DATA)


def check(folder, repo):
    """Notes on a scan folder (a list of strings). Raises FolderError when it is inside the snapshot
    repo, which network-snapshot commits."""
    return datafolder.check(folder, repo, "scan", default(repo))


def question(folder, repo):
    """The first-run question: where the scan data goes, and the flag of each answer."""
    return {"status": "question",
            "question": f"This scan keeps its data (the advisory cache, the model's saved calls, the reports and the "
                        f"run history) in {folder}, next to the snapshot repo and outside git. Keep it there, or "
                        "choose another folder?",
            "answers": {"keep": f'{ANSWER} "{folder}"', "another folder": f'{ANSWER} "<the folder the user names>"'},
            "how": "ask the user this question word for word, then run the same command again with the flag of "
                   "their answer added. The choice is saved in the inventory (vuln_scan: scan_folder) for every "
                   "later run.",
            "scan_folder": str(folder), "repo": str(repo)}


def save(inventory, folder):
    """Keep the chosen folder in the inventory as vuln_scan: scan_folder. Returns (written, note):
    note says what to add by hand when the file could not be edited safely."""
    return datafolder.save(inventory, BLOCK, SETTING, folder)


def settle(args, interactive):
    """Set args.out to this run's scan folder and say where it came from. Returns the first-run
    question when there is one to ask (an interactive run, no folder chosen yet, the default holding
    no scan data), else None. Sets args.scan_folder_info: {path, chosen_by, notes}. Raises
    FolderError for a folder that cannot be used. args.repo may be None only with args.out ('finding
    --out' reads a report and needs no snapshot repo)."""
    repo = Path(args.repo).expanduser() if args.repo else None
    inv_path = repo / "inventory.yaml" if repo else None
    try:
        inventory = (yaml.safe_load(inv_path.read_text(encoding="utf-8")) or {}) if inv_path else {}
    except (OSError, yaml.YAMLError):
        inventory = {}          # the run itself says what is wrong with the inventory
    notes = []
    answer = getattr(args, "scan_folder", None)
    if args.out:
        folder, how = Path(args.out).expanduser(), "--out"
    elif answer:
        folder, how = Path(answer).expanduser().absolute(), "chosen by the user"
    elif configured(inventory) is not None:
        folder, how = configured(inventory), "inventory (vuln_scan: scan_folder)"
    else:
        folder, how = default(repo), "default, next to the snapshot repo"
    if repo is not None:
        notes += check(folder, repo)    # refuses a folder inside the snapshot repo
    if how.startswith("default") and interactive and not has_data(folder):
        return question(folder, repo)
    if answer:
        written, note = save(inv_path, folder)
        if not written:
            notes.append(f"the scan folder choice was not saved: {note}")
    args.out = str(folder)
    args.scan_folder_info = {"path": str(folder.absolute()), "chosen_by": how, "notes": notes}
    return None
