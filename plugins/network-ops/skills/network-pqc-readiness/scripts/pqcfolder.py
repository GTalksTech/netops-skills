# ============================================================
# Script:       pqcfolder.py
# Purpose:      Where a network's readiness data lives (the findings file and the reports): this
#               skill's own folder beside the snapshot repo and outside git. The first run suggests
#               it and asks; the answer is kept in the inventory ('pqc_readiness: folder').
# Author:       G Talks Tech
# Notes:        ~/network-snapshots gives ~/network-pqc-readiness, any other <name> gives
#               <name>-pqc-readiness (one folder per network). Separate from the vulnerability
#               scan's folder and its setting. The checks and the inventory edit: lib/datafolder.
# ============================================================
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import datafolder
from datafolder import FolderError  # noqa: F401

BLOCK, KEY = "pqc_readiness", "folder"
ANSWER = "--folder"
FINDINGS, FIRST_PASS, REPORTS = "findings.json", "first-pass.json", "reports"


def default(repo):
    repo = Path(repo)
    name = repo.name.replace("snapshots", "pqc-readiness") if "snapshots" in repo.name else f"{repo.name}-pqc-readiness"
    return repo.parent / name


def question(folder):
    return {"status": "question",
            "question": f"This audit keeps its findings and reports in {folder}, next to the snapshot repo and "
                        "outside git. Keep it there, or choose another folder?",
            "answers": {"keep": f'{ANSWER} "{folder}"', "another folder": f'{ANSWER} "<the folder the user names>"'},
            "how": "ask the user this question word for word, then run the same command again with the flag of their "
                   f"answer added. The choice is saved in the inventory ({BLOCK}: {KEY}) for every later run."}


def settle(repo, inventory, answer):
    """This run's folder: ({path, chosen_by, notes}, None), or (None, the first-run question) when
    nobody has chosen one yet. Raises FolderError for a folder that cannot be used."""
    notes = []
    if answer:
        folder, how = Path(answer).expanduser().absolute(), "chosen by the user"
    elif datafolder.configured(inventory, BLOCK, KEY) is not None:
        folder, how = datafolder.configured(inventory, BLOCK, KEY), f"inventory ({BLOCK}: {KEY})"
    else:
        return None, question(default(repo))
    notes += datafolder.check(folder, repo, "readiness", default(repo))
    if folder.exists() and not folder.is_dir():
        raise FolderError(f"the readiness folder {folder} is a file, not a folder")
    if answer:
        written, note = datafolder.save(Path(repo) / "inventory.yaml", BLOCK, KEY, folder)
        if not written:
            notes.append(f"the folder choice was not saved: {note}. Until then, add {ANSWER} \"{folder}\" to every run")
    return {"path": folder, "chosen_by": how, "notes": notes}, None
