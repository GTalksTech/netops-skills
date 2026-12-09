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
#               the run says what to add by hand.
# ============================================================
import json
import os
import re
from pathlib import Path

import yaml

SETTING = "scan_folder"                     # under 'vuln_scan:' in the inventory
DATA = ("advisories", "calls", "reports", "history")    # what a scan keeps in the folder
ANSWER = "--scan-folder"


class FolderError(Exception):
    """A scan folder that cannot be used, with the reason in words."""


def default(repo):
    """The scan folder beside the snapshot repo: network-snapshots -> network-security, else
    <name>-security."""
    repo = Path(repo).expanduser().absolute()
    name = repo.name.replace("snapshots", "security") if "snapshots" in repo.name else f"{repo.name}-security"
    return repo.parent / name


def configured(inventory):
    """The scan folder the inventory names (vuln_scan: scan_folder), or None. Raises FolderError
    for a value that is not an absolute path."""
    v = ((inventory or {}).get("vuln_scan") or {}).get(SETTING)
    if v is None:
        return None
    p = Path(str(v)).expanduser() if isinstance(v, str) and v.strip() else None
    if p is None or not p.is_absolute():
        raise FolderError(f"inventory vuln_scan: {SETTING} must be an absolute folder path, not {v!r}")
    return p


def has_data(folder):
    """Whether a scan already keeps data in this folder."""
    return any((Path(folder) / d).exists() for d in DATA)


def _git_root(folder):
    """The git work tree that holds this folder (it, or the nearest folder above it with .git), or None."""
    p = Path(folder).absolute()
    for q in (p, *p.parents):
        if (q / ".git").exists():
            return q
    return None


def check(folder, repo):
    """Notes on a scan folder (a list of strings). Raises FolderError when it is inside the snapshot
    repo, which network-snapshot commits."""
    folder, repo = Path(folder).expanduser().absolute(), Path(repo).expanduser().absolute()
    if folder == repo or repo in folder.parents:
        raise FolderError(f"the scan folder {folder} is inside the snapshot repo {repo}, which network-snapshot "
                          "commits to git: scan data names real weaknesses and stays outside git. Choose a folder "
                          f"outside it, for example {default(repo)}")
    root = _git_root(folder)
    if root is not None:
        return [f"the scan folder {folder} is inside the git repo {root}: keep it out of that repo's commits "
                "(scan data names real weaknesses), or move it"]
    return []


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
    inventory, value = Path(inventory), str(Path(folder).expanduser().absolute())
    hand = f"add '{SETTING}: {json.dumps(value)}' under 'vuln_scan:' in {inventory} by hand"
    try:
        with open(inventory, encoding="utf-8", newline="") as f:      # keep CRLF line endings as they are
            text = f.read()
        before = yaml.safe_load(text) or {}
    except (OSError, yaml.YAMLError) as e:
        return False, f"the inventory could not be read ({type(e).__name__}): {hand}"
    block = before.get("vuln_scan") if isinstance(before, dict) else None
    if not isinstance(before, dict) or (block is not None and not isinstance(block, dict)):
        return False, f"the inventory's vuln_scan is not a mapping: {hand}"
    if (block or {}).get(SETTING) == value:
        return True, None
    want = {**before, "vuln_scan": {**(block or {}), SETTING: value}}
    new = _set(text, value, "vuln_scan" in before)
    if new is None or (yaml.safe_load(new) or {}) != want:
        return False, f"the inventory could not be edited safely: {hand}"
    tmp = inventory.with_name(inventory.name + ".writing")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(new)
    os.replace(tmp, inventory)
    return True, None


def _set(text, value, has_block):
    """The inventory text with vuln_scan: scan_folder set, or None when its layout is not one this
    edit knows (a flow mapping, say)."""
    nl = "\r\n" if "\r\n" in text else "\n"
    line = f"{SETTING}: {json.dumps(value)}"
    if not has_block:
        return text + ("" if not text or text.endswith("\n") else nl) + f"vuln_scan:{nl}  {line}{nl}"
    lines = text.splitlines(keepends=True)
    for i, ln in enumerate(lines):
        if not re.match(r"^vuln_scan:\s*(#.*)?$", ln.rstrip("\r\n")):
            continue
        body = []
        for j in range(i + 1, len(lines)):
            s = lines[j]
            if s.strip() and not s.lstrip().startswith("#"):
                if not s[0].isspace():
                    break
                body.append(j)
        indent = re.match(r"^(\s*)", lines[body[0]]).group(1) if body else "  "
        for j in body:
            if re.match(rf"^{indent}{SETTING}:", lines[j]):
                lines[j] = indent + line + (nl if lines[j].endswith("\n") else "")
                return "".join(lines)
        if not ln.endswith("\n"):
            lines[i] = ln + nl
        lines.insert(i + 1, indent + line + nl)
        return "".join(lines)
    return None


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
