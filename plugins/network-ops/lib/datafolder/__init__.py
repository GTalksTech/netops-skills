# ============================================================
# Package:      datafolder
# Purpose:      The folder a skill keeps one network's data in (reports, caches), beside the snapshot
#               repo and outside git: read from the inventory, refused inside the snapshot repo, and
#               saved in the inventory once the engineer has chosen it.
# Usage:        datafolder.configured(inventory, "vuln_scan", "scan_folder")    # Path or None
#               notes = datafolder.check(folder, repo, "scan", suggestion)       # FolderError if inside repo
#               written, note = datafolder.save(repo / "inventory.yaml", "vuln_scan", "scan_folder", folder)
# Author:       G Talks Tech
# Notes:        The inventory is edited as text, so its comments and layout stay, and read back: if
#               anything else would change, nothing is written and the note says what to add by hand.
#               Each skill owns its block name, its default folder and its first-run question.
# ============================================================
import json
import os
import re
from pathlib import Path

import yaml


class FolderError(Exception):
    """A folder that cannot be used, with the reason in words."""


def configured(inventory, block, key):
    """The folder the inventory names (<block>: <key>), or None. Raises FolderError for a value that
    is not an absolute path."""
    settings = (inventory or {}).get(block) or {}
    if not isinstance(settings, dict):
        raise FolderError(f"inventory {block}: must hold settings, such as '{key}: <folder>', not {settings!r}")
    v = settings.get(key)
    if v is None:
        return None
    p = Path(str(v)).expanduser() if isinstance(v, str) and v.strip() else None
    if p is None or not p.is_absolute():
        raise FolderError(f"inventory {block}: {key} must be an absolute folder path, not {v!r}")
    return p


def _git_root(folder):
    """The git work tree that holds this folder (it, or the nearest folder above it with .git), or None."""
    p = Path(folder).absolute()
    for q in (p, *p.parents):
        if (q / ".git").exists():
            return q
    return None


def check(folder, repo, what, suggestion):
    """Notes on a folder (a list of strings). Raises FolderError when it is inside the snapshot repo,
    which network-snapshot commits. what: the skill's word for it ('scan')."""
    folder = Path(os.path.abspath(Path(folder).expanduser()))
    repo = Path(os.path.abspath(Path(repo).expanduser()))
    if any(r == f or r in f.parents for f, r in ((folder, repo), (folder.resolve(), repo.resolve()))):
        raise FolderError(f"the {what} folder {folder} is inside the snapshot repo {repo}, which network-snapshot "
                          f"commits to git: {what} data names real weaknesses and stays outside git. Choose a folder "
                          f"outside it, for example {suggestion}")
    root = _git_root(folder)
    if root is not None:
        return [f"the {what} folder {folder} is inside the git repo {root}: keep it out of that repo's commits "
                f"({what} data names real weaknesses), or move it"]
    return []


def save(inventory, block, key, folder):
    """Keep the chosen folder in the inventory as <block>: <key>. Returns (written, note): note says
    what to add by hand when the file could not be edited safely."""
    inventory, value = Path(inventory), str(Path(folder).expanduser().absolute())
    hand = f"add '{key}: {json.dumps(value)}' under '{block}:' in {inventory} by hand"
    try:
        with open(inventory, encoding="utf-8", newline="") as f:      # keep CRLF line endings as they are
            text = f.read()
        before = yaml.safe_load(text) or {}
    except (OSError, yaml.YAMLError) as e:
        return False, f"the inventory could not be read ({type(e).__name__}): {hand}"
    old = before.get(block) if isinstance(before, dict) else None
    if not isinstance(before, dict) or (old is not None and not isinstance(old, dict)):
        return False, f"the inventory's {block} is not a mapping: {hand}"
    if (old or {}).get(key) == value:
        return True, None
    want = {**before, block: {**(old or {}), key: value}}
    new = _set(text, block, key, value, block in before)
    try:
        same = new is not None and (yaml.safe_load(new) or {}) == want
    except yaml.YAMLError:
        same = False
    if not same:
        return False, f"the inventory could not be edited safely: {hand}"
    tmp = inventory.with_name(inventory.name + ".writing")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(new)
    os.replace(tmp, inventory)
    return True, None


def _set(text, block, key, value, has_block):
    """The inventory text with <block>: <key> set, or None when its layout is not one this edit
    knows (a flow mapping, say)."""
    nl = "\r\n" if "\r\n" in text else "\n"
    line = f"{key}: {json.dumps(value)}"
    if not has_block:
        return text + ("" if not text or text.endswith("\n") else nl) + f"{block}:{nl}  {line}{nl}"
    lines = text.splitlines(keepends=True)
    for i, ln in enumerate(lines):
        if not re.match(rf"^{re.escape(block)}:\s*(#.*)?$", ln.rstrip("\r\n")):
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
            if re.match(rf"^{indent}{re.escape(key)}:", lines[j]):
                lines[j] = indent + line + (nl if lines[j].endswith("\n") else "")
                return "".join(lines)
        if not ln.endswith("\n"):
            lines[i] = ln + nl
        lines.insert(i + 1, indent + line + nl)
        return "".join(lines)
    return None
