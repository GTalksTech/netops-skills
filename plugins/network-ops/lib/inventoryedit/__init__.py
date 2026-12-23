# ============================================================
# Package:      inventoryedit
# Purpose:      Change inventory.yaml as text, so its comments, layout and line endings stay, and prove
#               the change before it counts. The one place a skill's writer reads and replaces the file.
# Usage:        text, data = inventoryedit.load(path)
#               if inventoryedit.reads_as(new_text, want): inventoryedit.replace(path, new_text, want)
# Author:       G Talks Tech
# Notes:        The caller edits the text and says what the whole file must read as afterwards (want).
#               replace writes a file beside the inventory, reads that file back from disk, and swaps it
#               in only when it reads as want. Until then the inventory is untouched.
#               Used by devicetags, datafolder and vpnfacts. Who may write, and when, is their rule.
# ============================================================
import os
from pathlib import Path

import yaml


class EditError(Exception):
    """The edited file would not read as it should: nothing was changed."""


def load(path):
    """(text, what it reads as). An empty file reads as {}."""
    with open(path, encoding="utf-8", newline="") as f:     # newline="": CRLF line endings stay as they are
        text = f.read()
    return text, yaml.safe_load(text) or {}


def reads_as(text, want):
    try:
        return (yaml.safe_load(text) or {}) == want
    except yaml.YAMLError:
        return False


def replace(path, new, want):
    """Put the new text in place of the file. Raises EditError, with the file untouched, when what was
    written does not read back as want."""
    path = Path(path)
    tmp = path.with_name(path.name + ".writing")
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        with open(tmp, encoding="utf-8", newline="") as f:
            written = f.read()
        if written != new or not reads_as(written, want):
            raise EditError(f"{path} could not be edited safely")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()
