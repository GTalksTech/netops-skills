# ============================================================
# Script:       catalog.py
# Purpose:      The skill's own settings: the uses of encryption (settings/uses.yaml), the older algorithms
#               to replace first (settings/classical.yaml) and what each
#               platform answers for (platforms/<device_type>.yaml, one file per platform).
# Author:       G Talks Tech
# Notes:        No support data lives here (which model or release can do what): that is read from
#               the vendor's pages on every run.
# ============================================================
from pathlib import Path

import yaml

SKILL = Path(__file__).resolve().parent.parent


def load_uses():
    """{use: {title, plain, what, must_change}} in report order."""
    return yaml.safe_load((SKILL / "settings" / "uses.yaml").read_text(encoding="utf-8"))


def load_classical():
    """The classical key exchanges NSA and NIST want replaced first: {sources, groups, ssh}."""
    return yaml.safe_load((SKILL / "settings" / "classical.yaml").read_text(encoding="utf-8"))


def load_platforms():
    """{device_type: its settings}, one per file in platforms/."""
    return {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((SKILL / "platforms").glob("*.yaml"))}


def notes_path(platform):
    """The reference file the model reads for a platform."""
    return str(SKILL / platform["notes"])
