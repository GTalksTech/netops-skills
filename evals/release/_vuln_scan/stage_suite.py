# ============================================================
# Script:       stage_suite.py
# Purpose:      Put the network-ops plugin and this release eval suite together in one folder for
#               `claude plugin eval`, which reads cases only from inside the plugin it tests. The
#               suite lives outside the plugin (repo-root evals/release) because Claude Code installs
#               a plugin's whole folder and the cases hold expected results; this staged copy is for
#               a run, never for shipping.
#               DEST/network-ops: the plugin without its tests and research folders, with this suite
#               as its evals/ folder and the saved fixtures workspace.py needs beside workspace.py.
# Author:       G Talks Tech
# Usage:        python evals/release/_vuln_scan/stage_suite.py DEST
#               then: claude plugin eval DEST/network-ops --tag network-vuln-scan ...
# Dependencies: standard library only
# ============================================================
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUITE = HERE.parent
PLUGIN = HERE.parents[2] / "plugins" / "network-ops"
sys.path.insert(0, str(HERE))
from workspace import FIXTURES_USED, FX  # noqa: E402

CACHES = ("__pycache__", ".pytest_cache", "results")


def stage(dest):
    """Returns DEST/network-ops, built fresh."""
    out = Path(dest) / PLUGIN.name
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(PLUGIN, out, ignore=shutil.ignore_patterns("tests", "research", *CACHES))
    shutil.copytree(SUITE, out / "evals", ignore=shutil.ignore_patterns(*CACHES, "test_*.py"))
    for name in FIXTURES_USED:
        shutil.copytree(FX / name, out / "evals" / HERE.name / "fixtures" / name)
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: stage_suite.py DEST")
    print(stage(sys.argv[1]))
