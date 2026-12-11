# ============================================================
# Script:       record_cache.py
# Purpose:      Record the offline advisory cache the answer-key eval scans the lab with (issue #61):
#               the scan's own fetch (scripts/advisories.py) asked for the CVEs of every answer-key
#               advisory on a platform the lab runs (IOS XE, FortiOS), written to
#               tests/fixtures/eval-lab/advisories exactly as a user's scan folder holds it.
# Author:       G Talks Tech
# Usage:        python record_cache.py            (LIVE: fetches from CVE.org, Cisco, Fortinet, KEV, EPSS)
# Notes:        Run by hand by the maintainer, never by a test or by the eval: the tests and the eval
#               read the recorded files only. Recorded 2026-12-09. The cache is dated at the
#               recording; the eval re-dates index.json so the scan treats it as fresh.
# ============================================================
import json
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PLUGIN = REPO / "plugins" / "network-ops"
SKILL = PLUGIN / "skills" / "network-vuln-scan"
sys.path.insert(0, str(SKILL / "scripts"))
import advisories  # noqa: E402
import vulnscan  # noqa: E402

KEY = HERE / "answer-key.yaml"
OUT = SKILL / "tests" / "fixtures" / "eval-lab" / "advisories"
LAB_PLATFORMS = ("cisco_ios", "fortinet")


def main():
    key = yaml.safe_load(KEY.read_text(encoding="utf-8"))
    platforms = vulnscan.load_platforms()
    idx = {"platform_cves": {}, "kev": {}, "epss": {}, "sources": {}}
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "cve").mkdir(parents=True)
    for p in LAB_PLATFORMS:
        cves = sorted({c for a in key["advisories"] if a["platform"] == p for c in a["cves"]})
        with tempfile.TemporaryDirectory() as tmp:
            got = advisories.fetch(platforms, [p], tmp, only=cves, max_age_days=0)
            for f in (Path(tmp) / "cve").glob("CVE-*.json"):
                shutil.copy(f, OUT / "cve" / f.name)
        idx["platform_cves"][p] = cves
        idx["kev"].update(got["kev"])
        idx["epss"].update(got["epss"])
        idx["sources"][p] = got["sources"]
        idx.update({k: got[k] for k in ("fetched", "kev_version")})
    (OUT / "index.json").write_text(json.dumps(idx, indent=1), encoding="utf-8")
    print(f"recorded {len(list((OUT / 'cve').glob('*.json')))} records to {OUT.relative_to(SKILL)}")


if __name__ == "__main__":
    main()
