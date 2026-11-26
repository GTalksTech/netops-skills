# Rebuild the cached FortiOS and PAN-OS records in advisories/cve from the recorded vendor and
# CVE.org responses in vendor-advisories/ (fetched 2026-11-26), the way advisories.fetch() writes
# them: the vendor's data first, CVE.org's kept as the fallback. The NVD cpe data already in each
# cached record is kept. Offline. Run from anywhere: py make_vendor_records.py
import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "scripts"))
import advisories  # noqa: E402

FORTIOS = yaml.safe_load((HERE.parent.parent / "settings" / "platforms.yaml").read_text(
    encoding="utf-8"))["fortinet"]["cna_product"]
REC = HERE / "vendor-advisories"
CACHE = HERE / "advisories" / "cve"


def main():
    for f in sorted((REC / "cveorg").glob("CVE-*.json")):
        cid = f.stem
        org = json.loads(f.read_text(encoding="utf-8"))
        pan = REC / "paloalto" / f"{cid}.json"
        if pan.exists():
            vendor = advisories.from_paloalto_json(json.loads(pan.read_text(encoding="utf-8")))
        else:
            aid = advisories.fortinet_advisory_id(org)
            doc = REC / "fortinet" / f"{aid}.csaf.json"     # renamed from Fortinet's long file name
            vendor = advisories.from_fortinet_csaf(json.loads(doc.read_text(encoding="utf-8")), cid, FORTIOS)
        vendor.pop("record", None)
        cached = CACHE / f"{cid}.json"
        cpe = json.loads(cached.read_text(encoding="utf-8")).get("cpe") if cached.exists() else None
        cached.write_text(json.dumps(advisories.trim(org, cpe, vendor)), encoding="utf-8")
        print(cid, vendor["source"])


if __name__ == "__main__":
    main()
