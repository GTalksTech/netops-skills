# Rebuild the cached vendor-sourced records in advisories/cve from the recorded vendor and CVE.org
# responses in vendor-advisories/ (fetched 2026-11-26), the way advisories.fetch() writes them: the
# vendor's data first, CVE.org's kept as the fallback. FortiOS and PAN-OS (issue #28); ArubaOS-Switch
# (issue #29: the HPE Aruba CSAF); Cisco IOS XE and ASA (issue #23: Cisco CSAF, fetched 2026-11-26);
# NX-OS, IOS XR and ISE (issue #27, fetched 2026-11-26).
# The NVD cpe data already in each cached record is kept. Only
# CVEs already in the cache are rewritten; the other recorded responses serve the tests directly.
# Offline. Run from anywhere: py make_vendor_records.py
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "scripts"))
import advisories  # noqa: E402

PLATFORMS = yaml.safe_load((HERE.parent.parent / "settings" / "platforms.yaml").read_text(encoding="utf-8"))
REC = HERE / "vendor-advisories"
CACHE = HERE / "advisories" / "cve"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def vendor_for(cid, org):
    """The vendor's view of one CVE from the recorded files (renamed to short IDs: the vendors'
    own file names are too long for Windows paths)."""
    pan = REC / "paloalto" / f"{cid}.json"
    if pan.exists():
        return advisories.from_paloalto_json(load(pan))
    aid = advisories.fortinet_advisory_id(org)
    if aid:
        html = REC / "fortinet" / f"{aid}.html"     # the advisory page: Fortinet's condition text
        page = html.read_bytes().decode("utf-8", "replace") if html.exists() else None
        return advisories.from_fortinet_csaf(load(REC / "fortinet" / f"{aid}.csaf.json"), cid,
                                             PLATFORMS["fortinet"]["cna_product"], page)
    aid = advisories.aruba_advisory_id(org)
    if aid:
        product = (org["containers"]["cna"].get("affected") or [{}])[0].get("product", "")
        rx = next((p["cna_product"] for p in PLATFORMS.values() if p.get("advisory_source") == "hpe_aruba_csaf"
                   and re.search(p["cna_product"], product, re.I)), None)
        return advisories.from_aruba_csaf(load(REC / "aruba" / f"{aid}.json"), cid, rx) if rx else None
    aid = advisories.sonicwall_advisory_id(org)
    if aid:
        return advisories.from_sonicwall(load(REC / "sonicwall" / f"{aid}.json"), cid)
    aid = advisories.cisco_advisory_id(org)
    csaf = REC / "cisco" / f"{aid.rsplit('-', 1)[1]}.json" if aid else None
    if csaf and csaf.exists():      # saved under the advisory ID's last part (Windows path limit)
        for p in ("cisco_ios", "cisco_asa", "cisco_nxos", "cisco_xr", "cisco_ise"):
            got = advisories.from_cisco_csaf(load(csaf), cid, PLATFORMS[p]["cna_product"])
            if got:
                return got
    return None


def main():
    for f in sorted((REC / "cveorg").glob("CVE-*.json")):
        cid = f.stem
        cached = CACHE / f"{cid}.json"
        if not cached.exists():
            continue
        org = load(f)
        vendor = vendor_for(cid, org)
        if vendor:
            vendor.pop("record", None)
        # where the vendor's condition text stands, as advisories.fetch keeps it (issue #58): the
        # vendor's text, else the vendor's CVE.org record where sources.yaml lets it stand in
        asked = [p["advisory_source"] for p in PLATFORMS.values() if p.get("advisory_source")
                 and any(re.search(p["cna_product"], b.get("product", ""), re.I)
                         for b in org["containers"]["cna"].get("affected") or [])][:1]
        out = advisories.keep_text(advisories.trim(org, load(cached).get("cpe"), vendor), org, asked)
        cached.write_text(json.dumps(out), encoding="utf-8")
        print(cid, (vendor or {}).get("source", "CVE.org"), "text" if "advisory" in out else "no text")


if __name__ == "__main__":
    main()
