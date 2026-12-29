# An upgrade target must be a release the device can run. SonicWall gives each hardware generation
# its own major version, and ArubaOS-Switch builds are per hardware (the letters before the version).
# Uses the recorded vendor advisories, read as the scan reads them.
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402

REC = HERE / "fixtures" / "vendor-advisories"
PLATFORMS = vulnscan.load_platforms()


def fixed(platform, running, folder, read):
    """fixed_releases for a device on running, over every recorded advisory that affects it."""
    pcfg, hits = PLATFORMS[platform], []
    for f in sorted((REC / folder).glob("*.json")):
        doc = json.loads(f.read_text(encoding="utf-8"))
        for cid, view in read(doc, pcfg):
            if view and versions.affected_by(running, view["affected"], pcfg["cna_product"])[0] == "affected":
                hits.append({"cve": cid, "record": {**view, "cve_org_affected": [], "cpe": []}})
    assert hits
    return vulnscan.fixed_releases(hits, running, pcfg)


def sonicwall(doc, pcfg):
    if isinstance(doc, dict) and doc.get("affected_products"):
        for cid in sorted(set(advisories.CVE_ID.findall(doc.get("cve") or ""))):
            yield cid, advisories.from_sonicwall(doc, cid)


def aruba(doc, pcfg):
    for cid in sorted({v.get("cve") for v in doc.get("vulnerabilities", [])} - {None}):
        yield cid, advisories.from_aruba_csaf(doc, cid, pcfg["cna_product"])


@pytest.mark.parametrize("running,target", [
    ("5.9.2.14-12o", "5.9.2.14-13o"), ("6.5.4.14-109n", "6.5.5.1-6n"),
    ("7.0.1-5035", "7.3.4-7013"), ("8.0.2-8011", "8.2.3-8015")])
def test_sonicwall_fix_stays_on_the_hardware_generation(running, target):
    fx = fixed("sonicwall_sonicos", running, "sonicwall", sonicwall)
    assert {r.split(".")[0] for rs in fx.values() for r in rs} == {running.split(".")[0]}
    # even when this generation's software is past support and a newer one's is not
    past = versions.upgrade_target(running, fx, lambda r: "past" if r[0] == running[0] else "supported")
    assert past["target"] == target


@pytest.mark.parametrize("running", ["K.16.02.0030", "KA.16.04.0020", "RA.16.04.0020", "WB.16.10.0020"])
def test_arubaos_switch_never_offers_another_switchs_build(running):
    fx = fixed("hp_procurve", running, "aruba", aruba)
    mine = running.split(".")[0]
    got = {r for rs in fx.values() for r in rs}
    assert got and all(mine in versions.train_prefixes(r) for r in got)


def test_arubaos_switch_still_moves_to_a_train_built_for_it():
    fx = fixed("hp_procurve", "WC.16.10.0020", "aruba", aruba)
    assert versions.upgrade_target("WC.16.10.0020", fx)["target"] == "16.11.0032"


def test_other_platforms_may_change_train_and_major():
    assert versions.fits_hardware("10.16.1060", "FL.10.13.1090")        # AOS-CX: letters don't limit the train
    assert versions.fits_hardware("7.0.15", "6.4.14")                   # FortiOS
    assert not versions.fits_hardware("7.0.1-5165", "6.5.4.14-109n", "major")
    assert not versions.fits_hardware("KB/WC.16.11.0013", "K.15.16.0020", "letters")
