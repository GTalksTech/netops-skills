# Regression tests for reading SonicWall PSIRT fixed releases from fixed_software (issue #76).
# Uses the recorded advisories in tests/fixtures/vendor-advisories/sonicwall and reads fixed
# releases with versions.fix_points, as source_health.py and vulnscan.py do.
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import versions  # noqa: E402

REC = HERE / "fixtures" / "vendor-advisories" / "sonicwall"
PRODUCT_RX = "^SonicOS$"


def load(aid):
    return json.loads((REC / f"{aid}.json").read_text(encoding="utf-8"))


def fixes_of(detail, cid):
    view = advisories.from_sonicwall(detail, cid)
    assert view is not None
    return versions.fix_points(view["affected"], PRODUCT_RX)


def test_snwlid_2024_0015_reads_gen5_and_general_gen6_fix_only():
    got = fixes_of(load("SNWLID-2024-0015"), "CVE-2024-40766")
    assert got == ["5.9.2.14-13o", "6.5.4.15.116n"]
    assert "6.5.2.8-2n" not in got
    assert not any(v.startswith("7.") for v in got)


def test_snwlid_2025_0003_scopes_fixes_per_cve():
    detail = load("SNWLID-2025-0003")
    assert fixes_of(detail, "CVE-2024-53705") == ["6.5.5.1-6n", "7.0.1-5165", "7.1.3-7015", "8.0.0-8037"]
    assert fixes_of(detail, "CVE-2024-53704") == ["7.1.3-7015", "8.0.0-8037"]
    got_53706 = fixes_of(detail, "CVE-2024-53706")
    assert got_53706 == ["7.1.3-7015"]
    assert "6.5.5.1-6n" not in got_53706 and "7.0.1-5165" not in got_53706 and "8.0.0-8037" not in got_53706


def test_snwlid_2025_0016_and_2026_0014_fixed_releases():
    got_16 = fixes_of(load("SNWLID-2025-0016"), "CVE-2025-40601")
    assert "7.3.1-7013" in got_16 and "8.0.3-8011" in got_16
    assert fixes_of(load("SNWLID-2026-0014"), "CVE-2026-19868") == ["7.3.4-7013", "8.2.3-8015"]


@pytest.mark.parametrize("aid,cid,probes", [
    ("SNWLID-2024-0015", "CVE-2024-40766",
     ["5.9.2.14-12o", "5.9.2.14-13o", "6.5.2.8-2n", "6.5.4.14-109n", "6.5.4.15.116n", "7.0.1-5035", "7.0.1-5050"]),
    ("SNWLID-2025-0003", "CVE-2024-53705",
     ["6.5.4.15-117n", "6.5.5.1-6n", "7.0.1-5161", "7.0.1-5165", "7.1.1-7058", "7.1.2-7019", "7.1.3-7015",
      "8.0.0-8035", "8.0.0-8037"]),
    ("SNWLID-2025-0003", "CVE-2024-53706",
     ["6.5.4.15-117n", "7.0.1-5161", "7.1.1-7058", "7.1.2-7019", "7.1.3-7015", "8.0.0-8035"]),
    ("SNWLID-2025-0016", "CVE-2025-40601",
     ["7.0.1-5035", "7.1.1-7058", "7.3.0-7012", "7.3.1-7013", "8.0.2-8011", "8.0.3-8011"]),
    ("SNWLID-2026-0014", "CVE-2026-19868",
     ["7.3.3-7015", "7.3.4-7013", "8.2.2-8015", "8.2.3-8015"]),
])
def test_affected_bounds_and_version_calls_are_unchanged(aid, cid, probes):
    detail = load(aid)
    with_fix = advisories.from_sonicwall(detail, cid)["affected"]
    without_fix = advisories.from_sonicwall({**detail, "fixed_software": ""}, cid)["affected"]
    bound_keys = ("version", "lessThan", "lessThanOrEqual", "status")
    assert [{k: e.get(k) for k in bound_keys} for e in with_fix[0]["versions"]] == \
        [{k: e.get(k) for k in bound_keys} for e in without_fix[0]["versions"]]
    for ver in probes:
        assert versions.affected_by(ver, with_fix, PRODUCT_RX) == \
            versions.affected_by(ver, without_fix, PRODUCT_RX), (aid, cid, ver)


@pytest.mark.parametrize("bad", [None, "", "   ", 123, []])
def test_missing_or_non_string_fixed_software_is_harmless(bad):
    detail = {**load("SNWLID-2024-0015"), "fixed_software": bad}
    assert fixes_of(detail, "CVE-2024-40766") == []


def test_matching_edge_cases_later_train_r_builds_models_and_other_products():
    base = load("SNWLID-2026-0014")
    # Later train in same major + stray space ("7.2.0- 7015") + R-builds collapse + model-specific filter
    # + non-fix prose + other products (SMA 100, SMA1000, SonicWall Switch)
    detail = {
        **base,
        "affected_products": (
            "<table><tr><td>Affected Platforms</td><td>Affected Versions</td></tr>"
            "<tr><td>Gen6</td><td>6.5.1.12-3n and older versions</td></tr>"
            "<tr><td>Gen7</td><td>7.0.1-5129 and older versions</td></tr>"
            "<tr><td>Gen7</td><td>7.1.x (7.1.2-7019 and older versions of 7.1.x only)</td></tr>"
            "<tr><td>Gen8</td><td>8.1.0-8017 and older versions</td></tr>"
            "</table>"
        ),
        "fixed_software": (
            "<table><tr><td>Fixed Platforms</td><td>Fixed Versions</td></tr>"
            "<tr><td>Gen6</td><td>6.5.2.8-2n and higher (for SM9800, NSsp 12400) "
            "6.5.4.15.116n and higher (for other Gen6 Firewall appliances)</td></tr>"
            "<tr><td>Gen7 TZ</td><td>7.0.1-5145 (R5175) and higher versions</td></tr>"
            "<tr><td>Gen7 NSa</td><td>7.0.1-5145 (R5176) and higher versions</td></tr>"
            "<tr><td>Gen7</td><td>7.2.0- 7015 and higher</td></tr>"
            "<tr><td>Gen8</td><td>Please use the provided workaround (Pending Release)</td></tr>"
            "<tr><td>Gen8</td><td>No patches / EOL / Please contact SonicWall support for the Hotfix build.</td></tr>"
            "<tr><td>SMA 100</td><td>10.2.1.14-75sv and higher</td></tr>"
            "<tr><td>SMA1000</td><td>12.4.3-03526 (platform-hotfix) and higher</td></tr>"
            "<tr><td>SonicWall Switch</td><td>1.1.0.0-11s</td></tr>"
            "</table>"
        ),
    }
    got = fixes_of(detail, "CVE-2026-19868")
    assert got == ["6.5.4.15.116n", "7.0.1-5145", "7.2.0-7015"]
    # Never attach a fixed release that the CVE's own affected entries still list as affected
    still_aff = {
        **base,
        "affected_products": (
            "<table><tr><td>Affected Platforms</td><td>Affected Versions</td></tr>"
            "<tr><td>Gen7</td><td>7.0.1-5161 and older versions<br>7.1.2-7019 and older versions</td></tr>"
            "</table>"
        ),
        "fixed_software": (
            "<table><tr><td>Fixed Platforms</td><td>Fixed Versions</td></tr>"
            "<tr><td>Gen7</td><td>7.0.1-5165 and higher<br>7.1.3-7015 and higher</td></tr>"
            "</table>"
        ),
    }
    assert fixes_of(still_aff, "CVE-2026-19868") == ["7.1.3-7015"]
