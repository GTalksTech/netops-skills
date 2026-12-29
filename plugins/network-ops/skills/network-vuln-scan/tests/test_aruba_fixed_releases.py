# Regression tests for HPE Aruba Networking CSAF fixed releases (issue #75): reads each CVE's own
# product_status.fixed entries across AOS-CX, ArubaOS-Switch and ArubaOS 8/10 and exposes them
# through versions.fix_points() and vulnscan.fixed_releases() without changing affected bounds.
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import versions  # noqa: E402
import vulnscan  # noqa: E402

REC = HERE / "fixtures" / "vendor-advisories"
PLATFORMS = vulnscan.load_platforms()
CX = PLATFORMS["aruba_aoscx"]["cna_product"]
SW = PLATFORMS["hp_procurve"]["cna_product"]
AOS = PLATFORMS["aruba_os"]["cna_product"]


def load_aruba(name):
    return json.loads((REC / "aruba" / f"{name}.json").read_text(encoding="utf-8"))


def load_cveorg(cid):
    return json.loads((REC / "cveorg" / f"{cid}.json").read_text(encoding="utf-8"))


def make_csaf(branches, vulnerabilities, aid="HPESBNW09999"):
    return {
        "document": {"title": "Test Aruba advisory", "tracking": {"id": aid}},
        "product_tree": {"branches": [{"category": "vendor", "name": "HPE Aruba Networking", "branches": branches}]},
        "vulnerabilities": vulnerabilities,
    }


def prod_branch(name, leaves):
    return {"category": "product_name", "name": name, "branches": leaves}


def leaf(bname, pid, pname, cat="product_version"):
    return {"category": cat, "name": bname, "product": {"product_id": pid, "name": pname}}


# ---------- AOS-CX (recorded fixtures) ----------
def test_aoscx_fixed_releases_from_recorded_advisories():
    view_4888 = advisories.from_aruba_csaf(load_aruba("HPESBNW04888"), "CVE-2025-37155", CX)
    assert view_4888 is not None
    assert versions.fix_points(view_4888["affected"], CX) == [
        "10.16.1006", "10.15.1030", "10.14.1060", "10.13.1101", "10.10.1170",
    ]
    # Existing affected/unaffected boundaries are preserved
    assert versions.affected_by("FL.10.16.1000", view_4888["affected"], CX)[0] == "affected"
    assert versions.affected_by("FL.10.16.1006", view_4888["affected"], CX)[0] == "unaffected"
    assert versions.affected_by("GL.10.10.1160", view_4888["affected"], CX)[0] == "affected"
    assert versions.affected_by("GL.10.10.1170", view_4888["affected"], CX)[0] == "unaffected"

    view_5134 = advisories.from_aruba_csaf(load_aruba("HPESBNW05134"), "CVE-2026-73749", CX)
    assert view_5134 is not None
    assert versions.fix_points(view_5134["affected"], CX) == [
        "10.18.1002", "10.17.1030", "10.16.1060", "10.13.1190", "10.10.1181",
    ]
    assert versions.affected_by("FL.10.17.1021", view_5134["affected"], CX)[0] == "affected"
    assert versions.affected_by("FL.10.17.1030", view_5134["affected"], CX)[0] == "unaffected"
    assert versions.affected_by("GL.10.14.1000", view_5134["affected"], CX)[0] == "affected"

    rec = advisories.trim(load_cveorg("CVE-2025-37155"), vendor=view_4888)
    fixed = vulnscan.fixed_releases([{"cve": "CVE-2025-37155", "record": rec}], "FL.10.13.1090", PLATFORMS["aruba_aoscx"])
    assert fixed == {"CVE-2025-37155": ["10.13.1101", "10.14.1060", "10.15.1030", "10.16.1006"]}


# ---------- ArubaOS-Switch (recorded fixtures) ----------
def test_arubaos_switch_fixed_releases_and_hardware_trains():
    view_5156 = advisories.from_aruba_csaf(load_aruba("HPESBNW05156"), "CVE-2026-76742", SW)
    assert view_5156 is not None
    assert versions.fix_points(view_5156["affected"], SW) == ["16.11.0032"]
    rec_5156 = advisories.trim(load_cveorg("CVE-2026-76742"), vendor=view_5156)
    assert vulnscan.fixed_releases(
        [{"cve": "CVE-2026-76742", "record": rec_5156}], "WC.16.11.0031", PLATFORMS["hp_procurve"]
    ) == {"CVE-2026-76742": ["16.11.0032"]}

    psa = load_aruba("ARUBA-PSA-2023-013")
    view_267 = advisories.from_aruba_csaf(psa, "CVE-2023-39267", SW)
    assert view_267 is not None
    assert versions.fix_points(view_267["affected"], SW) == [
        "15.16.0026",
        "KA.16.04.0027",
        "RA.16.04.0027",
        "KB/WB/WC/YA/YB/YC.16.08.0027",
        "WB.16.10.0024",
        "KB/WC/YA/YB/YC.16.11.0013",
    ]
    # KA and RA fixes attach only to their own hardware trains, and unfixed ranges get no changes
    by_train_1604 = {tuple(e.get("x_trains", ())): e for e in view_267["affected"][0]["versions"]
                     if e["version"] == "16.04.0000"}
    assert [c["at"] for c in by_train_1604[("KA",)].get("changes", [])] == ["KA.16.04.0027"]
    assert [c["at"] for c in by_train_1604[("RA",)].get("changes", [])] == ["RA.16.04.0027"]
    unfixed = [e for e in view_267["affected"][0]["versions"] if e.get("lessThanOrEqual", "").endswith("9999")]
    assert unfixed and all("changes" not in e for e in unfixed)
    # Fixes from CVE-2023-39266 / CVE-2023-39268 must not leak into CVE-2023-39267
    fps_267 = versions.fix_points(view_267["affected"], SW)
    assert "K.16.02.0036" not in fps_267 and "KB/WC/YA/YB/YC.16.11.0006" not in fps_267
    assert "KB/WB/WC/YA/YB/YC.16.09.0022" not in fps_267

    rec_267 = advisories.trim(load_cveorg("CVE-2023-39267"), vendor=view_267)
    assert vulnscan.fixed_releases(
        [{"cve": "CVE-2023-39267", "record": rec_267}], "KB.16.11.0012", PLATFORMS["hp_procurve"]
    ) == {"CVE-2023-39267": ["KB/WC/YA/YB/YC.16.11.0013"]}

    # CVE-2023-39266 omits 16.10 from known_affected: 16.10.0022 is not attached to another train
    view_266 = advisories.from_aruba_csaf(psa, "CVE-2023-39266", SW)
    assert view_266 is not None
    fps_266 = versions.fix_points(view_266["affected"], SW)
    assert fps_266 == [
        "15.16.0025",
        "K.16.02.0036",
        "KA.16.04.0026",
        "RA.16.04.0026",
        "KB/WB/WC/YA/YB/YC.16.08.0027",
        "KB/WB/WC/YA/YB/YC.16.09.0022",
        "KB/WC/YA/YB/YC.16.11.0006",
    ]
    assert "KB/WB/WC/YA/YB/YC.16.10.0022" not in fps_266


def test_arubaos_switch_mismatched_hardware_trains_do_not_attach():
    # Mirrors ARUBA-PSA-2024-003: KB/WC/... 16.10 is affected across all 16.10 (no fix),
    # while WB 16.10 is fixed in WB.16.10.0025; another CVE has only KB/WC affected on 16.10.
    csaf = make_csaf(
        [prod_branch("ArubaOS-S Switch", [
            leaf("vers:semver/>=KB/WC/YA/YB/YC.16.10.0000|<=KB/WC/YA/YB/YC.16.10.9999",
                 "ka_kb_10", "ArubaOS-S Switch", "product_version_range"),
            leaf("vers:semver/>=WB.16.10.0000|<=WB.16.10.0024",
                 "ka_wb_10", "ArubaOS-S Switch", "product_version_range"),
            leaf("vers:semver/>=KB/WC/YA/YB/YC.16.11.0000|<=KB/WC/YA/YB/YC.16.11.0015",
                 "ka_11", "ArubaOS-S Switch", "product_version_range"),
            leaf("WB.16.10.0025", "WB.16.10.0025", "ArubaOS-S Switch"),
            leaf("KB/WB/WC/YA/YB/YC.16.11.0016", "KB/WB/WC/YA/YB/YC.16.11.0016", "ArubaOS-S Switch"),
        ])],
        [
            {"cve": "CVE-2024-26303", "product_status": {
                "known_affected": ["ka_kb_10", "ka_wb_10", "ka_11"],
                "fixed": ["WB.16.10.0025", "KB/WB/WC/YA/YB/YC.16.11.0016"],
            }},
            {"cve": "CVE-2024-99999", "product_status": {
                "known_affected": ["ka_kb_10", "ka_11"],
                "fixed": ["WB.16.10.0025", "KB/WB/WC/YA/YB/YC.16.11.0016"],
            }},
        ],
    )
    view_both = advisories.from_aruba_csaf(csaf, "CVE-2024-26303", SW)
    assert versions.fix_points(view_both["affected"], SW) == ["WB.16.10.0025", "KB/WB/WC/YA/YB/YC.16.11.0016"]
    kb_entry = next(e for e in view_both["affected"][0]["versions"] if e.get("lessThanOrEqual") == "16.10.9999")
    assert "changes" not in kb_entry
    assert versions.affected_by("WC.16.10.0025", view_both["affected"], SW)[0] == "affected"
    assert versions.affected_by("WB.16.10.0025", view_both["affected"], SW)[0] == "unaffected"

    rec = {"affected": view_both["affected"], "cve_org_affected": [], "cpe": []}
    assert vulnscan.fixed_releases(
        [{"cve": "CVE-2024-26303", "record": rec}], "WB.16.10.0020", PLATFORMS["hp_procurve"]
    ) == {"CVE-2024-26303": ["WB.16.10.0025", "KB/WB/WC/YA/YB/YC.16.11.0016"]}

    # When only KB/WC/... is affected on 16.10, WB.16.10.0025 does not overlap and is not attached
    view_kb_only = advisories.from_aruba_csaf(csaf, "CVE-2024-99999", SW)
    assert versions.fix_points(view_kb_only["affected"], SW) == ["KB/WB/WC/YA/YB/YC.16.11.0016"]


# ---------- ArubaOS 8/10 (recorded fixture) ----------
def test_arubaos_8_and_10_multi_train_generic_branch_and_platform_scoping():
    doc = load_aruba("HPESBNW04987")

    # CVE-2025-37168 affects AOS-8 only (including multi-train >=8.12.0.0|<=8.13.1.0),
    # with generic branch names "AOS-8.13.x" / "AOS-8.10.x" whose exact versions live in product_id.
    # HPE also lists AOS-10 fixed releases on this CVE, which must not be attached.
    view_8 = advisories.from_aruba_csaf(doc, "CVE-2025-37168", AOS)
    assert view_8 is not None
    assert versions.fix_points(view_8["affected"], AOS) == ["8.13.1.1", "8.10.0.21"]
    rec_8 = advisories.trim(load_cveorg("CVE-2025-37168"), vendor=view_8)
    assert vulnscan.fixed_releases(
        [{"cve": "CVE-2025-37168", "record": rec_8}], "8.10.0.20", PLATFORMS["aruba_os"]
    ) == {"CVE-2025-37168": ["8.10.0.21", "8.13.1.1"]}

    # CVE-2025-37169 affects AOS-10 only (>=10.6.0.0|<=10.7.2.1, >=10.3.0.0|<=10.4.1.9);
    # AOS-8 fixed releases listed on the same CVE must not be attached.
    view_10 = advisories.from_aruba_csaf(doc, "CVE-2025-37169", AOS)
    assert view_10 is not None
    assert versions.fix_points(view_10["affected"], AOS) == ["10.7.2.2", "10.4.1.10"]
    rec_10 = advisories.trim(load_cveorg("CVE-2025-37169"), vendor=view_10)
    assert vulnscan.fixed_releases(
        [{"cve": "CVE-2025-37169", "record": rec_10}], "10.4.1.9", PLATFORMS["aruba_os"]
    ) == {"CVE-2025-37169": ["10.4.1.10", "10.7.2.2"]}

    # CVE-2025-37173 affects both AOS-8 and AOS-10
    view_both = advisories.from_aruba_csaf(doc, "CVE-2025-37173", AOS)
    assert view_both is not None
    assert versions.fix_points(view_both["affected"], AOS) == ["10.7.2.2", "10.4.1.10", "8.13.1.1", "8.10.0.21"]

    # CVE-2025-37178 has no product_status.fixed: do not invent or leak fixes
    view_none = advisories.from_aruba_csaf(doc, "CVE-2025-37178", AOS)
    assert view_none is not None
    assert versions.fix_points(view_none["affected"], AOS) == []


def test_arubaos_generic_branch_names_use_the_recorded_product_ids():
    # HPESBNW04845, fetched 2026-12-29; cut to CVE-2025-27082 and the product tree.
    # HPE names the branches "AOS-10 GW" and "AOS-8"; the exact fixed releases are the product IDs.
    view = advisories.from_aruba_csaf(load_aruba("HPESBNW04845"), "CVE-2025-27082", AOS)
    assert view is not None
    assert versions.fix_points(view["affected"], AOS) == ["10.7.1.1", "10.4.1.7", "8.12.0.4", "8.10.0.16"]
    assert versions.affected_by("10.7.1.0", view["affected"], AOS)[0] == "affected"
    assert versions.affected_by("10.7.1.1", view["affected"], AOS)[0] == "unaffected"


# ---------- Formats, optional/unreadable entries, product scoping, safety ----------
def test_aruba_fixed_formats_generic_branches_and_next_train_fix():
    csaf = make_csaf(
        [
            prod_branch("ArubaOS (AOS)", [
                leaf("vers:semver/>=10.5.0.0|<=10.6.0.3", "ka_106", "ArubaOS (AOS)", "product_version_range"),
                leaf("vers:semver/>=10.8.0.0|<=10.8.0.0", "ka_108", "ArubaOS (AOS)", "product_version_range"),
                leaf("vers:semver/>=8.10.0.0|<=8.10.0.13", "ka_810", "ArubaOS (AOS)", "product_version_range"),
                # Generic branch name ("AOS-10 GW") with exact release in product_id ("10.7.1.1")
                leaf("AOS-10 GW", "10.7.1.1", "ArubaOS (AOS)"),
                # Prefixed "AOS-10.8.0.1"
                leaf("AOS-10.8.0.1", "AOS-10.8.0.1", "ArubaOS (AOS)"),
                # Bare version on a leaf whose category HPE left as product_name (HPESBNW04722)
                leaf("8.10.0.14", "8.10.0.14", "ArubaOS (AOS)", "product_name"),
            ]),
            prod_branch("AOS-CX", [
                leaf("vers:semver/>=10.08.0000|<=10.08.1070", "ka_cx", "AOS-CX", "product_version_range"),
                # Bare next-train fix (10.09.0001 fixing <=10.08.1070)
                leaf("10.09.0001", "10.09.0001", "AOS-CX"),
            ]),
        ],
        [
            {"cve": "CVE-2025-90001", "product_status": {
                "known_affected": ["ka_106", "ka_810"],
                "fixed": ["10.7.1.1", "8.10.0.14", "10.09.0001"],
            }},
            {"cve": "CVE-2025-90002", "product_status": {
                "known_affected": ["ka_108", "ka_cx"],
                "fixed": ["AOS-10.8.0.1", "10.09.0001"],
            }},
        ],
    )
    # CVE-2025-90001: next-train 10.7.1.1 fixes <=10.6.0.3, leaf product_name 8.10.0.14 fixes <=8.10.0.13;
    # AOS-CX's 10.09.0001 does not leak into ArubaOS (AOS).
    view_1 = advisories.from_aruba_csaf(csaf, "CVE-2025-90001", AOS)
    assert view_1 is not None
    assert versions.fix_points(view_1["affected"], AOS) == ["10.7.1.1", "8.10.0.14"]

    # CVE-2025-90002: multi-product CVE keeps AOS-10 and AOS-CX fixes on their own products
    view_2_aos = advisories.from_aruba_csaf(csaf, "CVE-2025-90002", AOS)
    view_2_cx = advisories.from_aruba_csaf(csaf, "CVE-2025-90002", CX)
    assert versions.fix_points(view_2_aos["affected"], AOS) == ["10.8.0.1"]
    assert versions.fix_points(view_2_cx["affected"], CX) == ["10.09.0001"]


def test_unreadable_optional_fixed_entries_and_known_not_affected_are_ignored():
    csaf = make_csaf(
        [prod_branch("ArubaOS (AOS)", [
            leaf("vers:semver/>=8.13.0.0|<=8.13.3.0", "ka_813", "ArubaOS (AOS)", "product_version_range"),
            leaf("vers:semver/>=10.4.0.0|<=10.4.0.1", "ka_104", "ArubaOS (AOS)", "product_version_range"),
            leaf("AOS-8.13.3.1", "AOS-8.13.3.1", "ArubaOS (AOS)"),
            leaf("AOS-8.13.3.2-FIPS", "AOS-8.13.3.2-FIPS", "ArubaOS (AOS) FIPS"),
            leaf("6.4.4.8-4.2.4.21", "6.4.4.8-4.2.4.21", "ArubaOS (AOS)"),
            leaf("10.4.0.2_restricted_models", "10.4.0.2_restricted_models", "ArubaOS (AOS)"),
            leaf("AOS-8.13.9.9", "AOS-8.13.9.9", "ArubaOS (AOS)"),
        ])],
        [
            {"cve": "CVE-2026-90003", "product_status": {
                "known_affected": ["ka_813", "ka_104"],
                "fixed": [
                    "AOS-8.13.3.1",
                    "AOS-8.13.3.2-FIPS",
                    "6.4.4.8-4.2.4.21",
                    "10.4.0.2_restricted_models",
                    "missing_from_product_tree",
                ],
                "known_not_affected": ["AOS-8.13.9.9"],
            }},
        ],
    )
    view = advisories.from_aruba_csaf(csaf, "CVE-2026-90003", AOS)
    assert view is not None
    # Unreadable optional fixed entries and known_not_affected are ignored; valid fix still attaches
    assert versions.fix_points(view["affected"], AOS) == ["8.13.3.1"]
    assert versions.affected_by("8.13.3.0", view["affected"], AOS)[0] == "affected"
    assert versions.affected_by("10.4.0.1", view["affected"], AOS)[0] == "affected"


def test_fixed_release_that_is_still_affected_is_not_recommended():
    # Mirrors HPESBNW05081 (<=10.13.1180 with fixed 10.13.1180) and HPESBNW05026
    # (>=8.10.0.0|<=10.13.0.21 with fixed 8.10.0.22): neither still-affected release may be
    # attached or flip the affected classification.
    csaf = make_csaf(
        [
            prod_branch("AOS-CX", [
                leaf("vers:semver/>=10.13.0000|<=10.13.1180", "ka_13", "AOS-CX", "product_version_range"),
                leaf("vers:semver/>=10.16.0000|<=10.16.1000", "ka_16", "AOS-CX", "product_version_range"),
                leaf("AOS-CX 10.13.1180", "10.13.1180", "AOS-CX"),
                leaf("AOS-CX 10.16.1006", "10.16.1006", "AOS-CX"),
            ]),
            prod_branch("ArubaOS (AOS)", [
                leaf("vers:semver/>=8.10.0.0|<=10.13.0.21", "ka_bad", "ArubaOS (AOS)", "product_version_range"),
                leaf("AOS-8.10.x", "AOS-8.10.0.22", "ArubaOS (AOS)"),
            ]),
        ],
        [
            {"cve": "CVE-2026-63454", "product_status": {
                "known_affected": ["ka_13", "ka_16"],
                "fixed": ["10.13.1180", "10.16.1006"],
            }},
            {"cve": "CVE-2026-23601", "product_status": {
                "known_affected": ["ka_bad"],
                "fixed": ["AOS-8.10.0.22"],
            }},
        ],
    )
    view_cx = advisories.from_aruba_csaf(csaf, "CVE-2026-63454", CX)
    assert view_cx is not None
    assert versions.fix_points(view_cx["affected"], CX) == ["10.16.1006"]
    assert versions.affected_by("10.13.1180", view_cx["affected"], CX)[0] == "affected"
    assert versions.affected_by("10.16.1006", view_cx["affected"], CX)[0] == "unaffected"

    view_aos = advisories.from_aruba_csaf(csaf, "CVE-2026-23601", AOS)
    assert view_aos is not None
    assert versions.fix_points(view_aos["affected"], AOS) == []
    assert versions.affected_by("8.10.0.22", view_aos["affected"], AOS)[0] == "affected"
