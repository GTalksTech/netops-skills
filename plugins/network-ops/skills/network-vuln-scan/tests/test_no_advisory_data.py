# The skill ships no per-CVE data (ADR 0004, issue #61; CLAUDE.md "Skills are not CVE databases"):
# no hand-mapped advisory table, no device-facts feature invented for one advisory, only the general
# features with their generic check command and off switch. The 41 advisories once mapped by hand
# are the answer key of the eval in the repo's evals/network-vuln-scan (test_answer_key_eval.py), kept
# outside the plugin so it never ships.
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
LIB = SKILL.parent.parent / "lib"
sys.path.insert(0, str(SKILL / "scripts"))
import modelcalls  # noqa: E402
import vulnscan  # noqa: E402
from devicefacts import asa, fortios, ios, junos, panos  # noqa: E402

ADVISORY_ID = re.compile(r"CVE-\d{4}-\d{4,}|cisco-sa-[\w-]+|FG-IR-\d{2}-\d+|HPESB\w{2}\d{5}|SNWLID-\d{4}-\d+|"
                         r"ARUBA-PSA-\d{4}-\d+|PAN-SA-\d{4}-\d+", re.I)
GENERAL = {"http_server", "smart_install", "snmp", "ike", "ssl_vpn", "webvpn", "mgmt_http", "sslvpn", "admin_web",
           "globalprotect", "mgmt_web", "jweb", "nxapi", "ssh", "ers_api"}


def test_the_hand_mapped_table_and_its_keyword_path_are_gone():
    assert not (SKILL / "settings" / "conditions.yaml").exists()
    assert not (SKILL / "scripts" / "applicability.py").exists()
    for p in (SKILL / "scripts").glob("*.py"):
        text = p.read_text(encoding="utf-8")
        assert "conditions.yaml" not in text and "import applicability" not in text, p.name
    for p, c in yaml.safe_load((SKILL / "settings" / "platforms.yaml").read_text(encoding="utf-8")).items():
        assert "depth" not in c and "calls" not in c, p
        assert not [o for o in (c.get("by_os") or {}).values() if "depth" in o or "calls" in o], p


def test_no_settings_file_names_an_advisory():
    # checks.yaml holds the parked configuration checks for network-hardening-audit (ADR 0001):
    # never read for a CVE call
    for p in (SKILL / "settings").glob("*.yaml"):
        if p.name != "checks.yaml":
            assert not ADVISORY_ID.findall(p.read_text(encoding="utf-8")), p.name


def test_platform_features_are_general_with_a_generic_check_and_off_switch():
    for p, c in yaml.safe_load((SKILL / "settings" / "platforms.yaml").read_text(encoding="utf-8")).items():
        for name, spec in (c.get("features") or {}).items():
            assert name in GENERAL, (p, name)
            # every key a string: YAML reads a bare 'off' as the boolean false
            assert set(spec) <= {"match", "check", "turn_off"} and all(isinstance(k, str) for k in spec), (p, name)
            assert spec["match"] and spec["check"] and spec["turn_off"], (p, name)
            re.compile(spec["match"])
    plats = vulnscan.load_platforms()
    assert modelcalls.general_features(plats["cisco_ios"])["http_server"]["off"].startswith("Turn the web UI off")
    assert set(vulnscan.FEATURE_LABELS) == GENERAL


def test_the_device_facts_read_general_features_only():
    for mod in (ios, fortios, asa, junos, panos):
        assert set(mod.FEATURES) <= GENERAL, mod.__name__
    text = "".join(p.read_text(encoding="utf-8") for p in (LIB / "devicefacts").glob("*.py"))
    assert not ADVISORY_ID.findall(text)
