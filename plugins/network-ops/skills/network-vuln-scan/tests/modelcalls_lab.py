# The small IOS XE network the run-time path tests scan (issue #57, ADR 0004): two routers on
# 17.09.04, an advisory cache built through the real Cisco adapter from the recorded responses in
# fixtures/vendor-advisories, and the model calls recorded in fixtures/model-calls. Not a test
# file: test_model_calls.py imports it, and test_fortios_model_calls.py scans its own two
# FortiGates with the same helpers (network with device_type and recs, build, entry).
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import advisories  # noqa: E402
import vulnscan  # noqa: E402

FX = HERE / "fixtures"
REC = FX / "vendor-advisories"
CALLS = FX / "model-calls"
NOW = dt.datetime(2026, 12, 8, 9, 0)        # the day the model calls were recorded
WEBUI, WEBUI_2, SNMP, SDWAN, NO_COND = ("CVE-2023-20198", "CVE-2023-20273", "CVE-2025-20352", "CVE-2025-20221",
                                        "CVE-2026-99057")
CSAF = {WEBUI: "j22SaA4z", WEBUI_2: "j22SaA4z", SNMP: "x4LPhte", SDWAN: "HHUVujdn"}
CONFIG = "show-running-config-view-full.txt"
VERSION = ("Cisco IOS XE Software, Version 17.09.04\n"
           "cisco ISR4331/K9 (1RU) processor with 1795999K/6147K bytes of memory.\n")
EDGE = """hostname {name}
interface GigabitEthernet0/0/0
 description ISP uplink
 ip address 203.0.113.2 255.255.255.252
 ip nat outside
interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
{http}
ip route 0.0.0.0 0.0.0.0 203.0.113.1
ip ssh version 2
{snmp}line vty 0 4
 transport input ssh
end
"""
WEB_ON = EDGE.format(name="rtr-01", http="ip http server\nip http secure-server",
                     snmp="snmp-server community s3cret RO 99\n")
WEB_OFF = EDGE.format(name="rtr-02", http="no ip http server\nno ip http secure-server", snmp="")
DEVICES = {"rtr-01": {"show-version.txt": VERSION, CONFIG: WEB_ON},
           "rtr-02": {"show-version.txt": VERSION, CONFIG: WEB_OFF}}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def records():
    """The cache records of the Cisco advisories above, as a fetch writes them: CVE.org's record
    with Cisco's CSAF laid over it by the real adapter (advisories.from_cisco_csaf, trim)."""
    rx = vulnscan.load_platforms()["cisco_ios"]["cna_product"]
    out = [advisories.trim(load(REC / "cveorg" / f"{cid}.json"),
                           vendor=advisories.from_cisco_csaf(load(REC / "cisco" / f"{name}.json"), cid, rx))
           for cid, name in CSAF.items()]
    built = load(REC / "cisco" / "built-no-condition.json")
    return out + [advisories.trim(built["cveorg"], vendor=advisories.from_cisco_csaf(built["csaf"], NO_COND, rx))]


def pin_clock(monkeypatch):
    """Dated fixtures pin the clock: every 'now' and 'today' the scan reads is NOW."""
    try:        # loaded first: openpyxl keeps the datetime class it finds, and must not find Fixed
        import openpyxl  # noqa: F401
    except ImportError:
        pass
    class Fixed(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(NOW.year, NOW.month, NOW.day, NOW.hour, tzinfo=tz)
    monkeypatch.setattr(dt, "datetime", Fixed)
    monkeypatch.setattr(vulnscan, "_today", lambda: NOW.date())


def profile_without(monkeypatch, tmp_path, command, platform="cisco_ios"):
    """The scan reads a copy of the platform's snapshot profile that does not save this command."""
    text = (vulnscan.coverage.PROFILES / f"{platform}.yaml").read_text(encoding="utf-8")
    kept = [ln for ln in text.splitlines(True) if not ln.startswith(f"  - cmd: {command} ")]
    assert len(kept) == text.count("\n") - 1
    folder = tmp_path / "profiles"
    folder.mkdir()
    (folder / f"{platform}.yaml").write_text("".join(kept), encoding="utf-8")
    monkeypatch.setattr(vulnscan.coverage, "PROFILES", folder)


def network(tmp_path, devices=None, device_type="cisco_ios", recs=None):
    """Write the snapshot repo and the advisory cache. Returns (repo, out)."""
    repo, out = tmp_path / "repo", tmp_path / "out"
    devices = DEVICES if devices is None else devices
    inv = ["defaults: {device_type: %s}" % device_type, "devices:"]
    for name, files in devices.items():
        inv.append(f"  - {{name: {name}, site: lab}}")
        (repo / "lab" / name).mkdir(parents=True)
        for fn, text in files.items():
            (repo / "lab" / name / fn).write_text(text, encoding="utf-8")
    (repo / "inventory.yaml").write_text("\n".join(inv) + "\n", encoding="utf-8")
    cache = out / "advisories"
    shutil.copytree(FX / "advisories", cache)
    idx = load(cache / "index.json")
    idx["fetched"] = "2026-12-08T08:00:00+00:00"
    # only these records for the platform: the shared cache's were cached before the scan kept the
    # vendor's text, so they would wait for the model's web fetch (test_model_calls covers that)
    idx["platform_cves"][device_type] = []
    for rec in records() if recs is None else recs:
        (cache / "cve" / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
        if rec["id"] not in idx["platform_cves"][device_type]:
            idx["platform_cves"][device_type].append(rec["id"])
    (cache / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    return repo, out


def write_calls(out, calls):
    """Put the model's calls where the scan reads them (<out>/calls/calls.json)."""
    path = out / "calls" / "calls.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(calls, indent=1), encoding="utf-8")
    return path


def recorded_calls():
    return load(CALLS / "iosxe-webui-snmp.json")["calls"]


def build(repo, out):
    """One scan (vulnscan.build). Returns (report JSON, to-judge document)."""
    args = type("A", (), {"repo": str(repo), "out": str(out), "site": None, "device": None, "events": None,
                          "bucket_minutes": 60, "no_cves": False})()
    rep = vulnscan.build(args)
    return json.loads(json.dumps(rep, default=str)), json.loads(json.dumps(args.to_judge))


def entry(rep, cid, device):
    """(section, device entry) of one CVE on one device across findings, unconfirmed and not_affected."""
    for sec in ("findings", "unconfirmed", "not_affected"):
        for f in rep[sec]:
            if f["id"] == cid and f.get("type", "cve") == "cve":
                for x in f["devices"]:
                    if x["device"] == device:
                        return sec, x
    return None, None
