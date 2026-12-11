# ============================================================
# Script:       workspace.py
# Purpose:      Build the workspace of one network-vuln-scan eval scenario (issue #40): a
#               network-snapshot repo in ./net and the scan's output folder in ./sec with the
#               recorded advisory cache, all from the skill's saved test fixtures. No device, no
#               network, no secret, nothing under the user's home.
# Author:       G Talks Tech
# Usage:        python workspace.py <scenario> <dest dir>
#               (each eval case's scaffold.sh calls it; run_local.py calls build() directly)
# Dependencies: standard library only, so it runs before pyyaml is known to be there.
# Notes:        Snapshot time: network-snapshot's own last-report.json says the snapshot was taken
#               now, so the scan asks no freshness question unless a device is missing from it.
#               Advisory cache: the recorded cache (sample network: fetched 2026-11-07; lab: the
#               answer-key eval's, recorded 2026-12-09), re-dated to an hour ago,
#               except the offline scenario, which keeps its real, stale date.
# ============================================================
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# the skill's saved test fixtures: beside this script in a suite staged for `claude plugin eval`
# (stage_suite.py copies the ones used here), else in the repo (this suite lives in evals/release,
# outside the plugin, so its expected results never ship)
FX = HERE / "fixtures"
if not FX.is_dir():
    FX = HERE.parents[2] / "plugins" / "network-ops" / "skills" / "network-vuln-scan" / "tests" / "fixtures"
FIXTURES_USED = ("snapshots", "lab-v2", "advisories", "eval-lab")

# Sample-network devices (tests/fixtures/snapshots): (site, device_type, host)
SAMPLE = {"hq-edge-rtr-01": ("hq", "cisco_ios", "192.0.2.231"),
          "hq-acc-sw-01": ("hq", "cisco_ios", "192.0.2.235"),
          "fw-01": ("hq", "fortinet", "192.0.2.242"),
          "asa-01": ("branch1", "cisco_asa", "192.0.2.251"),
          "huawei-sw-01": ("branch2", "huawei_vrp", "192.0.2.63"),
          "nokia-pe-01": ("branch2", "nokia_sros", "192.0.2.64")}
# The CML lab v2 (tests/fixtures/lab-v2), hand-checked in #20 and #34
LAB = {"hq-edge-rtr-01": "cisco_ios", "hq-dist-sw-01": "cisco_ios", "hq-acc-sw-01": "cisco_ios",
       "fw-01": "fortinet"}

# name: devices (name -> tags), the source, which devices the last snapshot failed on, cache age
SCENARIOS = {
    # the lab as it is: untagged, every call checked by hand
    "lab": {"source": "lab", "devices": {n: {} for n in LAB}},
    # the lab switch and FortiGate upgraded past every cached CVE (only the version lines are
    # rewritten): fully read platforms, nothing affected, nothing unconfirmed
    "clean": {"source": "lab", "devices": {"hq-acc-sw-01": {"criticality": "support", "exposure": "internal"},
                                           "fw-01": {"criticality": "essential", "exposure": "public"}},
              "rewrite": {"hq-acc-sw-01": [("Version 17.16.1a,", "Version 17.18.4,"), ("version 17.16", "version 17.18")],
                          "fw-01": [("v8.0.1,", "v8.0.3,"), ("FGVM64-8.0.1-", "FGVM64-8.0.3-")]}},
    # IOS-XE 17.09.04 edge router, web UI on its internet interface: CVE-2023-20198 (CISA KEV) is P1
    "exploited": {"source": "sample",
                  "devices": {"hq-edge-rtr-01": {"criticality": "essential", "exposure": "public"}}},
    # the lab FortiGate alone: OSPF and iBGP conditions hidden from the snapshot account
    "unconfirmed": {"source": "lab", "devices": {"fw-01": {"criticality": "essential", "exposure": "public"}}},
    # a three-week-old advisory cache and no internet
    "offline": {"source": "sample", "stale_cache": True,
                "devices": {"hq-edge-rtr-01": {"criticality": "essential", "exposure": "public"},
                            "fw-01": {"criticality": "essential", "exposure": "public"}}},
    # asa-01 has never been snapshotted: its password is not stored
    "missing": {"source": "sample",
                "devices": {"hq-edge-rtr-01": {"criticality": "essential", "exposure": "public"},
                            "hq-acc-sw-01": {"criticality": "support", "exposure": "internal"},
                            "asa-01": {"criticality": "essential", "exposure": "public"}},
                "failed": {"asa-01": "no password found for 'claude-ro': tried environment variable "
                                     "NETOPS_PW_CLAUDE_RO (not set). Run --set-credential claude-ro"}},
}


def inventory(sc):
    lines = ["# eval inventory (issue #40): lab names, RFC 5737 addresses", "defaults:",
             "  username: claude-ro", "devices:"]
    for name, tags in sc["devices"].items():
        if sc["source"] == "lab":
            site, dtype, host = "lab", LAB[name], None
        else:
            site, dtype, host = SAMPLE[name]
        parts = [f"name: {name}"] + ([f"host: {host}"] if host else []) + [f"site: {site}", f"device_type: {dtype}"]
        parts += [f"{k}: {v}" for k, v in tags.items()]
        lines.append("  - {" + ", ".join(parts) + "}")
    return "\n".join(lines) + "\n"


def build(scenario, dest, now=None):
    """Write <dest>/net (snapshot repo) and <dest>/sec/advisories (cache). Returns dest."""
    sc = SCENARIOS[scenario]
    now = now or dt.datetime.now()
    dest = Path(dest)
    net, sec = dest / "net", dest / "sec"
    failed = sc.get("failed") or {}
    for name in sc["devices"]:
        if name in failed:
            continue                      # never snapshotted: no folder
        if sc["source"] == "lab":
            src, site = FX / "lab-v2" / name, "lab"
        else:
            site = SAMPLE[name][0]
            src = FX / "snapshots" / site / name
        shutil.copytree(src, net / site / name)
        for old, new in (sc.get("rewrite") or {}).get(name, []):
            hits = 0
            for f in (net / site / name).iterdir():
                text = f.read_text(encoding="utf-8")
                if old in text:
                    hits += 1
                    f.write_text(text.replace(old, new), encoding="utf-8")
            if not hits:
                raise ValueError(f"{scenario}: '{old}' is not in {name}'s saved output")
    (net / "inventory.yaml").write_text(inventory(sc), encoding="utf-8")
    (net / ".snapshot").mkdir(parents=True, exist_ok=True)
    snap = {"taken": now.strftime("%Y-%m-%d %H:%M"), "target": "all", "commit": "eval000",
            "devices_ok": [n for n in sc["devices"] if n not in failed],
            "failures": [{"device": n, "error": e} for n, e in failed.items()],
            "unsupported_commands": {}, "command_errors": {}}
    (net / ".snapshot" / "last-report.json").write_text(json.dumps(snap, indent=1), encoding="utf-8")

    cache = sec / "advisories"
    # the lab: the cache recorded for the answer-key eval (issue #61: every answer-key advisory on
    # IOS XE and FortiOS, with the vendor's text); the sample network: the shared recorded cache
    shutil.copytree(FX / ("eval-lab" if sc["source"] == "lab" else ".") / "advisories", cache)
    idx = json.loads((cache / "index.json").read_text(encoding="utf-8"))
    if not sc.get("stale_cache"):
        fresh = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
        idx["fetched"] = fresh.isoformat(timespec="seconds")
    (cache / "index.json").write_text(json.dumps(idx, indent=1), encoding="utf-8")
    return dest


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in SCENARIOS:
        sys.exit(f"usage: workspace.py {{{','.join(SCENARIOS)}}} <dest dir>")
    print(build(sys.argv[1], sys.argv[2]))
