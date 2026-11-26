---
name: network-vuln-scan
description: Read-only vulnerability scan of routers, switches and firewalls from network-snapshot files. Matches each device's software version to published CVEs, checks whether the affected feature is on and internet-facing, and ranks what to patch first (CISA KEV, EPSS, exposure). Use for CVE reviews, vulnerability scans, or "what do I patch first".
---

# Network vulnerability scan

You run a bundled script, then explain its report. The script never touches a device. It reads:

1. **The snapshot repo** that network-snapshot keeps (default `~/network-snapshots`): each
   device's saved config and version output.
2. **A local advisory cache** (default `~/network-security/advisories`) built from public
   sources: CVE.org, NVD, CISA KEV, FIRST EPSS, Palo Alto's advisory JSON.
3. **Firewall event exports** the user gives you (optional): PAN-OS threat log CSV, FMC
   intrusion event CSV, FortiGate IPS logs, Suricata/OPNsense eve.json, most SIEM CSV exports.
   They only raise CVEs that someone is already attacking.

This skill does not audit configuration hardening or end-of-support dates. Those are separate
skills (network-hardening-audit, network-lifecycle-check), not built yet. If the user asks for
them, say so.

## Rules

- Read-only. Never configure a device and never connect to one (no SSH, API or MCP calls to
  devices). If the snapshot is missing or old, ask the user to run network-snapshot first.
- Don't send device names, addresses, configs or versions to any outside service. The fetch
  step only asks public sources about products and CVE IDs.
- The report names real weaknesses on the user's network. Keep it local. Don't paste configs
  or credentials into the chat.
- Never change a score by hand. If a score looks wrong, find the input that is wrong (see
  `references/reading-results.md`) and tell the user.
- For each CVE, give the fixed version only if you can read it from the vendor advisory linked
  in `links.advisory`. Otherwise say "see the vendor advisory" and link it. Don't guess a fixed
  release.
- Every version match gets a call: **affected** (in `findings`), **unconfirmed** (in
  `unconfirmed`, with the check commands) or **not affected** (in `not_affected`, the appendix).
  Quote the call's `proof` when you explain it. Never turn an unconfirmed call into affected or
  not affected yourself: give the user the check commands instead.
- Untagged devices (no `criticality` or `exposure` in the inventory) are listed in every report
  under `untagged`, with a suggested tag and its evidence, or a question. Show the user each
  suggestion with its evidence and ask the question where there is no evidence. Never pick a
  criticality yourself, and never run `tag --write` before the user approves that exact tag.
- Every report opens with its coverage gaps: what the run could not get, each with the change that
  closes it, marked new or still open against the last run, plus the gaps fixed since. Give the
  user the gap's `fix` as written. Proposed snapshot profile commands are proposals: never run
  `profile --write` before the user approves that exact command, and never edit a network-snapshot
  profile by hand.

## Tags

Each inventory device can carry `criticality: essential|support|minimal` (how much the business
depends on it) and `exposure: public|internal`. Criticality moves a priority by at most one level
(`SCORING.md`). To set a tag the user approved, first show the change, then write it:

```
python <skill folder>/scripts/vulnscan.py tag --device D [--criticality C] [--exposure E] [--repo DIR]
python <skill folder>/scripts/vulnscan.py tag --device D [--criticality C] [--exposure E] --write
```

The inventory (`tag`) and the snapshot profiles (`profile`, below) are the only files this skill
changes, and only with `--write`. Comments and layout stay; if the edit can't be made safely it
writes nothing and says what to add by hand.

## Snapshot profile proposals

When a condition stays unconfirmed because no saved output shows it, the report proposes a show
command for the network-snapshot profile of that platform, with the exact command to apply it.
Show the user the proposal (which CVEs and devices it settles), then, only after they approve it:

```
python <skill folder>/scripts/vulnscan.py profile --platform P --add-command "show ..."           # shows the change
python <skill folder>/scripts/vulnscan.py profile --platform P --add-command "show ..." --write   # applies it
```

It accepts one read-only command (`show`, `get` or `display`) and adds it to the profile's
`commands`. Then the user runs network-snapshot again.

The snapshot profile is changed only with `--write`, like the inventory (Tags). Each `run` also
keeps the coverage-gap history in `<--out>/history/coverage-gaps.json` (default
`~/network-security/history/`, next to the reports) to compare runs.

## Run

```
python <skill folder>/scripts/vulnscan.py fetch [--repo ~/network-snapshots]
python <skill folder>/scripts/vulnscan.py run   [--repo ~/network-snapshots] [--events FILE ...] [--site S | --device D]
```

- `fetch` needs internet access and refreshes the advisory cache for the vendors in the
  inventory. Run it if the cache is missing or `run` says it is over 7 days old. The first
  fetch for a vendor takes several minutes (NVD allows 5 requests per 30 seconds without a
  key). If the user has an NVD API key, they can set `NVD_API_KEY` in their own shell. Never
  ask them for the key.
- `run` works offline. It prints a short JSON summary and writes the full report to
  `~/network-security/reports/`: `<date>.json` (the source of truth, also `last-report.json`),
  `<date>.md` and `<date>.html` (one self-contained file that opens offline in any browser).
  It also reads network-snapshot's own report of its last run (`<repo>/.snapshot/last-report.json`)
  for devices it could not reach and commands they rejected.
- Python 3.9+ with `pyyaml`. No other packages.

## Explain the report

Read `references/reading-results.md` before you write the summary for the user. It gives the
order to report in, what each JSON field means, and how to trace a score that looks wrong.

Then, for each vendor in the inventory, read its reference file. It says which snapshot files
the scan reads, which feature conditions it can confirm from the config, and what it cannot
see. Mention those limits when they affect a finding.

| Inventory `device_type` | Reference |
|---|---|
| `cisco_ios` (IOS, IOS-XE) | `references/cisco-ios-xe.md` |
| `cisco_asa` | `references/cisco-asa.md` |
| `fortinet` (FortiGate) | `references/fortinet.md` |
| `paloalto_panos` | `references/palo-alto.md` |
| `juniper_junos` | `references/juniper.md` |
| `aruba_aoscx`, `hp_procurve` (ArubaOS-Switch), `aruba_os` (ArubaOS 8 / AOS 10) | `references/hpe-aruba.md` |
| `sonicwall_sonicos` | `references/sonicwall.md` |
| `arista_eos`, `cisco_nxos`, `dell_os10`, `extreme_exos`, `huawei_vrp`, `nokia_sros` | `references/version-only.md` |

Other vendors (Check Point, SonicWall, Sophos, pfSense/OPNsense, Ubiquiti) are not covered
yet. Say so if the inventory has them.

How each finding gets its priority P1 to P4 and score (CISA BOD 26-04 and SSVC factors, NIST
SP 800-30 bands, the house rules): `SCORING.md`. The source behind every input:
`research/sources.md`.
