---
name: network-vuln-scan
description: Read-only vulnerability scan of routers, switches and firewalls from network-snapshot files. Matches each device's software version to published CVEs, checks whether the affected feature is on and internet-facing, and ranks what to patch first (CISA KEV, EPSS, exposure). Use for CVE reviews, vulnerability scans, or "what do I patch first".
---

# Network vulnerability scan

You run a bundled script, then explain its report. The script never touches a device. It reads:

1. **The snapshot repo** that network-snapshot keeps (the one chosen on first use, or
   `--network NAME` / `--repo PATH`; the run prints `Snapshot repo: <path> (network: <name>)`):
   each device's saved config and version output. Exit code 3 means something the scan needs is
   missing: give the user the `message` from the last line on stderr (JSON). When it names
   `/network-ops:network-setup`, start that skill, then run again. On `"error": "no_snapshot"`,
   offer to run network-snapshot first instead.
2. **A local advisory cache** (`advisories/` in the scan folder, below) built from public
   sources: CVE.org, NVD, CISA KEV, FIRST EPSS, Palo Alto's advisory JSON.
3. **Firewall threat logs.** A FortiGate with an API entry in the inventory has its IPS log read
   by network-snapshot over its REST API, GET only, and kept in the snapshot repo (FortiGate IPS
   log, below): no export needed. Exports the user gives you are still read (`--events`): PAN-OS
   threat log CSV, FMC intrusion event CSV, FortiGate IPS logs, Suricata/OPNsense eve.json, most
   SIEM CSV exports. Attempts only raise CVEs a device here is affected by (P1, targeted).

This skill does not audit configuration hardening or plan for end of support. Those are separate
skills (network-hardening-audit, network-lifecycle-check), not built yet. If the user asks for
them, say so. It only warns, in one line per device, when a device's release no longer receives
security fixes.

First time here? `/network-ops:network-setup` gets everything ready.

## Rules

- Read-only. Never configure a device and never connect to one yourself (no SSH, API or MCP calls
  to devices). The only device access is network-snapshot's own read-only script, which `run`
  starts itself after the user answers yes to its freshness or missing-output question (Missing
  output, below), or in unattended mode for a stale snapshot. It
  also holds the REST API reads: FMC for FTD versions (FMC and FTD, below) and a FortiGate's IPS
  log (FortiGate IPS log, below). `run` reads what it saved and contacts nothing.
- When `run` prints `"status": "question"`, ask the user its `question` word for word, then run
  the same command again with the flag of their answer, from `answers` (snapshot age: `yes` or
  `no`; scan folder: `keep`, or `another folder` with the folder they name in place of the
  placeholder; missing output: `yes` or `no`). Never answer it for them, and never add
  `--refresh-snapshot`, `--unattended`, `--scan-folder`, `--run-missing` or `--skip-missing` on
  your own. An answer the user wrote in their prompt (a headless run,
  `references/where-it-runs.md`) is their answer.
- Don't send device names, addresses, configs or versions to any outside service. The fetch
  step only asks public sources about products and CVE IDs.
- The report names real weaknesses on the user's network. Keep it local. Don't paste configs
  or credentials into the chat.
- Never change a score by hand. If a score looks wrong, find the input that is wrong (see
  `references/reading-results.md`) and tell the user.
- Give each device one upgrade target: `upgrade_to` in `upgrade_plan`, the release that fixes
  every affected CVE on it, with its per-CVE fixed releases as proof. For a CVE in
  `no_fixed_release`, give its workaround and say "see the vendor advisory" with the link. Never
  name a fixed release the report or the linked advisory does not give. Give its `upgrade_path`
  line (a step upgrade or hotfix with its source, or "check the vendor's upgrade guide"), never
  an upgrade procedure.
- Each CVE finding has `fix_options`: the vendor's workaround and the fixed release side by side,
  each with its cited trade-off, and `statement`, which says plainly when patching is the only fix.
  Give both options and their trade-offs; never write a trade-off the report does not hold.
- Every version match gets a call: **affected** (in `findings`), **unconfirmed** (in
  `unconfirmed`, with the check commands) or **not affected** (in `not_affected`, the appendix).
  CVEs whose affected ranges leave the running version out are listed per device in
  `not_affected_by_version` (appendix too, with the version line and ranges as proof).
  Quote the call's `proof` when you explain it. Never turn an unconfirmed call into affected or
  not affected yourself: give the user the check commands instead.
- The one way you make a call: when `run` prints `"status": "judge"`, read
  `references/judging-calls.md` and follow it. You write a cited call per CVE and device, and the
  script counts it only if every quote exists word for word. Never edit a report or
  `to-judge.json`, and never judge a CVE from memory.
- Untagged devices (no `criticality` or `exposure` in the inventory) are listed in every report
  under `untagged`, with a suggested tag and its evidence, or a question. Show the user each
  suggestion with its evidence and ask the question where there is no evidence. Never pick a
  criticality yourself, and never run `tag --write` before the user approves that exact tag.
- Every report opens with its coverage gaps: what the run could not get, each with the change that
  closes it, marked new or still open against the last run, plus the gaps fixed since. Give the
  user the gap's `fix` as written. Proposed snapshot profile commands are proposals: never run
  `profile --write` before the user approves that exact command, and never edit a network-snapshot
  profile by hand.

- Accepted risk is the user's decision. Never accept a CVE for them and never edit
  `vuln-exceptions.yaml` yourself; when they ask, draft the entry (Accepted risk, below) for them
  to add. Report the section's "Not applied" lines (rejected or expired entries) as written.

## Accepted risk

An affected CVE the user decides to accept goes in `vuln-exceptions.yaml` in the snapshot repo,
next to `inventory.yaml` (format: `vuln-exceptions.example.yaml` in this folder):

```yaml
- cve: CVE-2099-0101
  device: branch-sw-07        # or "*" for every device
  reason: SNMP only from the management subnet. Upgrade in the Q1 window.
  expires: 2027-02-01         # required
  owner: network team         # optional
```

The call leaves the findings, counts, top actions and upgrade plan and is listed under "Accepted
risk" (`accepted_risk` in the JSON) with its proof. An entry without an expiry or with a bad date
is rejected; an expired one stops applying. Both, and entries that match nothing, are listed under
"Not applied" (`exceptions`). The parked config checks' `exceptions.yaml` is a different file.

## Tags

Each inventory device can carry `criticality: essential|support|minimal` (how much the business
depends on it) and `exposure: public|internal`. Criticality moves a priority by at most one level
(`SCORING.md`). To set a tag the user approved, first show the change, then write it:

```
python <skill folder>/scripts/vulnscan.py tag --device D [--criticality C] [--exposure E] [--repo DIR]
python <skill folder>/scripts/vulnscan.py tag --device D [--criticality C] [--exposure E] --write
```

The inventory (`tag`) and the snapshot profiles (`profile`, below) are the only files this skill
changes, and only with `--write`, plus the inventory's `vuln_scan: scan_folder` when the user
answers the first-run question (Scan folder). Comments and layout stay; if the edit can't be made
safely it writes nothing and says what to add by hand.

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

## Missing output

When a call stays unconfirmed because the snapshot has no output of a vendor check command, an
interactive run's last pass asks (a `"status": "question"`, Rules) whether to run those exact
read-only commands now, listed per device in the question and in `commands`. Yes
(`--run-missing`): network-snapshot's own runner (`snapshot.py --run-commands`) runs only those
commands, show, get or display with no pipe that writes, saves the output with the snapshot and
commits it; the run then waits for your calls on the new output (`"status": "judge"`). No
(`--skip-missing`): nothing runs and the calls stay unconfirmed with the commands listed. A
scheduled run never asks and never runs them. After a yes, `missing_output.offers` gives each
command as a profile proposal (above: show it, apply only on approval) and as a pre-filled issue
for the project (`issue.body_file` and the `gh issue create` line): show both to the user; never
run either yourself. A refused command (`missing_output.refused`) is never run: give it as a
check by hand.

The snapshot profile is changed only with `--write`, like the inventory (Tags). Each `run` also
keeps the coverage-gap history in `history/coverage-gaps.json` in the scan folder, next to the
reports, to compare runs.

## Scan folder

The advisory cache, the model's saved calls, the reports and the run history live in one scan
folder per network, next to the snapshot repo and outside git (default: `~/network-snapshots`
gives `~/network-security`; another repo `<name>` gives `<name>-security` beside it). The first
interactive `run` asks where (a `"status": "question"`, Rules): the answer is
`--scan-folder "<folder>"`, saved in the inventory as `vuln_scan: scan_folder`, so every later run,
scheduled ones too, uses it. A folder inside the snapshot repo is refused (network-snapshot commits
it). Every run prints `scan_folder`: tell the user where the files went. `--out DIR` uses a folder
for one run only.

## Run

```
python <skill folder>/scripts/vulnscan.py run [--network NAME | --repo PATH] [--events FILE ...] [--site S | --device D]
```

One command does the whole scan, in this order:

1. **Snapshot age.** If the saved snapshot of any scanned device is older than the network's
   limit (default 24 hours), or its time is unknown, `run` scans nothing and prints the question
   to ask (Rules). Yes: `--refresh-snapshot` (it runs network-snapshot for the same site or
   device, then scans). No: `--keep-snapshot` (it scans the saved output and says how old it is).
   The limit is per network, in the snapshot repo's `inventory.yaml`:
   `vuln_scan: {snapshot_max_age_hours: 24}`.
2. **Advisory data**, refreshed on every run (needs HTTPS to the public sources). Offline, or a
   source down, it uses the last cache and the report says how old it is. `--offline` skips the
   refresh. The first fetch for a vendor
   takes several minutes (NVD allows 5 requests per 30 seconds without a key; Fortinet's advisories
   are read one at a time, 5 minutes or more, because its site refuses a client that asks fast).
   Run it in the background or with a long timeout. If it is cut off, or Fortinet refuses, run it
   again later: it goes on with the advisories still missing. If the user has an
   NVD API key, they can set `NVD_API_KEY` in their own shell. Never ask them for the key.
   With Cisco devices, a free Cisco PSIRT key makes Cisco matching exact and adds Cisco's own
   severity rating and first fixed releases. Each optional key that would help (PSIRT, NVD) is
   listed at the end of the report (Ways to improve this scan) and printed once, at the end of the
   summary of the first run it applies to (`setup_tips`). Pass a printed tip on as written; never
   ask for a key or handle it yourself: the user stores it (references/cisco-ios-xe.md).
   `fetch` alone (`vulnscan.py fetch [--repo DIR]`) refreshes the cache without scanning.
3. **The scan** itself, which never touches a device. It prints a short JSON summary and writes
   the full report to `reports/` in the scan folder: `<date>.json` (the source of truth, also
   `last-report.json`), `<date>.html` (one self-contained file that opens offline in any browser)
   and `<date>.xlsx`, a workbook to attach to a ticket (`<date>.csv` without `openpyxl`; the
   summary's `workbook` line says how to get the workbook). The HTML and JSON run in one order:
   coverage gaps, what changed, summary, upgrade plan, findings P1 to P4, accepted risk,
   unconfirmed, untagged devices, what the scan could not see, the not-affected appendix, and the
   ways to improve the scan. It also reads network-snapshot's own report of its last run
   (`<repo>/.snapshot/last-report.json`) for devices it could not reach and commands they
   rejected. Each report also says what changed since the last run (`changes`).

4. **Your calls** (every platform). For each version match whose vendor advisory
   text was fetched, the script runs the advisory's check commands on the saved output and writes the
   vendor's full condition text and the exact lines to `calls/to-judge.json` in the scan folder.
   When matches wait, the summary opens with `"status": "judge"`: follow
   `references/judging-calls.md` (write your calls to `calls/calls.json`, then run the
   same command with `--judged`). Report to the user only after the pass that prints no
   `"status": "judge"` (a `--judged` pass waits once more for corrections or fix options). The
   script saves every call that passes its check (`calls/saved-calls.json`) and later runs reuse it
   while the advisory's revision and the evidence are unchanged; an unattended
   run never waits: a match not judged yet is unconfirmed at its worst-case priority. Every
   unconfirmed call on this path says why (`reason`) and what closes it. Only Cisco IOS XE and
   FortiOS are lab-tested: elsewhere your not-affected call is held as unconfirmed with its proof
   (reason `not lab-tested`); say so and how to report a wrong call (`lab_tested` in the report).
   The same pass hands you vendor support-dates pages to read when endoflife.date gives no
   end-of-security-support date for a running release (`end_of_support` in `to-judge.json`,
   same reference file); with no date from either, the device is a coverage gap. It also asks
   for each CVE's fix-option trade-offs and, once the upgrade targets stand, each move's
   upgrade-path page (`fix_options` in `to-judge.json`, same reference file).

Answer follow-up questions from the printed summary and one finding at a time:
`vulnscan.py finding --id CVE-ID [--device NAME] [--repo DIR]` prints that CVE's calls from the
scan folder's last report.
Never load the whole report JSON into the conversation (references/reading-results.md).

Python 3.9+ with `pyyaml` (`--refresh-snapshot` uses network-snapshot's packages). Optional:
`openpyxl` for the Excel workbook; without it the run writes a CSV. Install it only if the user
agrees.

## Unattended runs

A scheduled scan is this same script with `run --unattended`, needing no AI harness on that
machine. It asks nothing and never waits for input: a stale snapshot is refreshed by
network-snapshot (with no terminal attached), a failed refresh or advisory fetch is noted and the
scan goes on with the saved data. It refreshes the advisories, matches versions, sets priorities
and reuses the saved calls; a new match (or one whose advisory or evidence changed) is unconfirmed,
not judged yet, at its worst-case priority until the skill runs in a harness, which judges it
(headless on a server too: `references/where-it-runs.md`).
The report opens with what changed since the last run, new matches not judged yet included. It
never writes a tag or a profile change, never runs a missing-output command (they stay listed with
their calls), and never asks where the scan folder is: with none chosen
yet it uses the default next to the snapshot repo (Scan folder).

A scheduled run never prompts, so it names its snapshot repo: `--network NAME` or `--repo PATH`,
never the default, which can change. When the user asks how to schedule the scan, show them the
exact line for their system, with the skill folder and their network filled in. Create the scheduled task only if they then ask
you to; never on your own:

- Linux or macOS cron, every day at 06:00:
  `0 6 * * * python3 <skill folder>/scripts/vulnscan.py run --unattended --network NAME`
- Windows Task Scheduler: `schtasks /Create /SC DAILY /ST 06:00 /TN network-vuln-scan /TR
  "py <skill folder>\scripts\vulnscan.py run --unattended --network NAME"`

Passwords must be readable with no one logged in: an environment variable
`NETOPS_SECRET_<NAME>` or a vault `credentials: command:` (plugin README, Credentials), since an OS
keychain may be locked for a scheduled job. A device whose password can't be found shows up as a
coverage gap, never as a prompt. To read a scheduled run's results, open
`reports/last-report.json` in the scan folder and start with `changes`.

## Where it runs, signing in, optional keys

When the user asks where the skill runs (CLI, desktop app, VS Code, cloud), how to sign in, how
to make the judging fully automatic on a server (`claude -p` with an API key), or what the Cisco
PSIRT and NVD keys add and how to get them, read `references/where-it-runs.md` and give them the
part that fits.

## Share a report or file a wrong call

When the user wants to share results, or thinks a call is wrong, run the sanitize export
(`references/bug-report.md`). It writes a sanitized copy of the report and, with `--cve`, a GitHub
issue body ready to paste, with device names, addresses, serials, usernames and secrets replaced:

```
python <skill folder>/scripts/sanitize.py --cve CVE-ID --device NAME --expected "..." --model "..." --harness "..."
```

`--expected` is the user's words. `--model` and `--harness` are the AI model and agent harness the
user ran the skill with: ask, never guess. Tell the user to read the files before sharing; never
file the issue for them.

## Explain the report

Read `references/reading-results.md` before you write the summary for the user. It gives the
order to report in, what each JSON field means, and how to trace a score that looks wrong.

Then, for each vendor in the inventory, read its reference file. It says which snapshot files
the scan reads, which general features it reads from the config, and what it cannot
see. Mention those limits when they affect a finding.

| Inventory `device_type` | Reference |
|---|---|
| `cisco_ios` (IOS, IOS-XE) | `references/cisco-ios-xe.md` |
| `cisco_asa` | `references/cisco-asa.md` |
| FTD, through the inventory's `fmc:` entries (`cisco_ftd`) | `references/cisco-ftd.md` |
| `cisco_nxos`, `cisco_xr`, `cisco_ise` | `references/cisco-nxos-xr-ise.md` |
| `fortinet` (FortiGate) | `references/fortinet.md` |
| `paloalto_panos` | `references/palo-alto.md` |
| `juniper_junos` | `references/juniper.md` |
| `aruba_aoscx`, `hp_procurve` (ArubaOS-Switch), `aruba_os` (ArubaOS 8 / AOS 10) | `references/hpe-aruba.md` |
| `sonicwall_sonicos` | `references/sonicwall.md` |
| `checkpoint_gaia` | `references/checkpoint.md` |
| `arista_eos`, `dell_os10`, `extreme_exos`, `huawei_vrp`, `nokia_sros` | `references/version-only.md` |

### FMC and FTD

FTD firewalls are not snapshotted: list each Firewall Management Center under `fmc:` in
`inventory.yaml` (name, host, site, username, optional credential; format in
`references/cisco-ftd.md`). Every network-snapshot run asks each FMC for its FTD device records
over the REST API, one token request then GETs only, with a dedicated read-only API user whose
password is stored like a device password, and commits them with the snapshot. Never ask the
user for that password. `run` reads those records: the FTDs appear as devices (`cisco_ftd`,
every match unconfirmed); an FMC network-snapshot could not read is a coverage gap with its fix.

### FortiGate IPS log

A `fortinet` device declares its REST API in `inventory.yaml` with `api_credential: <name>` (the
stored REST API key's name in the shared credential lookup) and, when needed, `api_host`,
`api_port`, `ca_file`, `verify_tls: false` (lab only), `api_log_source` (disk, memory,
fortianalyzer, forticloud) and `api_vdom`. Setup, with the API user's read-only profile, is in
`references/fortinet.md`. Every network-snapshot run reads the IPS log since its last good read
(the first: the last 7 days) and keeps 30 days of it in the snapshot repo, outside git. `run`
keeps only the entries that name a CVE a device here is affected by, matched by a CVE in the
entry or the IPS signature Fortinet's advisory names. Each becomes `EV-TARGETS-VULNERABLE` at
P1 with its log entries (time, attack name and ID, source, target, action) as evidence, for as
long as network-snapshot keeps them. A FortiGate with no `api_credential`, no stored key, or an
API that refused or could not be reached is a coverage gap with its fix. Never ask the user for
the key and never call the FortiGate API yourself.

Other vendors (Sophos, pfSense/OPNsense, Ubiquiti) are not covered
yet. Say so if the inventory has them.

How each finding gets its priority P1 to P4 and score (CISA BOD 26-04 and SSVC factors, NIST
SP 800-30 bands, the house rules): `SCORING.md`. Each vendor's advisory sources, in the order
they are read and what each provides: `settings/sources.yaml`. The research behind them:
`research/sources.md`.
