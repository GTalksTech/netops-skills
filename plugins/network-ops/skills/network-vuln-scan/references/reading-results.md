# Reading the scan results

## Contents

- Where to start
- Report files
- Report layout
- Tell the user, in this order
- Changes since the last run
- Fields on a finding
- The upgrade plan
- Accepted risk
- Fields on a device
- Coverage gaps
- Wrong score?

## Where to start

Start from the short summary `run` prints: `counts_unique` per priority (P1 to P4; quote these,
not `counts`), `top_actions` (the five to seven most important fixes, already grouped by fix: one
upgrade per software version clears every CVE on it), `top`, `upgrade_to`, `unconfirmed` (how many
CVEs wait for a call), `coverage_gaps` and `notes`. Lead with the top actions instead of rebuilding
a list from the findings.

Never load the whole report JSON into the conversation: it can be large. For a follow-up on one
CVE ("why is CVE-X P1 on edge-01?", "why didn't it flag CVE-Y?"), pull that one finding:

```
python <skill folder>/scripts/vulnscan.py finding --id CVE-ID [--device NAME] [--repo DIR]
```

It prints each `matches` entry with its `section` (`findings`, `accepted_risk`, `unconfirmed`,
`not_affected`, `not_affected_by_version`) and the finding as the report holds it, with only that
device's call when `--device` is given; the fields are described below. No match: its `note` says
the advisory data has no version match for that ID on the devices scanned.

Point the user to the HTML file (`report_html`) for the full picture and to the workbook
(`report_xlsx`) to attach to a ticket. In chat, keep to the summary below.

## Report files

Every run writes, from the same data, to `reports/` in the scan folder (`scan_folder` in the run
output):

- `<date>.json`, also `last-report.json`: the source of truth, every call with its proof.
- `<date>.html`: one self-contained file that opens offline in any browser.
- `<date>.xlsx`: the workbook for a ticket. Sheets: Summary (counts, top actions, ways to improve),
  Findings (one row per CVE on each device: CVE, advisory and CVE record links, device, call, why with the cited
  lines, priority rule and drivers, fix options, upgrade target, sources), Upgrade plan and
  Unconfirmed (why, what closes it, check commands); each with filters. It needs the Python
  package `openpyxl`. Without it the run writes `<date>.csv` instead (the Findings and Unconfirmed
  rows, a `Call` column to tell them apart) and prints `workbook`: pass that line on as written.
  Install the package only if the user agrees.

## Report layout

The HTML and JSON reports share one order, the order of the sections below (the JSON's
top-level keys follow it, after the run's own facts: `kind`, `generated`, `mode`, `snapshot`,
`advisory_cache`...):

1. Coverage gaps (`coverage`).
2. Changed since the last run (`changes`). An unattended report opens with it.
3. Summary by priority (`summary`, `counts`, `counts_unique`), with the top actions.
4. Upgrade plan (`upgrade_plan`, `end_of_security_support`): one target per device.
5. Findings P1 to P4 (`findings`, `findings_unique`).
6. Accepted risk (`accepted_risk`, `exceptions`), only when `vuln-exceptions.yaml` exists.
7. Unconfirmed (`unconfirmed`), ranked by the priority each would have if confirmed.
8. Untagged devices (`untagged`).
9. What the scan could not see (`notes`).
10. Appendix: not affected (`not_affected`, then `not_affected_by_version`).
11. Ways to improve this scan (`setup_tips`): the optional keys (Cisco PSIRT, NVD) that would
    make the next run better, each with what it adds (`text`) and how to set it up (`fix`).

The per-device facts (`devices`) and the rest follow the appendix in the JSON.

## Tell the user, in this order

1. **One line on scope:** devices checked, advisory cache date and age (`advisory_cache.age_days`;
   say when it was not refreshed this run and why, from `refresh_error`), snapshot age
   (`snapshot_freshness`: `oldest`, `age_hours`, and `decision`: `fresh`, `kept`, `refreshed` or
   `refresh failed`), event window if any, and where the scan data went (`scan_folder.path`).
   For an unattended report (`mode: unattended`), lead
   with `changes.lines` (what changed since the last run) before anything else.
2. **Coverage gaps** (`coverage`): the gaps marked `new`, each with its `fix` as written, a count of those `still open`, and the
   gaps `fixed` since the last run. If `coverage.proposals` is not empty, name each proposed
   show command, what it settles, and ask whether to apply it (SKILL.md, Snapshot profile
   proposals).
3. **P1, fix now** (score 96-100): actively exploited and reachable from the internet, or
   targeted in the user's own logs. For each: what it is, which devices, and its `rule` in plain
   words (e.g. "CVE-2024-3400 on pa-fw-01: in CISA KEV, GlobalProtect is on the internet-facing
   interface, attempts seen in your logs, 20 not blocked"). For an actively exploited P1, say
   the device should also be checked for signs someone already got in (the vendor advisory
   usually lists indicators), not just patched.
4. **P2, then P3:** follow `top_actions`, which already groups by fix; add a device detail only
   where the action line leaves it out. For each upgrade, give the target release from
   `upgrade_plan` (below) and any end-of-security-support warning.
5. **P4:** counts plus one line each for the top few. Don't list every low finding unless asked.
   Then, if `accepted_risk` is not empty, one line: how many CVE calls are accepted and the
   nearest expiry; and each `exceptions` entry not applied (rejected, expired, unused) as the
   report words it.
6. **Unconfirmed** (`unconfirmed`): CVEs that match the version with no proven call. Name the
   top few by the priority they would have if confirmed, why each is unconfirmed and what
   closes it (`reason.text`, `reason.closes`; else the feature that is unknown and the
   `check_commands`). Give a `lead` as a lead ("looks not affected, not verified"), never as
   the call. Never call them affected or not affected yourself.
7. **Untagged devices** (`untagged`): name them. For each, show the suggested tag with its `why`
   and `evidence`, and ask the `ask` question where there is no suggestion. Offer to set the tags
   the user approves (SKILL.md, Tags); never choose a criticality for them.
8. **What the scan couldn't see:** devices with no version found, platforms matched by
   version only, the `notes`, and anything marked "assumed".
9. **Not affected** (`not_affected`): only when asked ("why didn't it flag CVE-X?"): pull the
   CVE with `finding` (Where to start) and quote the call's `proof` (the config lines, or the missing line, that rule it out). A CVE the advisory
   data lists for the platform but whose affected ranges leave the running version out is in
   `not_affected_by_version` instead: one entry per device (`device`, `version`,
   `version_evidence`: the version line, `count`) with every such CVE under `cves` (`id`,
   `ruled_out_by`: the version data that decided, `affected`: its ranges in words, those on the
   running train when there are many, `links`). Quote the version line and the ranges. The list can
   be long, so the HTML keeps it compact: a collapsed table per device (CVE, affected ranges,
   source); only the JSON is the full proof. A CVE in neither list was not in the advisory data for the platform (or had no
   version data: `devices[].cve_stats.no_version_data`).
10. **Ways to improve this scan:** when the run's summary carries `setup_tips`, end with each tip
   as written (`text`, then `fix`). The summary prints a tip once, on the first run it applies to;
   later runs only list it at the end of the report. Never ask for a key or handle it yourself:
   the user stores it.

## Changes since the last run

`changes` compares each device with the last run that scanned it (kept in
`history/last-calls.json` in the scan folder, so a site or device run hides nothing from the next full run):
`new` (CVEs now affecting a device, with `was`: the earlier call), `not_judged` (new matches, or
matches whose advisory or evidence changed, that no model has judged yet: unconfirmed at their
worst-case priority until the skill runs in a harness), `resolved` (no longer affecting
it, with `now`), `priority_changed`, `versions` (software changed), `coverage` (gaps new and fixed)
and `lines` (the same in words). Only devices with a version read in both runs are compared
(`compared`); `not_compared`, `devices_added` and `cves_not_compared` are listed apart. On the
first run, `previous_run` is null. A CVE in `resolved` after a `versions` change was fixed by the upgrade;
without one, check `now` (`not affected`: the condition is off now).

## Fields on a finding

- CVE findings (`type: cve`) are one per CVE and priority: a CVE that is P1 on one device and P2
  on two is two findings, one under P1 with that device and one under P2 with the other two, so
  `counts` and the report sections follow each device's own priority. Each lists its affected
  devices under `devices`, each with its own
  `priority` (P1 to P4), `score` (0-100, orders findings inside a priority), `rule` (the rule
  that set the priority, in words), `drivers` (exposure, exploitation, automatable, technical
  impact), `inputs` (the answers: `publicly_exposed`, `actively_exploited`, `targeted`,
  `automatable`, `technical_impact`, `criticality`) and `why` (where each answer came from, plus
  `severity`: the severity used, and `criticality`: the inventory tag). The top-level priority
  and score are the worst device's. A `rule` ending "(raised to ...)", "(lowered to ...)" or
  "(kept at P1 ...)" was moved, or held, by the device's asset criticality (SCORING.md).
- `epss_percentile` only breaks ties between findings with the same priority and score. Never
  present EPSS as a reason for a priority.
- `severity` is how bad the vulnerability is in the vendor's product: the vendor's own rating
  when it publishes one (`basis: vendor`, `source` names it, such as Cisco's SIR from openVuln,
  Fortinet's, Palo Alto's, HPE's or SonicWall's rating), else the rating of the CVSS score
  (`basis: cvss`), always with the CVSS `vector` when there is one. Say which it is. Severity sets
  only the score inside a priority, never the priority.
- `disagreements` lists where the advisory sources differ: `about: severity` (the vendor's rating
  against its CVSS band, or the vendor's CVSS score against CVE.org's) and `about: versions` (with
  the `devices`: Cisco's openVuln against the CSAF, a vendor against CVE.org's copy). Each says
  which answer the scan used. Mention them when you report the CVE; the report prints them as
  "Sources disagree on ...".
- A device entry can carry `first_fixed`: the first fixed releases Cisco's Software Checker gives
  for that device's version (Cisco, with the PSIRT key only). The upgrade plan uses them.
- `kev` is the CISA KEV entry, `epss` the FIRST EPSS score, `refs` the CVE record's links,
  `conditions` the vendor's wording of when the device is affected, `links` the CVE record
  (`cve`) and the vendor advisory (`advisory`).
- Each device entry has the call: `status` (`affected`, `unconfirmed` or `not affected`) and
  `proof`: `version` (the show line that gave the version), `version_match`, `condition` (one
  sentence: which feature is on, off or unknown, and how it was read) and `lines` (the config
  lines that decided it; empty when a feature is off because no line turns it on).
- A call you made and the script accepted (SKILL.md, Run, step 4) has `proof.basis`
  starting "model call" and, in `proof`: `vendor_quote` (the vendor's sentence, with the advisory
  section it is from), `evidence` (saved lines, each with file and line), `checks` (the vendor's
  check commands the call rests on, with what each printed), `no_condition`, `reasoning` and
  `sources` (where each field came from). `model_call.state` on an entry: `accepted`, or why your
  call is not used (`waiting`, `stale`, `rejected` with `problems`, `source not fetched`,
  `lead only`); the entry is then unconfirmed. Top-level `model_calls` has the counts and the
  rejected calls.
- An unconfirmed entry on that path (Cisco IOS XE and FortiOS today) has `reason`: `code`, `text` (one plain
  sentence) and `closes` (what closes it). The four codes on this path: `not judged` (no model has judged it
  on this evidence: run the skill in a harness), `output missing` (the saved output lacks what
  the condition needs; `reason.commands` are the check commands to add to the snapshot; the
  top-level `missing_output` lists the commands per device, the user's answer (`decision`), what
  network-snapshot ran (`ran`) and the profile and issue `offers`),
  `source not fetched` (the script could not fetch the advisory) and `proof not verified` (your
  call failed the quote check twice). It is ranked on the device's own exposure, the worst case.
  `reason.gap: true` on `source not fetched` means your web fetch gave no call either: the source
  is then listed in the coverage gaps.
- `lead` on such an entry is what the reasoning suggests (`affected` or `not affected`), with
  `lead_reasoning` and `lead_basis` ("the model's reasoning, with no verified source" after a
  failed quote check or an unfetched source). A lead is never the call: a `not affected` lead
  does not take the CVE off the list.
- Unconfirmed entries also have `unknown` (the features the saved output cannot show),
  `conditions` (the vendor's condition), `workaround` and `check_commands`. Their priority and
  score are the ones they would have if confirmed.
- The model judges on every platform. Only Cisco IOS XE and Fortinet FortiOS are lab-tested
  (`lab_tested` in the report: `platforms`, the platforms of this run that are not, how many
  calls were `held`, and `report_wrong_call`). Elsewhere an affected call stands and a
  not-affected call is held: unconfirmed with `reason.code` `not lab-tested`, `lead: not affected`,
  `model_call.state: held` and its full `proof` (checked word for word). Say the platform is not
  lab-tested yet, show the proof, and tell the user how to report a wrong call.
- A cached record from before the scan kept the vendor's text is not judged yet: its
  `proof.condition` starts "not judged yet: the advisory cache holds no vendor advisory text".
  An online run fetches the text.
- `attacks_seen: true` (and `inputs.targeted`) means the user's own event exports show
  attempts at this CVE: targeted, so P1.
- Event findings (`type: event`): `EV-TARGETS-VULNERABLE` (attempts at a CVE a device here is
  affected by), `EV-NOT-BLOCKED`, `EV-SPIKE-SIGNATURE`, `EV-SPIKE-SOURCE`.
- Each device entry also has `fixed_releases`: the releases newer than the running one that fix
  this CVE per the advisory data (the earliest on each train), from the Software Checker's
  `first_fixed` where Cisco gave it, else from the releases the advisories name where an affected
  range ends, each checked against this CVE's own version data. Empty: the data names none.
- A CVE finding's `workaround` is the vendor's workaround text (null when the record has none).

## The upgrade plan

`upgrade_plan` has one row per device with an affected CVE (unconfirmed CVEs are not counted):
`cves`, `kev`, `by_priority`, `worst`, and one upgrade target:

- `upgrade_to`: the one release that fixes every affected CVE that has a fixed release, never
  older than the running release. A train still getting security fixes is chosen over one with no
  known date, and that over one past its end; `upgrade_to_past_support: true` means
  only past trains fix them all. `clears` is how many CVEs it fixes; `upgrade_options` is the
  earliest release on each train that would also fix them all. Null when the data names no fixed
  release, or no single release fixes them all.
- `fixed_per_cve`: the proof, per CVE, the `fixed_releases` above.
- `no_fixed_release`: each CVE the data names no fixed release for, with its `workaround` and
  `advisory` link. Give the workaround, and say the fixed release has to be looked up at
  `check_fixed_release` (for Cisco without the PSIRT key, the Software Checker).
- `end_of_security_support`: set when the running release's train no longer receives security
  fixes. The date is looked up at run time: `via` says from where (endoflife.date, or the
  vendor's page read by the model), `looked_up` when, `source` the page. Say its `line` as
  written, with the lookup date it carries: no patch will come, so the device moves to a
  supported release or is replaced. `level` is `warning` or `critical`: a platform with one
  date (the end of security fixes) gets a warning once past it; one with two dates (FortiOS:
  end of engineering support, then end of support) gets a warning between them (no new
  releases; `critical_end` says when fixes end) and a critical line after the second
  (`fixes_ended: true`). The report and workbook head the line `Warning:` or `Critical:`, and a
  device's top action says "past end of security support" once fixes have ended. Dates are
  standard support; extended support contracts are not counted. The top-level `end_of_security_support` lists every such
  device, with or without an affected CVE. A device with no date from either source is a
  coverage gap (`end of security support not known`), never a guess.

Lead each upgrade with `upgrade_to` and what it clears; name the warning in the same line.
End-of-support planning as a whole is the later network-lifecycle-check skill, not this scan.

## Accepted risk

`accepted_risk` lists each affected CVE call the user accepted in `vuln-exceptions.yaml`: the CVE
finding over that one device (with its `priority`, `score` and `proof`, as in `findings`), its
`device`, and `accepted`: `reason`, `expires`, `owner`. These calls are not in `findings`, the
counts, `top_actions` or `upgrade_plan`. They are still affected: `changes` never lists them as
resolved. `exceptions` (null without the file) has `file`, `applied`, and the entries not applied:
`rejected` (with `problem`: a missing field, no expiry, a bad date or CVE ID), `expired` (with
`expires`) and `unused` (matched no affected call this run). Each is also in `notes`. Never move a
call in or out of accepted risk yourself: the user edits the file (SKILL.md, Accepted risk).

## Fields on a device

Each entry under `devices` is the device facts the scan used, each with the lines that prove it:

- `version` and `model`, with `version_evidence` and `model_evidence` (the show line read).
- `internet_facing` and `exposure_reason`; `internet_interfaces` lists each internet-facing
  interface or zone with `why` and `evidence` (its config lines).
- `criticality` and `tags` (`criticality`, `exposure`): the inventory tags, null when untagged.
  `exposure_from_config` says whether the config showed the exposure or it was assumed.
- `untagged` (top level): one entry per device missing a tag, with `missing` and `suggest`: per
  tag either `value`, `why` and `evidence` (the lines it rests on), or `value: null` and `ask`.
- `features`: per feature, `state` is `on`, `off` or `unknown`, with `evidence` and `detail`.
  `unknown` means the saved output cannot show it (a missing line, a config that did not parse).
  It is never read as off: a CVE is not affected only when every feature it names is known to be
  off. With one feature on it is affected; otherwise it is unconfirmed, scored on the device's
  exposure, with the command that would settle it.

## Coverage gaps

`coverage.gaps` lists what the run could not get. Each gap has `kind` (`unreachable`,
`no_snapshot`, `rejected`, `command_failed`, `output`, `parser`, `advisories`, `key`, `condition`,
`by_hand`), `devices` (empty: the whole run), `what`, `fix` (the change that closes it), `cves`
(the CVEs it leaves unconfirmed), `since` (`new` or `still open`) and `first_seen`. A `parser`
gap (`parser:<device>`) is a platform with no config reader: the config is not read, so the scan
is version only there and exposure comes from the inventory; its CVEs are listed on it. A gap with
`carried` comes from an earlier snapshot run: the last one did not try that device. A `condition`
gap with `proposal` names the show command that the snapshot profile lacks; `coverage.proposals`
groups them per profile and command, with `show` and `apply` (the approved command).
`coverage.fixed` lists the gaps closed since `coverage.previous_run`. The history is in
`coverage.history`; a run on one site or device leaves the other devices' gaps as they were.

## Wrong score?

The priority comes from the inputs. Find the one that is wrong:

- **Exposure wrong** (a device that faces the internet shows as internal, or the reverse): add
  `exposure: public` or `exposure: internal` to that device in the inventory.
- **Criticality wrong** (an essential device ranked like any other): set or fix its
  `criticality:` tag with the user's approval (SKILL.md, Tags).
- **An internet link not recognised** (an outside zone named "PROVIDER1"): add the word to
  `internet_names` in `lib/devicefacts/naming.yaml` at the network-ops plugin root (shared by
  every network-ops skill).
- **A feature shown on or off wrongly:** the device's `features` entry shows the lines that
  decided it (`evidence`, `detail`). If they are wrong, the config reader for that platform needs a
  fix. Say so, and name the config lines it should have read.
- **Actively exploited or automatable wrong:** these come from CISA KEV, the vendor advisory and
  CISA Vulnrichment (or the CVSS vector when CISA has no answer). Show the `why` entry and its
  source; never override it.
