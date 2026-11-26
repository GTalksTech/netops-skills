# Reading the scan results

## Contents

- Where to start
- Tell the user, in this order
- Changes since the last run
- Fields on a finding
- Wrong score?

## Where to start

Read `last-report.json`, starting with `summary`: `counts` per priority (P1 to P4) and
`top_actions`, the five to seven most important fixes, already grouped by fix (one upgrade per software version
clears every CVE on it). Lead with those actions instead of rebuilding a list from `findings`.
Quote `counts_unique`, not `counts`.

Point the user to the HTML file (`report_html` in the run output) for the full picture: every
finding grouped by priority, with its exposure reason, the rule that set its priority and the
advisory link. In chat, keep to the
summary below.

## Tell the user, in this order

1. **One line on scope:** devices checked, advisory cache date and age (`advisory_cache.age_days`;
   say when it was not refreshed this run and why, from `refresh_error`), snapshot age
   (`snapshot_freshness`: `oldest`, `age_hours`, and `decision`: `fresh`, `kept`, `refreshed` or
   `refresh failed`), event window if any. For an unattended report (`mode: unattended`), lead
   with `changes.lines` (what changed since the last run) before anything else.
2. **Setup tips and coverage gaps** (`setup_tips`, `coverage`): any setup tip first. Then the
   gaps marked `new`, each with its `fix` as written, a count of those `still open`, and the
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
   where the action line leaves it out.
5. **P4:** counts plus one line each for the top few. Don't list every low finding unless asked.
6. **Unconfirmed** (`unconfirmed`): CVEs that match the version but whose condition the saved
   output cannot show. Name the top few by the priority they would have if confirmed, the
   feature that is unknown, and the `check_commands` that settle it. Never call them affected
   or not affected yourself.
7. **Untagged devices** (`untagged`): name them. For each, show the suggested tag with its `why`
   and `evidence`, and ask the `ask` question where there is no suggestion. Offer to set the tags
   the user approves (SKILL.md, Tags); never choose a criticality for them.
8. **What the scan couldn't see:** devices with no version found, platforms matched by
   version only, the `notes`, and anything marked "assumed".
9. **Not affected** (`not_affected`): only when asked ("why didn't it flag CVE-X?"): quote the
   call's `proof` (the config lines, or the missing line, that rule it out).

## Changes since the last run

`changes` compares each device with the last run that scanned it (kept in
`<--out>/history/last-calls.json`, so a site or device run hides nothing from the next full run):
`new` (CVEs now affecting a device, with `was`: the earlier call), `resolved` (no longer affecting
it, with `now`), `priority_changed`, `versions` (software changed), `coverage` (gaps new and fixed)
and `lines` (the same in words). Only devices with a version read in both runs are compared
(`compared`); `not_compared`, `devices_added` and `cves_not_compared` are listed apart. On the
first run, `previous_run` is null. A CVE in `resolved` after a `versions` change was fixed by the upgrade;
without one, check `now` (`not affected`: the condition is off now).

## Fields on a finding

- CVE findings (`type: cve`) list every affected device under `devices`, each with its own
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
  for that device's version (Cisco, with the PSIRT key only). Use them in the upgrade advice.
- `kev` is the CISA KEV entry, `epss` the FIRST EPSS score, `refs` the CVE record's links,
  `conditions` the vendor's wording of when the device is affected, `links` the CVE record
  (`cve`) and the vendor advisory (`advisory`).
- Each device entry has the call: `status` (`affected`, `unconfirmed` or `not affected`) and
  `proof`: `version` (the show line that gave the version), `version_match`, `condition` (one
  sentence: which feature is on, off or unknown, and how it was read) and `lines` (the config
  lines that decided it; empty when a feature is off because no line turns it on).
- Unconfirmed entries also have `unknown` (the features the saved output cannot show),
  `conditions` (the vendor's condition), `workaround` and `check_commands`. Their priority and
  score are the ones they would have if confirmed.
- On a platform without full condition checks (every platform but `cisco_ios` and `fortinet` for now), a CVE
  that names no feature the scan reads stays affected on version alone; its `proof.condition`
  says "version match only". Say so when you report it.
- `attacks_seen: true` (and `inputs.targeted`) means the user's own event exports show
  attempts at this CVE: targeted, so P1.
- Event findings (`type: event`): `EV-TARGETS-VULNERABLE` (attempts at a CVE a device here is
  affected by), `EV-NOT-BLOCKED`, `EV-SPIKE-SIGNATURE`, `EV-SPIKE-SOURCE`.
- `upgrade_plan`: per device, how many CVEs, how many in KEV, `by_priority` and the worst
  priority (`worst`), with the
  vendor page to find the fixed release.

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
`no_snapshot`, `rejected`, `command_failed`, `output`, `advisories`, `key`, `condition`,
`by_hand`), `devices` (empty: the whole run), `what`, `fix` (the change that closes it), `cves`
(the CVEs it leaves unconfirmed), `since` (`new` or `still open`) and `first_seen`. A gap with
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
