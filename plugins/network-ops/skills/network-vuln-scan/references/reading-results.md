# Reading the scan results

## Contents

- Where to start
- Tell the user, in this order
- Fields on a finding
- Wrong score?

## Where to start

Read `last-report.json`, starting with `summary`: `counts` per deadline and `top_actions`, the
five to seven most important fixes, already grouped by fix (one upgrade per software version
clears every CVE on it). Lead with those actions instead of rebuilding a list from `findings`.
Quote `counts_unique`, not `counts`.

Point the user to the HTML file (`report_html` in the run output) for the full picture: every
finding grouped by deadline, with its exposure reason and advisory link. In chat, keep to the
summary below.

## Tell the user, in this order

1. **One line on scope:** devices checked, advisory cache date, event window if any.
2. **Fix within 3 days + check for compromise** (score 90+). For each: what it is, which
   devices, and why it is urgent, in plain words (e.g. "CVE-2024-3400 on pa-fw-01: in CISA KEV,
   GlobalProtect is on the internet-facing interface, attempts seen in your logs, 20 not
   blocked"). Say plainly that "check for compromise" means looking for signs someone already
   got in (the vendor advisory usually lists indicators), not just patching.
3. **3 days, then 14 days:** follow `top_actions`, which already groups by fix; add a device
   detail only where the action line leaves it out.
4. **60 days and next upgrade:** counts plus one line each for the top few. Don't list every
   low finding unless asked.
5. **Unconfirmed** (`unconfirmed`): CVEs that match the version but whose condition the saved
   output cannot show. Name the top few by the deadline they would have if confirmed, the
   feature that is unknown, and the `check_commands` that settle it. Never call them affected
   or not affected yourself.
6. **What the scan couldn't see:** devices with no version found, platforms matched by
   version only, the `notes`, and anything marked "assumed".
7. **Not affected** (`not_affected`): only when asked ("why didn't it flag CVE-X?"): quote the
   call's `proof` (the config lines, or the missing line, that rule it out).

## Fields on a finding

- CVE findings (`type: cve`) list every affected device under `devices`, each with its own
  `score`, `deadline`, `inputs` (the four answers) and `why` (where each answer came from).
  The top-level score is the worst device's.
- `kev` is the CISA KEV entry, `epss` the FIRST EPSS score, `refs` the CVE record's links,
  `conditions` the vendor's wording of when the device is affected, `links` the CVE record
  (`cve`) and the vendor advisory (`advisory`).
- Each device entry has the call: `status` (`affected`, `unconfirmed` or `not affected`) and
  `proof`: `version` (the show line that gave the version), `version_match`, `condition` (one
  sentence: which feature is on, off or unknown, and how it was read) and `lines` (the config
  lines that decided it; empty when a feature is off because no line turns it on).
- Unconfirmed entries also have `unknown` (the features the saved output cannot show),
  `conditions` (the vendor's condition), `workaround` and `check_commands`. Their score and
  deadline are the ones they would have if confirmed.
- On a platform without full condition checks (every platform but `cisco_ios` for now), a CVE
  that names no feature the scan reads stays affected on version alone; its `proof.condition`
  says "version match only". Say so when you report it.
- `attacks_seen: true` means the user's own event exports show attempts at this CVE.
- Event findings (`type: event`): `EV-TARGETS-VULNERABLE` (attempts at a CVE a device here is
  affected by), `EV-NOT-BLOCKED`, `EV-SPIKE-SIGNATURE`, `EV-SPIKE-SOURCE`.
- `upgrade_plan`: per device, how many CVEs, how many in KEV, and the worst deadline, with the
  vendor page to find the fixed release.

## Fields on a device

Each entry under `devices` is the device facts the scan used, each with the lines that prove it:

- `version` and `model`, with `version_evidence` and `model_evidence` (the show line read).
- `internet_facing` and `exposure_reason`; `internet_interfaces` lists each internet-facing
  interface or zone with `why` and `evidence` (its config lines).
- `features`: per feature, `state` is `on`, `off` or `unknown`, with `evidence` and `detail`.
  `unknown` means the saved output cannot show it (a missing line, a config that did not parse).
  It is never read as off: a CVE is not affected only when every feature it names is known to be
  off. With one feature on it is affected; otherwise it is unconfirmed, scored on the device's
  exposure, with the command that would settle it.

## Wrong score?

The score comes from four inputs. Find the one that is wrong:

- **Exposure wrong** (a device that faces the internet shows as internal, or the reverse): add
  `exposure: public` or `exposure: internal` to that device in the inventory.
- **An internet link not recognised** (an outside zone named "PROVIDER1"): add the word to
  `internet_names` in `lib/devicefacts/naming.yaml` at the network-ops plugin root (shared by
  every network-ops skill).
- **A feature shown on or off wrongly:** the device's `features` entry shows the lines that
  decided it (`evidence`, `detail`). If they are wrong, the config reader for that platform needs a
  fix. Say so, and name the config lines it should have read.
- **Known exploited or automatable wrong:** these come from CISA KEV, the vendor advisory and
  CISA Vulnrichment (or the CVSS vector when CISA has no answer). Show the `why` entry and its
  source; never override it.
