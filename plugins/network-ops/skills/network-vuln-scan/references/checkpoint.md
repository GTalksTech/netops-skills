# Check Point firewalls, Gaia (`device_type: checkpoint_gaia`)

Profile status for this scan: **untested** (no config reader; version and Jumbo Hotfix take reading
checked on the R82 lab VM recording and recorded advisories).

## What the scan reads

- Version: `show-version-all.txt` (`Product version Check Point Gaia R82`), with
  `management-server-vpn-communities.txt` (from the Management API, read-only) as fallback for the
  major version when `show-version-all.txt` is absent.
- Jumbo Hotfix take: read from saved clish output, never expert mode: `show-installer-cpinfo.txt`
  first (lines naming `JUMBO` with `Take: N`; `[CPUpdates]` autoupdate bundles are ignored), then
  `show-installer-packages-installed.txt` (`JUMBO..._T<N>` installed packages). When valid clish
  output lists no Jumbo Hotfix Accumulator (as on the R82 lab VM), the take is `0` (`R82 Take 0`).
  If neither file can be read (including when only Management API output exists, because the
  Management API returns only the major version), the scan keeps the major version without guessing
  a take and reports a coverage gap naming the read-only permission to grant.
- Advisories: Check Point's public Security Advisories index first
  (`advisory_source: checkpoint_advisories`, `getAllActive` JSON), with CVE.org as cross-check and
  fallback. Each call names its source in `matched_by`
  (`Check Point Security Advisories sk1000117`).
- How affected takes are read:
  - `"Prior to JHF Take N"` / `"Below take N"`: affected below Take N, fixed in Take N.
  - `"Take N and below"` / `"Take N or below"` / `"Take N or lower"`: affected through Take N (no
    fixed take is invented).
  - `"All"` (including EOS trains): every take of that release is affected.
  - `"No Jumbo"`: affected only when no Jumbo Hotfix is installed (Take 0).
  - `"None"`: explicitly not affected.
  - `"Details in SK"` or ambiguous bare numbers on Gaia rows fall back to CVE.org, whose Check Point
    CNA records write `"R82.10 with Jumbo Hotfix Take 43 or below"`.
  - Management-Server-only, Endpoint and Quantum Spark (`.x`) rows are not matched to a Gaia
    Security Gateway.

## Calls: the model's, Gaia not lab-tested

The model running the skill judges every version match from Check Point's advisory summary (or
CVE.org's description when falling back) with the saved snapshot output (`judging-calls.md`).
Check Point Gaia is not lab-tested for this scan, so an **affected** call stands and a
**not affected** call is held as **unconfirmed** (reason `not lab-tested`) with its proof and the
lead "looks not affected". Until the model has judged a match it is unconfirmed (not judged yet).
Unconfirmed calls are ranked by the priority they would have if confirmed (issue #60).

To check a call by hand:

| Condition | Check by hand |
|---|---|
| VPN / Mobile Access | `show vpn tunnels`, `show configuration`, and SmartConsole gateway blades |
| Gaia Portal / firewall web portals | `show configuration \| grep web` |
| Installed Jumbo Hotfix take | `show installer cpinfo` or `show installer packages installed` (clish, never expert mode) |

## Known limits

- Each advisory's SecureKnowledge (`sk`) article is read from its page data: the solution text is
  kept as the workaround, and the check commands it names are listed. When the index row says
  `Details in SK` or gives bare take numbers, the fixed Jumbo Hotfix takes the `sk` solution names
  (`Jumbo Hotfix Accumulator for R82 starting from Take 126`, or the older `The fix is included in
  these Jumbo Hotfix Accumulators` table) are used for those releases, and for releases the index
  does not list. Rows the index states plainly stand: `All` on an end-of-support release means every
  take. Where the article fixes a later take than the index range ends at, the range
  runs up to that take; where they disagree, the wider range is kept (the index has had takes swapped
  between releases). A release the index leaves out but the article has a hotfix for is affected
  (R80.40 for CVE-2024-24919). One that is skipped by both, other than a release newer than the list, is
  never called not affected: it matches if CVE.org or NVD lists it, else the report names the CVE in a
  coverage gap.
  If a release is unreadable in both, the CVE falls back to CVE.org. If the `sk` page cannot be read, the index data
  is kept and the article is asked for again on the next fetch.
- The Management API returns the gateway's major version only and has no Jumbo Hotfix take field;
  clish read-only access with the `installer` feature (uid 0, shell `/etc/cli.sh`) is required for
  the take. See the `network-setup` skill's read-only account guide for the Gaia role and Management
  API setup (including Smart-1 Cloud).
- LivePatch bundles (`cplp list`, expert mode) are not read automatically; check the linked `sk`
  article if you use LivePatch instead of a Jumbo Hotfix Accumulator.
