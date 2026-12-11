# SonicWall firewalls, SonicOS (`device_type: sonicwall_sonicos`)

Profile status for this scan: **untested** (no config reader; run on recorded advisories and sample
version output only).

## What the scan reads

- Version: `show-version.txt`, SonicOS 7/8 `firmware-version "SonicOS 7.0.1-5035-R5175"` or
  SonicOS 6.5 `Firmware Version: SonicOS Enhanced 6.5.4.4-44n`. The build (`7.0.1-5035`) is the
  version; the `-R` release tag is dropped.
- Advisories: SonicWall's PSIRT JSON first (`advisory_source: sonicwall_psirt`): the advisory list
  maps each CVE to its SNWLID, the advisory detail gives the "affected products" table. CVE.org is
  the fallback; its records write versions as prose ("7.0.1-5035 and older versions"), read the
  same way. Each call names its source in `matched_by` (`SonicWall PSIRT SNWLID-2024-0015`).
- How the table is read: "X and older versions" runs from the start of X's major version (Gen6 is
  6.x, Gen7 7.x, Gen8 8.x), or from the train the cell names ("7.1.x ... of 7.1.x only"); a single
  build ("TZ80 Version 8.0.0-8035") is that build; "7.0.1 branch is not affected" is cut out. When
  the table has a vulnerability column, a row counts only for the CVEs it names. A cell with a
  version the scan cannot read sends the CVE to CVE.org instead.
- Severity: the CVE's own CVSS score from its section of the advisory, else the advisory's impact
  (`vendor_severity`). Exploitation: "potentially being exploited in the wild" counts; "not aware of
  active exploitation" does not.

## Calls: the model's, SonicOS not lab-tested

The model running the skill judges every version match from SonicWall's advisory text (the PSIRT
advisory's whole summary, one numbered part per CVE in an advisory that covers several, and its
workaround) with the evidence the script gathers (`judging-calls.md`). SonicOS is not lab-tested, so
an **affected** call stands and a **not affected** call is held as **unconfirmed** (reason `not
lab-tested`) with its proof and the lead "looks not affected". Until the model has judged a match it
is unconfirmed (not judged yet). Unconfirmed calls are ranked by the priority they would have if
confirmed (issue #60).

To check a call by hand:

| Condition | Check by hand |
|---|---|
| SSL VPN | web UI: Network > SSL VPN > Server Settings (SSL VPN status per zone) |
| Management access (HTTPS on an interface) | web UI: Network > System > Interfaces |
| No condition known | `show current-config` |

## Known limits

- The table names hardware models per row (Gen7 TZ, NSa, NSsp, NSv; cloud NSv editions); the scan
  matches on the build only, so a model-specific row can over-report.
- The SonicOS API needs a full admin; snapshots read the version over SSH. No network-snapshot
  profile exists yet for SonicOS.
