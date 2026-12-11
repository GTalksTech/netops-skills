# HPE Aruba Networking: AOS-CX, ArubaOS-Switch, ArubaOS 8 and AOS 10

`device_type`: `aruba_aoscx` (AOS-CX switches), `hp_procurve` (ArubaOS-Switch, formerly ProVision /
ProCurve: 2530, 2930, 3810, 5400R), `aruba_os` (ArubaOS 8 and AOS 10 Mobility Conductors,
Controllers, Gateways and Instant APs).

Profile status for this scan: **untested** (no config reader; run on recorded advisories and sample
version output only).

## What the scan reads

- Version: `show-version.txt`. AOS-CX `Version : FL.10.13.1090`, ArubaOS-Switch the image line
  (`WC.16.10.0012`), ArubaOS `ArubaOS (MODEL: 7205), Version 8.10.0.12`.
- Advisories: HPE's own CSAF first (`advisory_source: hpe_aruba_csaf`), one file per advisory
  (ARUBA-PSA-2023-013, HPESBNW05134), found through `csaf.arubanetworking.hpe.com/index.txt` from
  the advisory the CVE.org record links to. Only the CSAF `known_affected` ranges count. A range
  the scan cannot read exactly, or no CSAF, falls back to the CVE.org record (then NVD CPE data).
  Each call names its source in `matched_by`. The CSAF also gives HPE's severity for the CVE
  (`vendor_severity`), the workaround and the advisory's "Affected Products" text, shown as the
  condition.
- ArubaOS-Switch train prefixes: HPE writes `KB/WC/YA/YB/YC.16.11.0012`. The scan splits the
  hardware trains from the number and matches the number only on those trains: a `WB.16.10.0024`
  switch is not caught by a range written for `KB/WC/...16.10`. `A.15.16` names no train.
- End of Maintenance: newer advisories say EoM releases are "presumed to be affected". A release
  on a train the advisory does not list, older than the newest train it affects, is matched, and
  `matched_by` says "release train not listed: HPE presumes End of Maintenance releases affected".
  A newer, unlisted train is not.

## Calls: the model's, not lab-tested

The model running the skill judges every version match from HPE's advisory text (the CSAF's Details
for the CVE, its Affected and Unaffected Products notes and its workaround, whole, with hard-wrapped
lines joined) with the evidence the script gathers (`judging-calls.md`). None of the three is lab-tested, so an **affected** call stands and a **not affected** call is held as **unconfirmed**
(reason `not lab-tested`) with its proof and the lead "looks not affected". Until the model has
judged a match it is unconfirmed (not judged yet). Unconfirmed calls are ranked by the priority they
would have if confirmed (issue #60).

To check a call by hand:

| Condition | AOS-CX | ArubaOS-Switch | ArubaOS |
|---|---|---|---|
| Web / management interface | `show https-server` | `show running-config \| include web-management\|ip authorized-managers` | `show web-server profile` |
| No condition known | `show running-config` | `show running-config` | `show running-config` |

## Known limits

- HPE names the product "ArubaOS (AOS)" for controllers and Instant APs alike, so an AP-only CVE
  can match a controller (and the reverse). The condition text says which devices the advisory
  covers.
- CVE.org's copies of HPE records set `defaultStatus: affected`, which calls fixed releases
  affected; when the CSAF is down the fallback over-reports. The run's sources line says how many
  CVEs fell back, and the next fetch asks HPE again.
- ARUBA-PSA-2023-013 leaves ArubaOS-Switch 16.10 out of CVE-2023-39266's `known_affected` though
  its text lists it and its `fixed` names 16.10.0022; the scan follows the data, so a 16.10 switch
  is not matched for that CVE.
- No snapshot profile yet for ArubaOS wireless (`aruba_os`): the version file has to come from a
  network-snapshot profile or be saved by hand.
- The End of Maintenance presumption stays within the major version of the CVE's newest affected
  train (10.x for AOS-CX, 16.x for ArubaOS-Switch): ArubaOS-Switch 15.x is never presumed for a 16.x
  CVE.
- The CSAF `fixed` lists are not used to fill gaps in `known_affected`: HPE copies the whole
  advisory's fixes into each CVE (CVE-2025-37168 lists AOS-10 fixes though it is AOS-8 only).
- HPE's CVE.org copies (prose and `defaultStatus: affected`) call nearly every release affected, so
  `disagree` lists most unaffected HPE CVEs; it is noise for HPE until CVE.org's data improves.
