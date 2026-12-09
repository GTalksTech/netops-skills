# Cisco IOS and IOS-XE (`device_type: cisco_ios`)

Profile status for this scan: **lab-tested** on IOS-XE 17.16 (G Talks Tech lab v2, CML).
Classic IOS uses the same parser and is untested.

## IOS XE and classic IOS: told apart from `show version`

Both share the `cisco_ios` profile. The device facts' `os` says which one a device runs: **IOS XE**
when `show-version.txt` has "IOS XE", "IOS-XE" or "IOSXE" anywhere (16.x/17.x print "Cisco IOS
XE Software, Version"; 3.x print "IOS-XE Software" on the IOS line; CML's IOL images print
"[IOSXE]"), else **IOS** when it has "Cisco IOS Software" (`lib/devicefacts/platforms.yaml`,
`os:`).

- IOS XE is **lab-tested**: your affected and not-affected calls both stand (below).
- Classic IOS is **not lab-tested** (`by_os` in `settings/platforms.yaml`): the model judges it
  like IOS XE, its affected calls stand and a not-affected call is held as unconfirmed with its
  proof and the lead "looks not affected" (reason `not lab-tested`, issue #60).
  Cisco's CSAF and CVE.org name classic IOS "IOS", which `cna_product` matches; Cisco lists IOS
  releases one by one (15.2(7)E8), so they never collide with IOS XE's.
- Known limit: an ASR 1000 on IOS XE 3.x prints the IOSd release (15.4(3)S4) as its version;
  it is read as IOS XE (the line names IOS-XE) but asked of openVuln as `ios`, since the OS type
  there is told from the parenthesis in the version.

## What the scan reads

- Version and model: `show-version.txt` ("Cisco IOS XE Software, Version ..." or "Cisco IOS
  Software ... Version ...").
- Config: `show-running-config-view-full.txt`.
- Advisories, best source first (issue #23; each call names its source in `matched_by`):
  1. With the user's Cisco PSIRT key: Cisco's openVuln API, the data behind Cisco's Software
     Checker, asked once per IOS XE (`iosxe`) or IOS (`ios`) version in use (`17.09.04a` is sent
     as `17.9.4a`). It gives exact matching per release, Cisco's Security Impact Rating (the
     severity) and the first fixed releases (`first_fixed` on the device entry). Only the OS type
     and version string are sent.
  2. Cisco CSAF, one file per advisory from sec.cloudapps.cisco.com (www.cisco.com/.well-known
     answers 403 to scripts): every affected release listed one by one, the advisory's
     "Vulnerable Products", "Workarounds" and exploitation notes. No SIR and no fixed release:
     severity is then the CVSS score with its vector.
  3. CVE.org records ("Cisco IOS XE Software", "Cisco IOS Software"), CVE IDs found through NVD
     (`cisco:ios_xe`, `cisco:ios`).
  Cisco lists every affected release, so a rebuild letter matters: 17.09.04 is affected by
  CVE-2023-20198, 17.09.04a is not. Where openVuln and the CSAF (or CSAF and CVE.org) disagree on
  a version, the finding says so under `disagreements`. openVuln answers per advisory and the CSAF
  per CVE: when openVuln lists a release the CSAF rules out for one CVE of a bundled advisory, the
  CSAF's answer stands; against CVE.org's list alone, openVuln's answer is used; a release only the
  CSAF lists is kept as affected.
- The key: a free app at apiconsole.cisco.com (any Cisco.com account; type Service, grant Client
  Credentials, API "Cisco PSIRT openVuln API"), stored as the credentials
  `cisco-psirt-client-id` and `cisco-psirt-client-secret` through the shared lookup (environment
  `NETOPS_SECRET_CISCO_PSIRT_CLIENT_ID` / `_SECRET`, the inventory's credentials command, or
  `snapshot.py --set-credential`). Without it, the report closes with a tip saying so (Ways to
  improve this scan), shown once in chat too.

## Internet-facing

An interface faces the internet when it has a public IPv4 address or `ip nat outside`
(also covers a DHCP address from the ISP), is not shut down and is not in a management VRF.
IPv6 global addresses count only with a sign the interface is the outside (see `SCORING.md`).

## The call on each CVE

Every match is judged from Cisco's own advisory (ADR 0002; SKILL.md, Run, step 4): the script runs
the check commands Cisco gives in "Vulnerable Products" on the saved output (`show running-config`
with `| include`, `exclude`, `section` or `begin` from the saved config; any other show command only
from its own saved file) and you make the call, which the script accepts only when every quote
checks out word for word (judging-calls.md). The skill ships no condition of its own
for any advisory (issue #61): a match with no accepted call is unconfirmed, with its reason and
what closes it.

- **Affected**: Cisco's condition holds in the saved output, or Cisco names no condition. Proof:
  the version line, Cisco's sentence and the saved lines.
- **Not affected**: Cisco's own check shows the condition off. It leaves the findings for the
  appendix, with the check's output.
- **Unconfirmed**: not judged yet, the saved output lacks what the condition needs (the commands
  to add are listed), the advisory text could not be fetched, or the proof did not check out.

## General features read from the config

These are read for every IOS / IOS XE device (`lib/devicefacts/ios.py`). They never decide a
call: when a CVE's text names one that is on, the priority's exposure comes from whether that
feature faces the internet; and an unconfirmed call whose advisory gives no check command lists
the feature's generic check (`features` in `settings/platforms.yaml`).

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| Web UI (HTTP server) | `ip http server` or `ip http secure-server` | the device faces the internet and there is no `ip http access-class` |
| Smart Install | `vstack` (off with `no vstack`) | the device faces the internet |
| SNMP | any `snmp-server` line | a community has no ACL and the device faces the internet |
| IKE / IPsec VPN | any IKE or IPsec-with-IKE line (`crypto isakmp`, `ikev2`, `keyring`, `map`, `ipsec profile`, `tunnel protection ipsec`, GETVPN, EzVPN) | the device faces the internet |
| Remote Access SSL VPN | a `crypto ssl policy` without `shutdown` | the device faces the internet |

## Known limits

- Smart Install state is not in the config of every release. On a Catalyst switch with neither
  `vstack` nor `no vstack`, the feature is unknown. `show vstack config` on the switch settles it.
- Classic IOS shares this profile and its calls, but is untested.
- Each feature in the report carries the config lines that decided it. A feature is off by
  absence (no line turns it on) except Smart Install, which needs `no vstack` to be off.
- Without the PSIRT key the scan names no fixed release: Cisco's software checker (linked as
  `psirt` in the report) is the place to confirm one. With the key, the upgrade action names the
  first release on each train that fixes all of a version's CVEs.
- Cisco's CSAF names classic IOS "IOS" (CVE-2025-20352), which `cna_product` in
  `settings/platforms.yaml` does not match yet: classic IOS falls back to CVE.org for those.
