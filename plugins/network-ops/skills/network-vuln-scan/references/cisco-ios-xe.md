# Cisco IOS and IOS-XE (`device_type: cisco_ios`)

Profile status for this scan: **lab-tested** on IOS-XE 17.16 (G Talks Tech lab v2, CML).
Classic IOS uses the same parser and is untested.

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
  `snapshot.py --set-credential`). Without it, every run opens with a setup tip saying so.

## Internet-facing

An interface faces the internet when it has a public IPv4 address or `ip nat outside`
(also covers a DHCP address from the ISP), is not shut down and is not in a management VRF.
IPv6 global addresses count only with a sign the interface is the outside (see `SCORING.md`).

## The call on each CVE

IOS-XE has full condition checks (`depth: full` in `settings/platforms.yaml`). Every CVE that
matches the version gets a call:

- **Affected**: a feature its condition names is on. Proof: the version line and the config
  lines that turn the feature on.
- **Not affected**: every feature it names is off. It leaves the findings for the appendix, with
  the lines that show it off (`no ip http server`) or the line that is missing (`no 'sdwan' line`).
- **Unconfirmed**: a feature it names cannot be read (no config saved, a config that did not
  parse, Smart Install with neither `vstack` nor `no vstack`), or the CVE names no condition the
  scan knows. Shown with the vendor's condition, workaround and the commands to check by hand.

The condition comes from `settings/conditions.yaml` when the CVE's advisory is listed there
(each entry cites the advisory), else from the feature keywords in `settings/platforms.yaml`.
An advisory listed with `features: []` names no configuration condition: every device on an
affected release is affected.

## Feature conditions read from the config

When a CVE names one of these features, the call and the exposure come from the feature, not
the device.

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| Web UI (HTTP server) | `ip http server` or `ip http secure-server` | the device faces the internet and there is no `ip http access-class` |
| Smart Install | `vstack` (off with `no vstack`) | the device faces the internet |
| SNMP | any `snmp-server` line | a community has no ACL and the device faces the internet |
| SD-WAN | `sdwan` | the device faces the internet |
| DHCP snooping | `ip dhcp snooping` | never (access-layer feature) |
| IOx | `iox` | the device faces the internet |
| IKE / IPsec VPN | `crypto isakmp ...` or `crypto ikev2 ...` | the device faces the internet |
| Remote Access SSL VPN | a `crypto ssl policy` without `shutdown` | the device faces the internet |
| Web Authentication | `ip admission name ... proxy http` or `parameter-map type webauth`, with the HTTP server on | as for the web UI |
| NBAR CAPWAP | `ip nbar classification tunneled-traffic capwap` | the device faces the internet |
| BEEP | a `beep listener` line | the device faces the internet |
| XMCP | `service-routing xmcp listen` | the device faces the internet |
| Meraki management | `meraki` or `service meraki` | the device faces the internet |

The conditions come from the "vulnerable products" section of Cisco's advisories
(`research/sources.md`, cisco-sa-feature-conditions).

## Known limits

- Smart Install state is not in the config of every release. On a Catalyst switch with neither
  `vstack` nor `no vstack`, the feature is unknown and a Smart Install CVE is unconfirmed.
  `show vstack config` on the switch settles it.
- Classic IOS shares this profile and its calls, but is untested.
- Each feature in the report carries the config lines that decided it. A feature is off by
  absence (no line turns it on) except Smart Install, which needs `no vstack` to be off.
- Without the PSIRT key the scan names no fixed release: Cisco's software checker (linked as
  `psirt` in the report) is the place to confirm one. With the key, the upgrade action names the
  first release on each train that fixes all of a version's CVEs.
- Cisco's CSAF names classic IOS "IOS" (CVE-2025-20352), which `cna_product` in
  `settings/platforms.yaml` does not match yet: classic IOS falls back to CVE.org for those.
