# Cisco IOS and IOS-XE (`device_type: cisco_ios`)

Profile status for this scan: **lab-tested** on IOS-XE 17.16 (G Talks Tech lab v2, CML).
Classic IOS uses the same parser and is untested.

## What the scan reads

- Version and model: `show-version.txt` ("Cisco IOS XE Software, Version ..." or "Cisco IOS
  Software ... Version ...").
- Config: `show-running-config-view-full.txt`.
- Advisories: CVE.org records for "Cisco IOS XE Software" and "Cisco IOS Software", CVE IDs
  found through NVD (`cisco:ios_xe`, `cisco:ios`). Cisco lists every affected release, so a
  rebuild letter matters: 17.09.04 is affected by CVE-2023-20198, 17.09.04a is not.

## Internet-facing

An interface faces the internet when it has a public IPv4 address or `ip nat outside`
(also covers a DHCP address from the ISP), is not shut down and is not in a management VRF.
IPv6 global addresses count only with a sign the interface is the outside (see `SCORING.md`).

## Feature conditions read from the config

When a CVE names one of these features, its exposure comes from the feature, not the device.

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
  `vstack` nor `no vstack`, the feature is unknown and a Smart Install CVE falls back to the
  device's exposure. `show vstack config` on the switch settles it.
- Each feature in the report carries the config lines that decided it. A feature is off by
  absence (no line turns it on) except Smart Install, which needs `no vstack` to be off.
- Cisco's software checker (linked as `psirt` in the report) is the place to confirm a fixed
  release. The scan does not name one.
