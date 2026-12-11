# Cisco NX-OS, IOS XR and ISE (`cisco_nxos`, `cisco_xr`, `cisco_ise`)

Profile status for this scan: **untested** (written from Cisco docs, run on sample `show version`
output and recorded advisories only). No config reader for any of them yet.

The model running the skill judges every version match from Cisco's advisory text (the CSAF's
"Vulnerable Products" text, its check commands and workarounds, whole) with the evidence the script
gathers (`judging-calls.md`). None of the three is lab-tested, so an **affected** call stands
and a **not affected** call is held as **unconfirmed** (reason `not lab-tested`) with its proof and
the lead "looks not affected". Until the model has judged a match it is unconfirmed (not judged
yet). Unconfirmed calls are ranked by the priority they would have if confirmed (issue #60).

With no config reader, a condition needs the check command's own saved output; an advisory Cisco
says applies "regardless of device configuration" is affected on version alone once the model reads
that (`no_condition`). Classic IOS is not lab-tested either: see `cisco-ios-xe.md`.

Exposure: no config reader, so each device is **assumed internal** unless the inventory says
`exposure: public`. Tell the user to tag internet-facing devices.

| `device_type` | Version from `show-version.txt` | Advisory sources, best first | Profile in network-snapshot |
|---|---|---|---|
| `cisco_nxos` | `NXOS: version 9.3(8)` (older: `system: version`) | openVuln (`nxos`, with the PSIRT key), Cisco CSAF (every release listed), CVE.org "Cisco NX-OS Software" | yes |
| `cisco_xr` | `Cisco IOS XR Software, Version 7.9.2` (`6.5.3[Default]` reads as 6.5.3) | Cisco CSAF for the text, CVE.org for the releases ("Cisco IOS XR Software") | **none yet** |
| `cisco_ise` | `Version : 3.3.0.430` under "Cisco Identity Services Engine", plus the highest `Version : N` under "Cisco Identity Services Engine Patch": read as `3.3 Patch 2`, as Cisco writes it | Cisco CSAF for the text, CVE.org for the releases ("Cisco Identity Services Engine Software"), NVD as an application (`cpe:2.3:a:cisco:identity_services_engine`) | **none yet** |

- Cisco's Software Checker (openVuln) covers NX-OS but neither IOS XR nor ISE: the PSIRT key adds
  nothing for those, and the PSIRT key tip is not shown for them.
- Cisco's CSAF for IOS XR and ISE names the product only, with no release list. The scan takes
  Cisco's condition, workaround and exploitation text from it and the affected releases from
  CVE.org; such a call's `matched_by` reads "CVE.org (text from Cisco CSAF <advisory>)". A CVE
  whose CVE.org record lists no release (older IOS XR records say "n/a") falls back to NVD CPE
  data, else it is not matched: check the advisory's Fixed Software section by hand.
- IOS XR and ISE have no network-snapshot profile, so nothing saves their `show version` yet.
  Until one is added (in network-snapshot, from a device), the user can save the output by hand
  in `<repo>/<site>/<name>/show-version.txt` with `device_type: cisco_xr` or `cisco_ise` in the
  inventory.

## Check commands on an unconfirmed call

| Platform | Feature in the CVE text | Check |
|---|---|---|
| NX-OS | SNMP / NX-API / CDP / LLDP | `show running-config snmp`, `show feature \| include nxapi`, `show cdp global`, `show feature \| include lldp` |
| IOS XR | SNMP / BGP confederation / SSH | `show running-config snmp-server`, `show running-config router bgp \| include confederation`, `show running-config ssh` |
| ISE | admin portal / ERS API | the admin portal (Administration > System > Admin Access; Settings > API Settings) |

Any other CVE: `show running-config` (the advisory's Vulnerable Products section says what to look for).
