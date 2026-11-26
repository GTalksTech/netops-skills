# Fortinet FortiGate, FortiOS (`device_type: fortinet`)

Profile status for this scan: **lab-tested** on FortiOS 8.0 (G Talks Tech lab v2, CML).

## What the scan reads

- Version and model: `get-system-status.txt` ("Version: FortiGate-... v7.4.2,...").
- Config: `show.txt` (full `show` output; multi-VDOM configs are read across VDOMs).
- Advisories: Fortinet's own PSIRT CSAF first (`advisory_source: fortinet_csaf`), one file per
  FG-IR advisory, found through the FortiGuard RSS feed or, for older advisories, the CSAF link on
  the advisory page. Only the CSAF `known_affected` ranges count (`>=7.4.0|<=7.4.2`, `7.2.0`,
  `6.4 all versions`); Fortinet also lists whole trains as not affected. A range the scan cannot
  read exactly, or no CSAF at all, falls back to the CVE.org record (then NVD CPE data). CVE IDs
  are found through NVD (`fortinet:fortios`). Each call says which source listed the version
  (`matched_by`, for example `Fortinet PSIRT CSAF FG-IR-24-015`). The CSAF also gives Fortinet's
  severity word (kept as `vendor_severity`), the workaround text and the exploitation note.

## Calls: unconfirmed until full depth

FortiOS is at `depth: version` in `settings/platforms.yaml` (full depth is issue #34). Every
version match is **unconfirmed**, with the vendor's condition (`settings/conditions.yaml`, mapped
from the advisory), Fortinet's workaround and the commands to check it by hand. What the saved
config suggests (for example "SSL VPN looks on: SSL VPN listens on wan1") is shown in the proof
as a lead and in `lead` as the call full depth would make, never as the call itself.

| Condition | Check by hand |
|---|---|
| SSL VPN (sslvpnd) | `show vpn ssl settings` |
| Admin web interface (http/https) | `show system interface \| grep -f allowaccess` |
| FortiManager access (fgfm) | `show system interface \| grep -f allowaccess` |
| No condition known | `show` |

## Internet-facing

An interface faces the internet when it has `set role wan`, a public IP, or a name or alias
that reads like an internet link (wan1, outside, isp...). A zone faces the internet when one
of its members does or its name reads like an internet link. A down interface does not count.

## Feature conditions read from the config

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| SSL VPN (sslvpnd) | `config vpn ssl settings` with a `source-interface` and not `status disable` | a source interface faces the internet |
| Admin web interface | `set allowaccess` with `http` or `https` on any interface | that access is on an internet-facing interface |
| FortiManager access (fgfm) | `fgfm` in any interface's `allowaccess` | that access is on an internet-facing interface |

## Known limits

- A snapshot account with a non-super-admin profile sees only part of the config. The scan
  still reads interfaces and SSL VPN settings; check the run notes.
- Event exports: FortiGate IPS logs (type=utm subtype=ips) map attacks to CVEs.
