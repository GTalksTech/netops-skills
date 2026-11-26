# Fortinet FortiGate, FortiOS (`device_type: fortinet`)

Profile status for this scan: **lab-tested** on FortiOS 8.0 (G Talks Tech lab v2, CML).

## What the scan reads

- Version and model: `get-system-status.txt` ("Version: FortiGate-... v7.4.2,...").
- Config: `show.txt` (full `show` output; multi-VDOM configs are read across VDOMs).
- Advisories: CVE.org records for product "FortiOS", CVE IDs found through NVD
  (`fortinet:fortios`). Fortinet writes affected ranges as semantic versions ("7.4.0 through
  7.4.2"), which the scan compares exactly.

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
