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

## Calls: full depth

FortiOS is at `depth: full` in `settings/platforms.yaml` (issue #34, proven on the lab FortiGate).
Every version match gets a call from the vendor's condition (`settings/conditions.yaml`, mapped
from the advisory) or, for an unmapped CVE, the feature its text names, read from `show.txt`:

- **affected**: a feature the condition names is on. Proof: the lines that turn it on.
- **not affected**: every feature it names is off. Proof: the lines that rule it out (every
  `set allowaccess` line for fgfm and the admin web interface; the `config vpn ssl settings`
  section for SSL VPN). Listed in the appendix only.
- **unconfirmed**: the saved output cannot show the feature (for example no
  `config vpn ssl settings` at all, which a restricted admin profile can hide), or the CVE names no
  condition the scan reads. Shown with Fortinet's workaround and the command to check it by hand:

| Condition | Check by hand |
|---|---|
| SSL VPN (sslvpnd) | `show vpn ssl settings` |
| Admin web interface (http/https) | `show system interface \| grep -f allowaccess` |
| FortiManager access (fgfm) | `show system interface \| grep -f allowaccess` |
| OSPF (ospfd) | `show router ospf`, `get router info ospf neighbor` |
| iBGP neighbor (bgpd) | `show router bgp`, `get router info bgp summary` |
| GCP OS Login (sshd, FortiGate-VM on Google Cloud) | `get system status`, then the VM's `enable-oslogin` metadata in Google Cloud |
| No condition known | `show` |

fgfm follows Fortinet's own workaround for the fgfmd flaw (FG-IR-24-036): remove `fgfm` from
every `allowaccess`, after which "connection will still be possible from FortiGate". So a
FortiGate that only connects out to its FortiManager (`config system central-management`) counts
as fgfm off.

## Internet-facing

An interface faces the internet when it has `set role wan`, a public IP, or a name or alias
that reads like an internet link (wan1, outside, isp...). A zone faces the internet when one
of its members does or its name reads like an internet link. A down interface does not count.

## Feature conditions read from the config

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| SSL VPN (sslvpnd) | `config vpn ssl settings` with a `source-interface` and not `status disable` (no such section in the saved output: unknown) | a source interface faces the internet |
| Admin web interface | `set allowaccess` with `http` or `https` on any interface | that access is on an internet-facing interface |
| FortiManager access (fgfm) | `fgfm` in any interface's `allowaccess` | that access is on an internet-facing interface |
| OSPF | `config router ospf` with an `area`, `network` or `ospf-interface` (no such section: unknown) | never (adjacent attack) |
| iBGP neighbor | `config router bgp` with a `neighbor` or `neighbor-group` whose `remote-as` is the local `as` (no such section: unknown) | never (a configured peer) |
| GCP OS Login | never in the config: always unknown | |

## Checked on the lab

Lab v2 FortiGate (FortiOS 8.0.1, CML), 2026-11-26, pinned in `tests/test_fortios_calls.py`: four
FortiOS CVEs list 8.0.1. CVE-2026-126256 (kernel, no condition) is affected. CVE-2026-126253
(OSPF) and CVE-2026-126254 (iBGP) are unconfirmed: the lab's `show` has no `config router`
section at all, though its neighbours run OSPF toward it, so the snapshot account most likely
cannot see routing. CVE-2026-126255 (GCP OS Login) is unconfirmed: a CML VM is not on Google Cloud, but no
saved output proves it.

## Known limits

- A snapshot account with a non-super-admin profile sees only part of the config. The scan
  still reads interfaces and SSL VPN settings; check the run notes. A section it cannot see (no
  `config router ...`, no `config vpn ssl settings`) makes that condition unknown, never off: give
  the account read access to routing and VPN (or a super-admin read-only profile) to settle it.
- OSPFv3 (`config router ospf6`) is not read.
- Event exports: FortiGate IPS logs (type=utm subtype=ips) map attacks to CVEs.
