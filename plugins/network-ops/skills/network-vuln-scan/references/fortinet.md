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
- Advisory text: the CSAF carries no condition text, so the scan also reads the advisory page
  (`https://fortiguard.fortinet.com/psirt/FG-IR-YY-NNN`, once per advisory): the summary and
  notes as the condition, the workaround whole, each with its source. A page it cannot read
  leaves the versions in place and hands the advisory to your web fetch (lead only).

## Calls: yours, from the advisory page

FortiOS is at `calls: model` in `settings/platforms.yaml` (issue #59). For a match whose advisory
page was read, the script runs FortiOS check commands on the saved output and you make the call
(SKILL.md, Run, step 4). Until you do, the match is unconfirmed (`not judged`).

- Check commands come from the advisory: a `show` or `get` command Fortinet gives, kept as
  written, or one the script builds from a config example (`built: true`): each top-level
  `config <path>` block becomes `show <path> | grep -f <setting>` per setting it sets, or
  `show <path>` when it sets none. An advisory with no config in it has no check command.
- `show` and `show <path>` are answered from `show.txt` (the block at the top level, under
  `config global` or in each VDOM), with `| grep` and its `-i`, `-v`, `-f`, `-A`, `-B`, `-C`.
  Any other `show` or `get` command only from its own saved file. `diagnose` and `execute` are
  never run. `show full-configuration` is never answered from `show.txt`.
- A path `show.txt` has no block for, or not in every VDOM, gives no evidence (unset, or hidden
  from the snapshot account). The coverage gap proposes adding `show <path>` to the snapshot
  profile.
- `show` prints only what is set: a check that prints nothing never supports `not affected`, and
  a grep on a section lists as `unset` the entries where the setting is at its default.

A match whose record was cached before the page was read keeps the call below until the next
fetch reads it again (an online run does that first).

## Calls: full depth (records without the advisory text)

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

## IPS log over the REST API (targeted CVEs)

`run` reads each FortiGate's IPS log from its REST API, so attempts at a CVE a device here is
affected by become `EV-TARGETS-VULNERABLE` at P1 with the log entries as evidence. No export.

Inventory fields on the `fortinet` device:

```yaml
  - name: fw-01
    host: 192.0.2.1
    device_type: fortinet
    api_credential: fortigate-api-fw-01   # the stored REST API key's name (turns the read on)
    api_host: 192.0.2.1                   # optional: default host
    api_port: 443                         # optional: the admin HTTPS port (set system global admin-sport)
    ca_file: ~/certs/fw-ca.pem            # optional: the CA that signed the admin certificate
    verify_tls: false                     # lab only: a self-signed certificate is not checked
    api_log_source: disk                  # optional: disk, memory, fortianalyzer, forticloud
    api_vdom: root                        # optional: the VDOM whose log is read
```

Without `api_log_source` the scan asks `/api/v2/monitor/system/status`: disk when
`log_disk_status` is `available`, else memory.

What the scan sends, all GET with `Authorization: Bearer <key>`:
`/api/v2/monitor/system/status`, then `/api/v2/log/<source>/ips?rows=1000&start=N&filter=_metadata.timestamp>=<epoch ms>`.
The window starts at the FortiGate's own clock (`now`) of the last good read; the first read goes
back 7 days. Answers come newest first, `start` is 0-based, `total_lines` counts the filtered rows;
up to 50,000 rows a run (more: the report notes it). The key is read through the shared credential
lookup and never printed, logged or saved; redirects are never followed.

An entry counts when it names a CVE a device here is **affected** by (unconfirmed and not
affected do not), through: a CVE ID anywhere in the entry; the FortiGuard IPS signature name
Fortinet's advisory gives in its workaround (for example FG-IR-24-015 names the virtual patch
`HTTP.Chunk.Length.Invalid` for CVE-2024-21762, matched to the log's `attack`); or a signature ID
an advisory lists. Everything else is dropped. Matched entries are kept as evidence for 30 days in
`<out>/history/fortigate-logs.json`, so the P1 stays while the attempts are recent. The evidence
line: date, time and zone, FortiGate, `attack` (`attackid`), `srcip`, `dstip`, `action` (log ID
16384 fields, FortiOS Log Message Reference). An `--events` export of the same log still works.

### Create the read-only API user (FortiOS 8.0.1, lab-tested)

```
config system accprofile
    edit "vulnscan-ro"
        set loggrp read
        set netgrp read
    next
end
config system api-user
    edit "vulnscan-ro"
        set accprofile "vulnscan-ro"
        config trusthost
            edit 1
                set type ipv4-trusthost
                set ipv4-trusthost <scan machine IP> 255.255.255.255
            next
        end
    next
end
execute api-user generate-key vulnscan-ro
```

`loggrp read` covers the log; `netgrp read` covers routing (`show router ...`, the OSPF and iBGP
conditions). Then store the key under the inventory's `api_credential` name:
`python snapshot.py --set-credential fortigate-api-fw-01` (or `NETOPS_SECRET_FORTIGATE_API_FW_01`).

Lessons from the lab setup, which failed the first time:

- `set vdom "root"` inside `config system api-user` is rejected on 8.0.1 (command parse error).
  Leave it out.
- Saving the api-user prompts for the current administrator's password. A failed or interrupted
  prompt leaves a temporary entry that blocks creating the user again: clear it with
  `diagnose sys cmdb force-delete-temp system.api-user <name>`.
- After `execute api-user generate-key`, check the user really exists
  (`show system api-user <name>`) before storing the key: generate-key still printed a key for a
  user that never saved.

Coverage gaps (each with its fix): no `api_credential`; no stored key; not reachable or
certificate not checked; 401 (wrong or replaced key, or the scan machine is not a trusted host);
403 (the profile lacks `loggrp read`); no log where it was read (404, or FortiAnalyzer
`ready: false`). An `--offline` run reads nothing and keeps these gaps open.

## Known limits

- A snapshot account with a non-super-admin profile sees only part of the config. The scan
  still reads interfaces and SSL VPN settings; check the run notes. A section it cannot see (no
  `config router ...`, no `config vpn ssl settings`) makes that condition unknown, never off: give
  the account read access to routing and VPN (or a super-admin read-only profile) to settle it.
- OSPFv3 (`config router ospf6`) is not read.
- IPS log entries map to a CVE only through a CVE ID in the entry or a signature an advisory
  names. Fortinet's log reference has no `cve` field for log ID 16384 (7.6.2), and FortiGuard's
  signature encyclopedia (attack ID to CVE) is not read, so an attempt on a signature no advisory
  names is not raised. Only the `ips` log is read (not `anomaly`, `virus` or other UTM logs).
- An entry is matched once, when it is read: an attempt at a CVE the advisory cache did not list
  yet is dropped, and the window moves past it. Refresh the advisories before the scan (every
  `run` does, unless `--offline`).
- Giving an `--events` export of a FortiGate whose log is also read over the API counts the same
  attempts twice. Use one or the other per FortiGate.
- The lab FortiGate's IPS log was empty when the API read was built (2026-11-28): the read is
  tested on its recorded answers, the matching on entries built from the log reference.
