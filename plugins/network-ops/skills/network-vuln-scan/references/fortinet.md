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
- Pace: FortiGuard starts refusing connections when asked fast (seen 2026-12-29), so the scan
  asks one at a time, a second apart, the CVEs CVE.org lists for your version first. After three
  refusals in a row it stops asking for that run. A CVE it could not read keeps Fortinet's saved
  data, or uses CVE.org's versions and is listed as a coverage gap; the next run asks again.
  CVE.org only sets the order: it leaves out some versions Fortinet lists as affected.
- Advisory text: the CSAF carries no condition text, so the scan also reads the advisory page
  (`https://fortiguard.fortinet.com/psirt/FG-IR-YY-NNN`, once per advisory): the summary and
  notes as the condition, the workaround whole, each with its source. A page it cannot read
  leaves the versions in place and hands the advisory to your web fetch (lead only).

## Calls: yours, from the advisory page

Every FortiOS match is yours to judge (issue #59; ADR 0004). For a match whose advisory page was
read, the script runs FortiOS check commands on the saved output and you make the call (SKILL.md,
Run, step 4). Until you do, the match is unconfirmed (`not judged`). The skill ships no condition
of its own for any advisory (issue #61).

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

A match whose record was cached before the page was read is unconfirmed (`source not fetched`)
and goes to your web fetch, for a lead only, until the next fetch reads the page (an online run
does that first).

## Internet-facing

An interface faces the internet when it has `set role wan`, a public IP, or a name or alias
that reads like an internet link (wan1, outside, isp...). A zone faces the internet when one
of its members does or its name reads like an internet link. A down interface does not count.

## General features read from the config

Read for every FortiGate (`lib/devicefacts/fortios.py`). They never decide a call: when a CVE's
text names one that is on, the priority's exposure comes from whether it faces the internet; an
unconfirmed call whose advisory gives no check command lists its generic check (`features` in
`settings/platforms.yaml`).

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| SSL VPN (sslvpnd) | `config vpn ssl settings` with a `source-interface` and not `status disable` (no such section in the saved output: unknown) | a source interface faces the internet |
| Admin web interface | `set allowaccess` with `http` or `https` on any interface | that access is on an internet-facing interface |

## Checked on the lab

The lab v2 FortiGate (FortiOS 8.0.1, CML) is part of the answer-key eval (issue #61,
the repo's `evals/network-vuln-scan/`, outside the plugin), which grades the model's calls on it.

## IPS log over the REST API (targeted CVEs)

network-snapshot reads each FortiGate's IPS log from its REST API with every snapshot and keeps
it in the snapshot repo; `run` reads it from there (the scan never calls the FortiGate), so
attempts at a CVE a device here is affected by become `EV-TARGETS-VULNERABLE` at P1 with the log
entries as evidence. No export.

Inventory fields on the `fortinet` device:

```yaml
  - name: edge-fw-01
    host: 192.0.2.1
    device_type: fortinet
    api_credential: fortigate-api-edge-fw-01   # the stored REST API key's name (turns the read on)
    api_host: 192.0.2.1                   # optional: default host
    api_port: 443                         # optional: the admin HTTPS port (set system global admin-sport)
    ca_file: ~/certs/fw-ca.pem            # optional: the CA that signed the admin certificate
    verify_tls: false                     # lab only: a self-signed certificate is not checked
    api_log_source: disk                  # optional: disk, memory, fortianalyzer, forticloud
    api_vdom: root                        # optional: the VDOM whose log is read
```

Without `api_log_source` network-snapshot asks `/api/v2/monitor/system/status`: disk when
`log_disk_status` is `available`, else memory.

What network-snapshot sends (`scripts/fortigate_logs.py`), all GET with `Authorization: Bearer <key>`:
`/api/v2/monitor/system/status`, then `/api/v2/log/<source>/ips?rows=1000&start=N&filter=_metadata.timestamp>=<epoch ms>`.
The window starts at the FortiGate's own clock (`now`) of the last good read; the first read goes
back 7 days. Answers come newest first, `start` is 0-based, `total_lines` counts the filtered rows;
up to 50,000 rows a run (more: the report notes it). The key is read through the shared credential
lookup and never printed, logged or saved; redirects are never followed. The rows of the last 30
days, the read cursor, when it was read and the last error are kept outside git in
`<repo>/.snapshot/api/<site>/<name>/fortigate-ips-log.json`.

An entry counts when it names a CVE a device here is **affected** by (unconfirmed and not
affected do not), through: a CVE ID anywhere in the entry; the FortiGuard IPS signature name
Fortinet's advisory gives in its workaround (for example FG-IR-24-015 names the virtual patch
`HTTP.Chunk.Length.Invalid` for CVE-2024-21762, matched to the log's `attack`); or a signature ID
an advisory lists. Everything else is dropped from the report. network-snapshot keeps 30 days of
the log, so the P1 stays while the attempts are recent. The evidence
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
                set ipv4-trusthost <network-snapshot machine IP> 255.255.255.255
            next
        end
    next
end
execute api-user generate-key vulnscan-ro
```

`loggrp read` covers the log; `netgrp read` covers routing (`show router ...`, the OSPF and iBGP
conditions). Then store the key under the inventory's `api_credential` name:
`python snapshot.py --set-credential fortigate-api-edge-fw-01` (or `NETOPS_SECRET_FORTIGATE_API_EDGE_FW_01`).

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
certificate not checked; 401 (wrong or replaced key, or the network-snapshot machine is not a
trusted host); 403 (the profile lacks `loggrp read`); no log where it was read (404, or
FortiAnalyzer `ready: false`); never read. Each comes from network-snapshot's last read and stays
open until a snapshot reads the log.

## Known limits

- A snapshot account with a non-super-admin profile sees only part of the config. The scan
  still reads interfaces and SSL VPN settings; check the run notes. A section it cannot see (no
  `config vpn ssl settings`, no `config router ...`) is never taken as off: the SSL VPN feature
  is unknown, and a check command on the hidden section gives no evidence, so the call stays
  unconfirmed. Give the account read access to routing and VPN (or a super-admin read-only
  profile) to settle it.
- IPS log entries map to a CVE only through a CVE ID in the entry or a signature an advisory
  names. Fortinet's log reference has no `cve` field for log ID 16384 (7.6.2), and FortiGuard's
  signature encyclopedia (attack ID to CVE) is not read, so an attempt on a signature no advisory
  names is not raised. Only the `ips` log is read (not `anomaly`, `virus` or other UTM logs).
- An entry is matched on every `run` for the 30 days network-snapshot keeps it: an attempt at a
  CVE the advisory cache lists later is still raised if it is that recent.
- Giving an `--events` export of a FortiGate whose log is also read over the API counts the same
  attempts twice. Use one or the other per FortiGate.
- The lab FortiGate's IPS log was empty when the API read was built (2026-11-28): the read is
  tested on its recorded answers, the matching on entries built from the log reference.
