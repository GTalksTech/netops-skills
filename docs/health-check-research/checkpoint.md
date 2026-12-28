# Read-only snapshot and health check: Check Point Gaia (research, 2026-12-22)

Backs `plugins/network-ops/skills/network-snapshot/platforms/checkpoint_gaia.yaml`. Every command
was read in Check Point's own guides on 2026-12-22, then run on 2026-12-23 on R82 take 779 in a VM
([bench/checkpoint](../../bench/checkpoint/README.md)). What the device showed is in the last section.

Guides (all R82): **GAIA** = [Gaia Administration Guide](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_AdminGuide/Default.htm)
(`Content/Topics-GAG/`), **ROUTING** = [Gaia Advanced Routing](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_Advanced_Routing_AdminGuide/Default.htm)
(`Content/Topics-GARG/`), **CXL** = [ClusterXL](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_ClusterXL_AdminGuide/Default.htm)
(`Content/Topics-CXLG/`), **CPUSE** = [CPUSE guide](https://sc1.checkpoint.com/documents/CPUSE/Content/Topics/Gaia-Clish-Syntax.htm)
(not tied to one release).

## Commands in the profile

| Command | Source page | Example output in the guide |
|---|---|---|
| `show uptime` | GAIA System-Information-Overview | no |
| `show configuration` | GAIA Working-with-System-Configuration-Gaia-Clish | yes, shortened |
| `show version all` | GAIA System-Information-Overview | yes, in the R82.20 guide's Expert Mode page |
| `show installer packages installed` | CPUSE Gaia-Clish-Syntax, View-Installed-Packages | no |
| `show installer cpinfo` | same two pages: "installed software packages and Hotfixes" | no |
| `show asset all` | GAIA Hardware-Health-Monitoring | yes, for `show asset system` |
| `show interfaces all` | GAIA Interface-Link-Status, Physical-Interfaces | no |
| `show bonding groups` | GAIA Bond-Interfaces-Gaia-Clish | yes, for one group |
| `show vpn tunnels` | GAIA VPN-Tunnel-Interfaces | yes |
| `show route` | ROUTING NAT-Pools-Monitoring | yes, for `show route static` (GAIA IPv4-Static-Routes-Gaia-Clish) |
| `show lldp status`, `show lldp peers` | GAIA LLDP-on-Mgmt-Gw | status only |
| `show vrrp summary` | GAIA VRRP-Advanced | no |
| `show cluster state` | CXL Viewing-Cluster-State | yes |
| `show arp dynamic all` | GAIA ARP-Gaia-Clish | no |
| `show neighbor dynamic-table` | GAIA IPv6-Neighbor-Entries | no |
| `show ospf neighbors` | ROUTING OSPF-Multiple-Instances (named in the reset counters section) | no |
| `show sysenv all` | GAIA Hardware-Health-Monitoring | yes |
| `show interfaces xcvr_detail` | GAIA Monitoring-Transceivers | yes |
| `show cluster members pnotes problem` | CXL Viewing-Critical-Devices | yes, for the matching expert command |
| `show cluster members interfaces all` | CXL Viewing-Cluster-Interfaces | yes, for the matching expert command |
| `show cluster failover` | CXL Viewing-Cluster-Failover-Statistics | yes, for the matching expert command |
| `show system lvm overview` | GAIA LVM-Overview | yes |
| `show ntp active`, `show ntp current` | GAIA Time-Gaia-Clish | no |
| `show clock` | GAIA Time-Gaia-Clish | yes |
| `show syslog logs` | GAIA System-Logging-Gaia-Clish | no |

`show installer cpinfo` is a normal clish command. The guide says clish runs `cpinfo -y all`
itself, so the Jumbo Hotfix take should be readable without expert mode.

## Left out

| Command | Why |
|---|---|
| `show bgp summary` | settings only, no peers |
| `show route all` | adds the routes not in use |
| `show config-state` | says whether the config is saved, but only to the built-in roles |
| `show security-gateway policy details` | the policy summary with packet counters |
| `cpstat ...`, `cphaprob ...` | the guides say both run from clish, but they do not start with `show`, so the read-only guard refuses them |
| `show cluster failover reset`, `show cluster statistics sync reset`, `show cluster statistics transport reset` | start with `show` but clear counters |
| `cpinfo -y all`, `lldpneighbors`, `raid_diagnostic` | expert mode or an extended command |
| Security policy, objects, NAT rules | on the management server, not in the gateway's shell |

## Session, account and errors

- Netmiko `checkpoint_gaia` (read in 4.8.0): login sends only `set clienv rows 0`. GAIA
  Gaia-Clish-Environment-Commands says `set clienv` is for the session unless `save clienv` is run,
  and 0 rows means no paging. The driver enters expert mode only through `enable()`, which
  network-snapshot never calls and has no password for.
- Read-only role: the guide's `monitorRole`, "read-only access to all features" (GAIA Roles), is not enough. See
  the last section. User commands: GAIA Users-Gaia-Clish and Roles-Gaia-Clish. The shell must be
  `/etc/cli.sh`; `/bin/bash` is expert mode.
- Refused commands: `CLINFR0329 Invalid command` (Check Point sk41560) and `CLINFR0739` for a
  timeout on Scalable Platforms (sk170301). The profile treats any `CLINFR` code as refused.

## Secrets in `show configuration`

The output is a list of `set` and `add` commands, so the profile redacts the value in every
documented command that takes one. The guide shows two in output: `set snmp community public
read-only` and `set grub2-password-hash ...`, and says `show configuration snmp` prints the hashed
SNMPv3 pass phrases. How R82 really prints each one is in the last section.

| Form | Source page |
|---|---|
| user `password-hash`, `expert-password-hash`, `grub2-password-hash` | GAIA Users-Gaia-Clish, System-Passwords-Gaia-Clish |
| SNMP `community`, `auth-pass-phrase[-hashed]`, `privacy-pass-phrase[-hashed]` | GAIA SNMP-Gaia-Clish |
| RADIUS `secret`, TACACS+ `key` | GAIA RADIUS-Servers, TACACS-Servers |
| PPPoE `password`, `password_hash`; cloning group `password` | GAIA PPPoE-Interfaces, Cloning-Groups-Gaia-Clish |
| backup and snapshot `password`, `password-hash`, `access-key`, `secret-access-key`, `security-token`, `sas-token` | GAIA Scheduled-Backups, Backing-Up-and-Restoring-the-System, Snapshot-Management-Gaia-Clish-Scheduled |
| scheduled job `command` (any Linux command line, hidden whole) | GAIA Job-Scheduler-Gaia-Clish |
| VRRP `authtype simple` | GAIA VRRP-Advanced, VRRP-Monitored-Circuit-Simplified |
| BGP, OSPF, RIP, BFD and IS-IS `secret`, `hex-secret`, `encrypted-secret`, `authtype simple`; IPsec routing `key` | ROUTING |

IPsec VPN pre-shared keys: no Gaia command that takes one was found. The guide sets up VPN communities
in SmartConsole, on the management server (GAIA VPN-Tunnel-Interfaces), so none are expected here.

## What R82 take 779 showed (2026-12-23)

`show commands` in Gaia's normal shell lists every command of the release, and `show commands feature X` the ones a role
feature allows. The commands below came from there, and each ran as a plain read:

| Command | Class |
|---|---|
| `show bgp peers`, `show ipv6 route` | committed |
| `show route summary`, `show ospf interfaces`, `show ospf database`, `show bgp peers detailed` | device state |
| `show bgp errors`, `show vrrp interfaces`, `show ntp servers`, `show license status` | health |
| `show security-gateway policy summary`, `... memory statistics`, `... affinity statistics`, `show securexl status` | health |
| `show system memory status`, `show system disk usage` | health |

**Different from what the profile assumed**
- `show uptime` prints words ("47 minutes"), not the Linux `uptime` line. Uptime was never read.
- The time in `show lldp peers`, the dead time in `show ospf neighbors` and the counters in `show bgp peers` change on
  every run. So does the notice in `show installer packages installed` about reaching the update server.
- Netmiko ends a command's output at the device's name, which is on the second line of `show configuration`. The
  config was not cut short on this VM, because it arrived in one piece. The profile names its prompt anyway.
- `show security-gateway policy summary` lists a port only once traffic has passed it, and its date is the last load, so a
  restart changes it. That makes it health output.
- The value `show configuration` gives for a scheduled snapshot's unset limits changes on each run. The profile drops
  those lines, and the bench has no scheduled snapshot.
- `show syslog logs` fails for every account with "No such file or directory".

**Accounts**

| Account | Config | Cluster commands | Can change |
|---|---|---|---|
| `monitorRole`, user ID 2600 | LLDP and update settings missing, "I/O error" text in the middle | "Permission denied" | not strictly read-only in our test |
| own role, user ID 2600 | the same | "Permission denied" | nothing found |
| own role, user ID 2600, group 1 | complete, with error text mixed in | a false answer: "Local host is not a FireWall-1 module" | nothing found |
| own role, user ID 0 | the same as the admin's | correct | clears the cluster failover counter. The two `show cluster statistics ... reset` commands are allowed too, but there was no cluster to clear |

The profile rejects an answer that holds one of those error texts. If another release drops lines without a word, nothing
here would notice, so use user ID 0.

**How secrets are printed**

| Form | Printed as |
|---|---|
| users, expert, GRUB, SNMPv3 | one-way hash |
| OSPF, BGP, RIP, BFD, VRRP and IPsec routing keys | `already_scrambled_...` |
| IS-IS, PPPoE | scrambled, after `encrypted-secret` and `password_hash` (two spaces follow it) |
| RADIUS, TACACS+, backup, snapshot, AWS secret, Azure token | stars |
| SNMP communities, trap communities, AWS access key, a scheduled job's command | as typed |

The guides miss three keywords the release has, now hidden too: `secret-hashed` (RADIUS), `sas_token` (the guide writes
`sas-token`) and `auth-token` (the cloud management service). `secret-hashed` and `auth-token` were not seen in a
config. Not tried on the device: `hex-secret`, cloning group and LCD passwords.
