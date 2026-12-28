# What a snapshot collects, and what it cannot see

## Contents
- Cisco IOS / IOS-XE
- Fortinet FortiGate
- Check Point Gaia
- Extreme EXOS
- Arista EOS
- Other platforms
- REST API collectors (FMC, FortiGate IPS log)
- What no snapshot can see

## Cisco IOS / IOS-XE (lab-tested)

**Committed (diffed):** running and startup config (`show running-config view full`, which
works at privilege 5), version, inventory, stacks and StackWise Virtual, interfaces (brief, full
`show ip interface` with secondary addresses, helpers and ACLs, IPv6 when configured,
switchport, trunks, status), VLANs and private VLANs, VTP, EtherChannel, LACP and UDLD partners,
spanning tree per VLAN, HSRP / VRRP / GLBP, CDP and LLDP neighbors, VRFs with RD and route
targets, routing protocols globally and per VRF, routes in every VRF (IPv4, and IPv6 when
configured) with counts per VRF, OSPF interfaces and neighbors, EIGRP neighbors, BGP sessions in
every address family, DHCP snooping, VXLAN VNIs, ACLs, SSH, SNMPv3 users (`show snmp user`,
refused at privilege 5 unless the account is allowed it).

**Device state (not diffed):** ARP globally and per VRF, IPv6 neighbors, MAC address table, DHCP
server and snooping bindings, device-tracking (Catalyst 9000), 802.1X / MAB sessions, full
`show interfaces` (MAC, MTU, speed), PoE, BGP neighbor detail, OSPF neighbor detail and LSDB,
crypto sessions, the detailed IKEv2 and IPsec status where crypto is configured, NHRP, NAT
translations, multicast routes and PIM neighbors, VXLAN peers, listening UDP ports.

**Only with `--full`:** OSPF router LSAs, MPLS LDP neighbors, IKEv1 / IKEv2 / IPsec SAs and DMVPN.
At privilege 5 the crypto SA commands were refused in the lab; they may need privilege 15. The
detailed forms were not tried there.

Commands for a feature the config does not use are skipped (`when:` in the profile), so a router
does not run DHCP snooping and a switch without BGP does not run BGP detail.

## Fortinet FortiGate (lab-tested)

**Committed:** the configuration (`show`, which leaves out settings at their default), and these sections with their
defaults shown (`show full-configuration ...`, secret values hidden; not yet run on the lab FortiGate):
- IPsec and SSL VPN, the SSL VPN web portals.
- `system global`, `ssh-config`, `interface`, `snmp user`, `ntp`, `central-management`, `csf` (Security Fabric) and `ha`.
- Routing: `ospf`, `ospf6`, `bgp`, `rip` and `isis`.
- FortiAP profiles, Wi-Fi networks (`vap`) and the 802.1X policies of managed switches.
- Log and login servers: syslog, FortiAnalyzer, RADIUS, LDAP and TACACS+.
- Firewall policies, proxy policies, inspection profiles and profile groups. The policy table can be tens of thousands of lines.

A model or release without a section rejects the command: it is in `unsupported_commands`, no file is written and the rest
of the snapshot goes on. An account that may not read a section gets an error or nothing: see network-setup's
`references/accounts.md` for the admin profile.

Also committed: system status, hardware, interfaces (physical and every logical interface), HA, DNS,
NTP, routing table (all VRFs), IPv6 routes, OSPF and BGP, policy routes, FortiGuard status, VRRP, managed FortiSwitches and FortiAPs.

**Device state:** ARP, IPsec tunnel summary, OSPF database, transceivers (hardware only).
**Only with `--full`:** the routing table database (every route, selected or not).

**Not collected, on purpose:**
- Anything behind `diagnose` or `execute`: LLDP neighbors, the user-device list, IPv6
  neighbors, DHCP leases, SD-WAN member and health-check state, IKE gateways. The read-verb guard
  refuses those verbs, and the read-only admin profile does not grant them.
- FortiGates with VDOMs on: the run refuses them rather than enter `config global`.
- A FortiGate whose console pages (`set output more`): refused, with the one-line fix.

So FortiGate host data is its ARP table only, and FortiGate links show up through its neighbors'
CDP/LLDP and ARP tables, not its own.

## Check Point Gaia (lab-tested)

**The security policy is not in the snapshot.** Rules, objects, NAT and VPN communities live on the
management server, and no snapshot reads that server. Say so whenever a Check Point gateway is in the
run, so nobody thinks it was saved.

**Committed:** the Gaia OS configuration (`show configuration`), version, installed packages and
hotfixes, hardware, interfaces, bonds, VPN tunnel interfaces, routes (IPv6 too when it is on), LLDP, OSPF and
BGP neighbors, VRRP and cluster state. A scheduled job's command line is hidden whole, because it can hold a
password, so a change to it does not show in the diff.

**Device state:** ARP, IPv6 neighbors (when IPv6 is on), route counts, OSPF interfaces and database, BGP peer
detail. The host table does not read them yet.

**Not collected:** the routes of VSX Virtual Systems other than the one the login lands in, whether the config is
saved (Gaia only tells its built-in roles), IS-IS and RIP neighbors, multicast, and anything that needs expert
mode or a command that does not start with `show`, such as `cpstat`.

**Left out of the saved config:** the limits of a scheduled snapshot when nobody set them. What R82
prints there changes on every run.

Needs an account with user ID 0 and a read-only role: see network-setup's
[accounts.md](../../network-setup/references/accounts.md). Any other account gets a config with
lines missing and "I/O error" text in it, which is rejected, not saved. An account that logs in to expert mode gets every command
rejected too: set its shell to `/etc/cli.sh`. Proven on R82 take 779 in a VM, where `show syslog logs` fails for
every account. It had no cluster, no Jumbo Hotfix, no installed license, no sensors or optics and no time server
that answers, so those answers were read only in their empty form. Sources: `docs/health-check-research/checkpoint.md` in the repo.

## Extreme EXOS (lab-tested)

**Committed:** config, switch and version, ports, VLANs, link aggregates, spanning tree, LLDP
neighbors, virtual routers and the routes of each one, OSPF and BGP neighbors, VRRP.

**Not collected:** device state (ARP, MAC table), so the host table reads nothing from it. OSPF and
BGP neighbors are VR-Default's only: EXOS shows another virtual router's after `vr NAME`, which is not
a `show` command, so it is never sent.

Needs an account that may run `show configuration`. The built-in `user` level may not: see the plugin
README. Proven on Extreme's virtual switch, 33.6.1.14, which can't stack and has no real fans, power
supplies, temperature sensors or optics. It had no MLAG peer, and its time server did not answer, so
those two answers were read only in their empty form.

## Arista EOS (lab-tested)

**Committed:** running and startup config, version, inventory, VRFs, interfaces (brief for every VRF, full
`show ip interface`, status, trunks), VLANs, port-channels, MLAG, spanning tree, LLDP neighbors, routes in
every VRF (IPv4, and IPv6 when configured), OSPF interfaces and neighbors, BGP sessions in every VRF and
address family.

**Device state:** ARP and IPv6 neighbors per VRF, MAC address table, LACP partners, full `show interfaces`,
BGP and OSPF neighbor detail, OSPF database. The host table reads ARP, MAC, trunks and LLDP, and takes the
switch's own addresses from its config.

**Not collected:** VXLAN and EVPN tables (EVPN sessions are), IS-IS, multicast, ACLs, DHCP snooping, 802.1X.

**Can stay readable in the saved config:** a password inside a script or command you typed yourself, such as
an `event-handler` action or a `daemon` line. The CloudVision key of TerminAttr and a password in a URL are
hidden.

Needs an account with a show-only role at privilege 15: see network-setup's
[accounts.md](../../network-setup/references/accounts.md). A switch whose `prompt`
setting has a space in it is not read. Proven on Arista's virtual switch, cEOS-lab 4.36.4M, which has no
real fans, power supplies, temperature sensors or optics. It had no MLAG peer, no port shut down by an error
and a time server that did not answer, so those answers were read only in their empty form.

## Other platforms (untested)

The NX-OS, Junos, AOS-CX, PAN-OS, Huawei, Dell, ArubaOS-Switch, Nokia and ASA
profiles collect config and stable structure only: no device state, and the host table reads
nothing from them yet.

## REST API collectors (FMC, Check Point management server, FortiGate IPS log)

Every run also reads three management APIs, read-only, when the inventory asks for them. The
password or key comes from the same lookup as the SSH logins (`--set-credential <name>`,
`NETOPS_SECRET_<NAME>`, or the inventory's `credentials: command:`), is never printed or saved,
and redirects are never followed. network-vuln-scan reads what they save and contacts nothing.

- **FMC (FTD versions)**, untested (written from Cisco's FMC REST API docs): each entry under
  `fmc:` (name, host, site, username, optional credential, port, ca_file, verify_tls; format in
  network-vuln-scan's `references/cisco-ftd.md`). One token request (`POST
  /api/fmc_platform/v1/auth/generatetoken`), then GETs only: the device records of every domain
  the user sees, and FMC's own version. **Committed:** `<site>/<fmc>/fmc-device-records.json`
  (name, domain, `sw_version`, model, mode per FTD), so an FTD upgrade is a diff. **Not committed:**
  when it was read and the last error, `.snapshot/api/<site>/<fmc>/fmc-status.json`. A read-only
  FMC role with Devices > Device Management is enough. `--site` keeps that site's FMCs; `--device`
  with an inventory device's name leaves them out, any other name may be an FTD, so they are read.
- **Check Point management server (VPN settings)**, lab-tested on R82.10: each entry under `checkpoint_mgmt:` (name, host,
  username; optional credential, site, port, ca_file, verify_tls, domain, gateways), read whenever the run has a
  `checkpoint_gaia` device. One read-only login to its web API, then `show` commands only: gateways, interoperable devices and VPN
  communities. **Committed:** `<site>/<gateway>/management-server-vpn-communities.txt`, one setting per line: each VPN community the
  gateway is in, its far ends, its key exchange settings and whether HTTPS Inspection is on. A shared secret is
  never written. **Not committed:** when it was read and the last error, `.snapshot/api/<site>/<server>/`. A gateway is
  matched by name or address. When both differ, name it under `gateways: {<object name>: <inventory name>}`. The
  account needs the profile Read Only All (network-setup's `references/accounts.md`). The rules, objects and NAT are not read.
- **FortiGate IPS log**, lab-tested on FortiOS 8.0.1: each `fortinet` device with
  `api_credential` (and optionally `api_host`, `api_port`, `ca_file`, `verify_tls`,
  `api_log_source`, `api_vdom`; setup in network-vuln-scan's `references/fortinet.md`). GETs only:
  `/api/v2/monitor/system/status` and `/api/v2/log/<source>/ips` since the last read (first run:
  7 days back), up to 50,000 rows a run. **Not committed:** 30 days of rows, the read cursor, when
  it was read and the last error, `.snapshot/api/<site>/<name>/fortigate-ips-log.json`. The API
  user needs a profile with `loggrp read` and the snapshot machine as a trusted host.

A failed read keeps what the last good read saved and lists the error under `api_failures`.

## What no snapshot can see

- Anything on a device not in the inventory, or a device it could not log in to.
- Hosts that sent nothing recently: ARP and MAC entries age out (MAC tables in about 5 minutes by
  default), so a quiet host can be missing from one run and back in the next.
- Which unmanaged switch, hypervisor or wireless AP a host sits behind: the table shows the edge
  port on the last managed switch, or "seen only on uplinks".
- Physical facts: cabling, patch panels, rack positions, power, circuit IDs and providers.
- Intent: what something should be, who owns it, which site a device belongs to beyond the
  inventory.
- Very large tables on production gear: there is no size gate yet. A core with a full internet
  routing table will commit every route in `show ip route vrf *`; run `--no-state` or a longer
  timeout if a run gets slow, and tell the maintainer.
