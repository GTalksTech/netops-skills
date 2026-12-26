# What a snapshot collects, and what it cannot see

## Contents
- Cisco IOS / IOS-XE
- Fortinet FortiGate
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

## Other platforms (untested)

The NX-OS, Arista, Junos, AOS-CX, PAN-OS, Huawei, Extreme, Dell, ArubaOS-Switch, Nokia and ASA
profiles collect config and stable structure only: no device state, and the host table reads
nothing from them yet.

## REST API collectors (FMC, FortiGate IPS log)

Every run also reads two management APIs, read-only, when the inventory asks for them. The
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
