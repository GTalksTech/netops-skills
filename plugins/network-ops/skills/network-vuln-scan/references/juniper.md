# Juniper Junos (`device_type: juniper_junos`)

Profile status for this scan: **untested** (written from vendor docs, run on sample configs only).

## What the scan reads

- Version and model: `show-version.txt` (`Junos:`, `Model:`).
- Config: `show-configuration-display-set.txt` (`show configuration | display set`), with
  `apply-groups` resolved.
- Advisories: CVE.org records for "Junos OS", CVE IDs found through NVD (`juniper:junos`).
  Juniper writes ranges with service releases ("21.4 before 21.4R3-S5"), compared exactly.
  Junos EVO versions can sort slightly wrong; check those by hand.

## Internet-facing

Junos defaults to router/switch. Set `kind: firewall` on an SRX in the inventory. An interface
faces the internet when it has a public IP or sits in a security zone named like an internet
link (untrust, outside...).

## Calls: unconfirmed until full depth

Junos sets no `depth` in `settings/platforms.yaml`, which means depth: version: every version
match is **unconfirmed**, ranked by the priority it would have if confirmed. What the config
shows (J-Web below) is the call's **lead**, never the call. There are no check commands for Junos
in `settings/conditions.yaml` yet: check each CVE against Juniper's advisory.

## Feature conditions read from the config (leads only)

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| J-Web | any `set system services web-management` line | on an SRX: the internet zone's `host-inbound-traffic system-services` allows `http`, `https` or `all`. On EX/MX (no zones): the device has a public interface |

## Known limits

- Event exports: `RT_IDP_ATTACK_LOG` syslog is not parsed yet.
