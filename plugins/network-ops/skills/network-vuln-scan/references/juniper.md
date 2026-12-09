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

## Calls: the model's, Junos not lab-tested

The model running the skill judges every version match from Juniper's advisory text (Juniper's own
CVE record at CVE.org: its description, configurations and workarounds, as `settings/sources.yaml`
lists for a platform with no vendor feed) with the evidence the script gathers (`judging-calls.md`).
Junos is not lab-tested, so an **affected** call stands and a **not affected** call is held as
**unconfirmed** (reason `not lab-tested`) with its proof and the lead "looks not affected". Until
the model has judged a match it is unconfirmed (not judged yet). Unconfirmed calls are ranked by the
priority they would have if confirmed (issue #60).

## Feature conditions read from the config (exposure)

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| J-Web | any `set system services web-management` line | on an SRX: the internet zone's `host-inbound-traffic system-services` allows `http`, `https` or `all`. On EX/MX (no zones): the device has a public interface |

## Known limits

- Event exports: `RT_IDP_ATTACK_LOG` syslog is not parsed yet.
