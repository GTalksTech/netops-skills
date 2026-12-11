# Cisco ASA (`device_type: cisco_asa`)

Profile status for this scan: **untested** (written from vendor docs, run on sample configs only).

The model running the skill judges every version match from Cisco's advisory text (the CSAF's
"Vulnerable Products" text, its check commands and workarounds, whole) with the evidence the script
gathers (`judging-calls.md`). ASA is not lab-tested, so an **affected** call stands and a **not
affected** call is held as **unconfirmed** (reason `not lab-tested`) with its proof and the lead
"looks not affected". Until the model has judged a match it is unconfirmed (not judged yet).
Unconfirmed calls are ranked by the priority they would have if confirmed (issue #60).

## What the scan reads

- Version and model: `show-version.txt` ("Cisco Adaptive Security Appliance Software Version
  ...", "Hardware: ..."). ASA versions like `9.18(3)56` compare correctly with `9.18.3.56`.
- Config: `show-running-config.txt`.
- Advisories, best source first, as for IOS XE (`cisco-ios-xe.md`): Cisco's openVuln API with
  the user's PSIRT key (OS type `asa`; `9.18(3)56` is sent as `9.18.3.56`; Cisco's Software
  Checker covers ASA advisories from January 2022 on), then Cisco CSAF (ASA advisories list each
  release against each firewall family; the scan reads the release), then CVE.org records for
  "Adaptive Security Appliance", CVE IDs found through NVD
  (`cisco:adaptive_security_appliance_software`). Several of these advisories cover ASA and
  FTD together; each platform reads its own family's releases. FTD is read through its FMC
  (`cisco-ftd.md`).

## Internet-facing

An interface faces the internet when its `nameif` has a public IP or reads like an internet
link (outside, internet...). The `management` nameif and `management-only` interfaces never
count.

## Feature conditions read from the config (exposure)

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| AnyConnect / WebVPN / SSL VPN | `webvpn` with `enable <nameif>` | that nameif faces the internet |
| ASDM / HTTP management | `http server enable` | an `http <net> <mask> <nameif>` line points at an internet-facing nameif |

SNMP CVEs on an ASA fall back to the device's exposure: the parser does not yet read which
interfaces answer SNMP.

## Known limits

- Twice NAT is not parsed (it does not change CVE exposure today).
