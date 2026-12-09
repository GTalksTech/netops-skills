# Palo Alto Networks PAN-OS (`device_type: paloalto_panos`)

Profile status for this scan: **untested** (written from vendor docs, run on sample configs only).

## What the scan reads

- Version and model: `show-system-info.txt` (`sw-version:`, `model:`).
- Config: `show-config-running.txt` in the default brace format. A device set to
  `set cli config-output-format set`, `json` or `xml` parses to no interfaces; the run notes say
  so and the firewall is then assumed internet-facing.
- Advisories: Palo Alto's own advisory JSON first (`advisory_source: paloalto_json`,
  security.paloaltonetworks.com/json), CVE.org as the fallback when Palo Alto has no record or
  cannot be reached. Both the CVE.org records and Palo Alto's affected list alone get some hotfix
  releases wrong; the scan uses Palo Alto's ranges (for CVE-2024-3400, 10.2.7-h8 is fixed). From
  the same JSON: the CVSS v4 score and severity with Palo Alto's urgency (`vendor_severity`), the
  configurations text (shown as the vendor's condition), the workaround and the Threat IDs that
  tie threat-log events to the CVE. CISA's SSVC answers still come from the CVE.org record. When
  CVE.org's copy disagrees on a version, Palo Alto's answer is used and the CVE is listed in the
  device's `cve_stats.disagree`.

## Calls: the model's, PAN-OS not lab-tested

The model running the skill judges every version match from Palo Alto's advisory text (the advisory
JSON's description, "Required Configuration for Exposure" and workarounds, whole) with the evidence
the script gathers (`judging-calls.md`). PAN-OS is not lab-tested, so an **affected** call stands
and a **not affected** call is held as **unconfirmed** (reason `not lab-tested`) with its proof and
the lead "looks not affected". Until the model has judged a match it is unconfirmed (not judged
yet). Unconfirmed calls are ranked by the priority they would have if confirmed (issue #60).

To check a call by hand (written from Palo Alto docs, not yet run on a device):

| Condition | Check by hand |
|---|---|
| GlobalProtect portal or gateway | `show config running \| match global-protect` |
| Management web interface | `show config running \| match permitted-ip`, `show config running \| match interface-management-profile` |
| No condition known | `show config running` |

## Internet-facing

An interface faces the internet when it has a public IP or sits in a zone named like an
internet link (untrust, outside, internet...). A zone also faces the internet when one of its
members has a public IP.

## Feature conditions read from the config

| Feature in the CVE text | On when the config has | Internet-reachable when |
|---|---|---|
| GlobalProtect | a `global-protect-portal` or `global-protect-gateway` in any vsys | the firewall has an internet-facing zone |
| Management web interface | always on (the management port) | an interface management profile on an internet-facing interface allows `http` or `https` |

## Known limits

- Rules with negate-source or negate-destination are skipped by the parser.
- Event exports: PAN-OS threat log CSV. Threat IDs map to CVEs through Palo Alto's advisories.
