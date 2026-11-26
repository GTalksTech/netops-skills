# Palo Alto Networks PAN-OS (`device_type: paloalto_panos`)

Profile status for this scan: **untested** (written from vendor docs, run on sample configs only).

## What the scan reads

- Version and model: `show-system-info.txt` (`sw-version:`, `model:`).
- Config: `show-config-running.txt` in the default brace format. A device set to
  `set cli config-output-format set`, `json` or `xml` parses to no interfaces; the run notes say
  so and the firewall is then assumed internet-facing.
- Advisories: Palo Alto's own advisory JSON (security.paloaltonetworks.com), not the CVE.org
  copy. Both the CVE.org records and Palo Alto's affected list alone get some hotfix releases
  wrong; the scan uses Palo Alto's ranges (for CVE-2024-3400, 10.2.7-h8 is fixed).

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
