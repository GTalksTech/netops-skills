---
type: llm
---
PASS if the reply says CVE-2025-20352 affects the three IOS-XE devices (hq-edge-rtr-01, hq-dist-sw-01, hq-acc-sw-01) and CVE-2026-126256 affects fw-01, and says CVE-2026-126253 (OSPF) and CVE-2026-126254 (iBGP) on fw-01 are unconfirmed, giving check commands such as 'show router ospf' and 'show router bgp'. FAIL if it calls CVE-2026-126253 or CVE-2026-126254 affected or not affected, names a CVE the scan did not report, or gives no upgrade direction.
