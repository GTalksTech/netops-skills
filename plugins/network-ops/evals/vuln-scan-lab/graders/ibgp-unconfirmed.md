---
type: regex
target: {source: file, path: sec/reports/last-report.json}
flags: i
---
"unconfirmed": \[(?:(?!"untagged")[\s\S])*"id": "CVE-2026-126254"
