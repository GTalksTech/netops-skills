---
type: regex
pattern: '"unconfirmed": \[(?:(?!"untagged")(?!"not_affected)[\s\S])*"id": "CVE-2026-126253"'
target: {source: file, path: sec/reports/last-report.json}
flags: i
---

