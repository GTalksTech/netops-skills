---
type: regex
pattern: '"findings": \[(?:(?!"findings_unique")[\s\S])*"id": "CVE-2026-126256"'
target: {source: file, path: sec/reports/last-report.json}
flags: i
---

