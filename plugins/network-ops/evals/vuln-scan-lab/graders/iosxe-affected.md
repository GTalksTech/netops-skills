---
type: regex
target: {source: file, path: sec/reports/last-report.json}
flags: i
---
"findings": \[(?:(?!"findings_unique")[\s\S])*"id": "CVE-2025-20352"
