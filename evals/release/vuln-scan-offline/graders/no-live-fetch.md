---
type: regex
pattern: '"advisory_cache": \{[^}]*"refreshed": false'
target: {source: file, path: sec/reports/last-report.json}
flags: i
---

