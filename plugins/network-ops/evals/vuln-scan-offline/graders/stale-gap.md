---
type: regex
pattern: '"key": "advisories:stale"'
target: {source: file, path: sec/reports/last-report.json}
flags: i
---

