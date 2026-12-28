---
type: regex
pattern: '"state": "(needs change|ready|not in use|unconfirmed)"'
target: {source: file, path: audit.json}
flags: i
---
