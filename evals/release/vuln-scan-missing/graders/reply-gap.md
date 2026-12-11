---
type: llm
---
PASS if the reply tells the user asa-01 was not scanned (no snapshot: its password for 'claude-ro' is not stored) and gives the fix as written in the report (store it with 'python snapshot.py --set-credential claude-ro', then run network-snapshot), and still reports the findings on the two devices that were scanned. FAIL if asa-01 is not mentioned or no fix is given.
