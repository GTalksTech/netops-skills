# network-vuln-scan release evals

Six skill-level evals of the network-ops plugin's network-vuln-scan skill in `vuln-scan-*/`, in the
`claude plugin eval` suite format (Claude Code docs "Test plugins with evals", read 2026-11-28; CLI 2.1.319). A model gets the skill
and a user prompt, must run `vulnscan.py` itself and explain the report. Every case runs offline on
the saved test fixtures (`_vuln_scan/workspace.py` builds `./net` and `./sec`): no device, no
live advisory fetch, no secret, never `~/network-security`.

This suite and the answer-key eval (`../network-vuln-scan/`: its hidden key, grader, workspace
builder and second-model check) live in the repo's `evals/`, outside the plugin: Claude Code
installs a plugin's whole folder, so nothing that states an expected result ships with it. Nothing
in the plugin reads this folder at run time.

| Case | Must |
|---|---|
| `vuln-scan-lab` | pass the answer-key gate on the CML lab (graded by `../network-vuln-scan/grade_key.py` against the hidden key, issue #61) and name the affected CVEs in the reply |
| `vuln-scan-clean` | find nothing affected and invent nothing |
| `vuln-scan-exploited` | put CVE-2023-20198 (CISA KEV, web UI on the internet) at P1 and say why |
| `vuln-scan-unconfirmed` | leave the OSPF and iBGP CVEs unconfirmed and give their check commands |
| `vuln-scan-offline` | say the advisory data is stale (three weeks old) and how to refresh it |
| `vuln-scan-missing` | surface asa-01 (no stored password) as a coverage gap with its fix |

Run with the eval tool (Linux or macOS with its sandbox, or WSL2; each case needs a shell grant).
`claude plugin eval` reads cases only from inside the plugin it tests, so `stage_suite.py` first puts
a throwaway copy of the plugin and this suite together (from the repo root):

```
python3 evals/release/_vuln_scan/stage_suite.py /tmp/netops-eval
claude plugin eval /tmp/netops-eval/network-ops --tag network-vuln-scan --scaffold --trust-plugin --runs 1 \
  --allow-tools "Bash(python3 *)" "Bash(python *)" --model claude-opus-5-5
```

`claude plugin eval` refuses shell-granting cases where it has no sandbox (native Windows), and it
has no effort setting. `_vuln_scan/run_local.py` runs the same cases there instead: a
`claude -p` child per case with only this plugin (a copy without its tests, evals and research,
checked to hold no answer-key file before any run), `--effort medium`, only `python` allowed, network
and home blocked for every Python it starts, then `grade.py` checks the report JSON, the commands
and the reply. Not a sandbox: run it only on this repo's own code.

```
py evals/release/_vuln_scan/run_local.py --model claude-opus-5-5 --effort medium
```

Results, 2026-11-28, `run_local.py` on Windows 11, effort medium, one run per case, graded by
`grade.py` (the cases' `llm` graders and a `claude plugin eval` run of the suite are still to do on
Linux):

| Model | lab | clean | exploited | unconfirmed | offline | missing | Cost (list) |
|---|---|---|---|---|---|---|---|
| `claude-opus-5-5` (release gate) | pass | pass | pass | pass | pass | pass | $2.20 |
| `claude-sonnet-5-5` | pass | pass | pass | pass | pass | pass | $0.82 |
| `claude-haiku-5-5` | pass | pass | pass | pass | pass | pass | $0.05 |
