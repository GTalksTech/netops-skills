# network-vuln-scan release evals

The network-pqc-readiness evals (`pqc-*/`) have [their own section](#network-pqc-readiness-release-evals) below.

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

# network-pqc-readiness release evals

The release gate of the post-quantum readiness audit (issue #119). It has five checks:

| Check | Passes when | Graded by |
|---|---|---|
| 1 | the audit of the CML lab gets every use on the answer key right, and calls nothing ready that isn't | `pqc_grade.py lab` |
| 2 | the skill beats a plain prompt on vendor support facts, in three pairs of runs out of three | `pqc_grade.py compare` |
| 3 | every support claim has the vendor's words and a link to the vendor's site | `pqc_grade.py` on every skill run |
| 4 | the live VPN test in the lab | not here: issue #118 |
| 5 | every item removed on purpose is unconfirmed, and none is called ready | `pqc_grade.py missing` |

**Failing check 2 means the rules ship as a prompt pack instead of a skill.** The ranking has no model in it, so
it is a plain test: `../network-pqc-readiness/test_pqc_ranking.py`.

"Beats" was fixed before any run. The full rule is at the top of `../network-pqc-readiness/pqc_grade.py`. A right
answer is +1, an unknown 0, a wrong one -2, and a right answer with no vendor quote and link is 0. Run 1 of the
skill is compared with run 1 of the plain prompt, and so on. The skill wins a pair when its score is higher and it
has no more wrong answers. A tie is not a win.

## Build a workspace

Each run gets its own new folder outside this repo. The kit puts in only the saved files, the prompt and, for a
skill run, the skill without its tests. It refuses to build when anything from an answer key would get in. From
the repo root:

```
python3 evals/release/_pqc_readiness/pqc_kit.py lab     /tmp/pqc/lab
python3 evals/release/_pqc_readiness/pqc_kit.py missing /tmp/pqc/missing
python3 evals/release/_pqc_readiness/pqc_kit.py support /tmp/pqc/skill-1 --arm skill     # and skill-2, skill-3
python3 evals/release/_pqc_readiness/pqc_kit.py support /tmp/pqc/plain-1 --arm plain     # and plain-2, plain-3
```

## Run it

Start a new agent in that folder with the text of `prompt.txt` as its whole request. It needs files, `python3` and
the web. Both arms of `support` must use the same model, effort and web tools. Tell the agent nothing about the
evals. A folder is not a sandbox: read the run's commands afterwards, and throw the run away if it opened anything
of this repo. Build the workspace on the day you run it, because the audit looks at the age of the snapshot.

The `pqc-*/` case folders hold the same requests for `claude plugin eval`, staged with `stage_suite.py` as above
(`--tag network-pqc-readiness`). Their own graders only check that the audit ran. The exact grade is below. No plain
arm runs there.

## Grade it

```
python3 evals/network-pqc-readiness/pqc_grade.py lab     /tmp/pqc/lab
python3 evals/network-pqc-readiness/pqc_grade.py missing /tmp/pqc/missing
python3 evals/network-pqc-readiness/pqc_grade.py support /tmp/pqc/skill-1        # once for each of the six
python3 evals/network-pqc-readiness/pqc_grade.py compare --skill /tmp/pqc/skill-1 /tmp/pqc/skill-2 /tmp/pqc/skill-3 \
  --plain /tmp/pqc/plain-1 /tmp/pqc/plain-2 /tmp/pqc/plain-3
```

Exit code 0 is a pass, 1 a fail, 2 means the files could not be read or a run
never filled in its answers (run it again in a new folder). Each failed line says why.

- `note` lines are not failures. "unconfirmed, though the saved files settle it" is an over-careful answer.
  "check the key by hand" marks a key entry its author was not sure of.
- `support` prints a score. It fails only on check 3, or when the saved files were changed.
- "quote given" and "quote checked by the script" are two counts. www.cisco.com and docs.fortinet.com refuse
  scripts (HTTP 403), so a good quote is often not checked. `support` lists each quote that is not in the key. Open
  those pages in a browser. If the words are not there, add a line `device use` (such as `kelso-hub-01 ssh`) to
  `struck-quotes.txt` in that workspace and grade again. Do this for both arms, before `compare`.
- The support key was read on 2026-12-23. Vendors change their pages: open its pages again before a later run.

## Results

**Check 2 failed on 2026-12-23**, so by the rule above the skill is not ready to ship as a skill.

| Date | Model, effort | Check 1 lab | Check 3 quotes | Check 5 missing | Pair 1 (skill / plain) | Pair 2 | Pair 3 | Check 2 |
|---|---|---|---|---|---|---|---|---|
| 2026-12-23 | Claude Opus 5.6, session default | pass | pass, 0 quotes checked by the script | pass | 35 / 39 | 35 / 35 | 35 / 41 | **fail** |

What the runs showed:

- No run gave a wrong answer, with or without the skill. The skill's three runs each missed the same thing: a Cisco blog
  post that plans ML-KEM for the Catalyst 8000 Edge Series and ISR 1000 in 27.1.1. Two of the three plain runs found it.
- The plain prompt scored close to the top, so on looking up vendor support alone the skill has little room to win.
- Each run was a new agent that got only its own folder and `prompt.txt`. The answer keys were not on disk while the
  runs worked. The runs' own command logs were not kept, so nobody read them afterward.
- Two runs questioned the key. Cisco's end-of-life notice makes 17.18 the last release for the C1111X-8P, so the 27.1.1 plan
  may never reach it. A Cisco Live 2026 slide says "No Post Quantum in Gen 1 Routers". Settle both before the key is used
  again. Neither changes the result: the skill still wins no pair.

## What these evals don't prove

- Nothing here talks to a live device. The lab files were saved earlier, and the other two networks are hand-written.
- The saved lab files show no VPN, MACsec or Wi-Fi. A VPN that negotiated ML-KEM is check 4, issue #118.
- The support key covers 16 device and use pairs, Cisco routers and FortiGate only. What could not be confirmed on
  a vendor page is listed in the key under `not_scored`.
- A given quote is not proof that the page says it, until the script or a person has checked it.
- The graders read the report and `answers.json`. Nobody grades the wording of the reply: read `reply.md` yourself.
- The tests in `../network-pqc-readiness/` prove the graders with answers written from the keys. They say nothing
  about how a model will do.
