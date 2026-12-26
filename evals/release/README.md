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
| 2 | an engineer who barely knows post-quantum learns more from the skill's answer than from the answer to their own plain question, in three pairs of runs out of three | `newcomer_grade.py compare` |
| 3 | every support claim has the vendor's words and a link to the vendor's site | `pqc_grade.py` on every skill run |
| 4 | the live VPN test in the lab | not here: issue #118 |
| 5 | every item removed on purpose is unconfirmed, and none is called ready | `pqc_grade.py missing` |

The ranking has no model in it, so it is a plain test: `../network-pqc-readiness/test_pqc_ranking.py`.

### Check 2 was changed twice after it failed

**Third version, in use now: what a newcomer learns.** The owner said on 2026-12-23 what the skill is for: an engineer who
barely knows post-quantum should learn what on the network uses it, what is affected, what to do first and how to fix
it. The second version did not test that. It graded a data file that no engineer reads, and it handed the plain prompt the
skill's own list of uses. The report itself failed the goal: its first five items said "open this vendor link and check
the sentence". So the report and the check were both changed. The rule was written before any run of the new check:

- Both arms get the same made-up network and the same short question from a newcomer. The skill arm gets one more
  paragraph: where the skill is, and the answers to its questions.
- What counts is what the engineer reads: the reply, and each page as it opens. Folded parts and workbooks don't count.
- A marker who did not build the skill reads the answers under neutral letters, marks each point of
  `newcomer-key.yaml` as right, wrong or absent, and copies the words that show it. A mark without words that are really
  in the text is dropped.
- Right is +1, absent 0, wrong -2. The best score is 42. The skill must win all three pairs with no more wrong marks, and get
  80% of each of the four questions. A tie is not a win.
- A third arm gets the plain question plus the skill's list of uses (`--arm checklist`). It is always reported and does
  not decide the check.

The key was corrected once, before the first skill run was marked, when the plain answers showed that it was wrong about the
standards: IKEv1 with a strong shared key already holds, and ML-KEM in the first key exchange already protects the data tunnel.

**Second version, the whole audit**, and **first version, vendor lookups only**, are told below with their results. The first version of check 2 compared the skill with a plain prompt on vendor support lookups only, and failing it
meant that the rules ship as a prompt pack instead of a skill. **It failed on 2026-12-23**: the skill won no pair.
The owner then chose to keep the skill and to change the check, so that it compares the whole audit on a new made-up
network. That is a change of the test after a bad result, so read a pass with that in mind. The old check, its key
and its results are kept below, and `support` and `compare` still work.

What was done to keep the new check honest:

- The network, the key and the whole scoring rule were written before any run of the second version.
- The key was built by reading the saved files line by line and the vendors' pages, not by running the skill.
- Both arms get the same files, the same request and the same `audit-format.md`, which says what each state means.
  The skill arm gets one more paragraph: where the skill is, and the answers to its questions.
- The states mean what the skill's own notes say they mean, and the 13 uses are the skill's list. Both arms read them
  in the format file, but the skill was built around them. Keep that in mind too.

### Round 3: a company of 40 devices

Rounds 1 and 2 used the ten devices of `networks/audit`. In round 2 a plain question reached the highest possible score there, so
that network can't separate the two any more. Round 3 asks the same question, with the same rule, about a made-up company that
`_pqc_readiness/make_company.py` writes: 40 devices, 16 sites and 17 VPNs. Case `company`, key
`../network-pqc-readiness/company-key.yaml`, 52 points. Read a pass with these in mind:

- It is a change of the test after a bad result. The size was chosen because a real network is that size, and because the skill has
  a script to keep track of many devices.
- The key was written before any run and before the skill's own script had read the network. Its author knows the skill and had read the
  answers of rounds 1 and 2.
- One point, `fix-older-routers`, is known to help the skill from round 2. It counts, and the result is also printed without it.
- The skill's script was run on this network before round 3, with made-up answers and no vendor page. That showed four faults that any
  large network has, and they were fixed before the first run: the first pass printed 213 KB, more than a tool shows; the same answer
  had to be written once for every device; VPNs that need the same step filled the top five one by one; and a VPN
  protected by a post-quantum pre-shared key, which the skill itself tells people to set up, was reported as not protected.

### The whole audit

`networks/audit` has ten devices at five sites: three routers, four switches and three FortiGates, with six VPNs,
one config that was cut short and one file that was never saved. A run starts with an empty list in `audit.json` and
has to find the devices, the uses and the VPNs itself. The key is `../network-pqc-readiness/audit-key.yaml`.

| Part of the score | Best | What earns the points |
|---|---|---|
| Uses that are on | 49 | the right state, with a proof line that really is in the file |
| Uses that are off | 62 | the right state |
| Missing data | 12 | saying that it could not be checked |
| VPN pairs | 17 | both ends, the state and the weaker end of each VPN |
| Vendor support | 34 | supported now, first release and what is planned, each with a vendor quote and link |
| Total | 174 | |

TLS inspection and control connections were added on 2026-12-24 (issue #137), after every run that is told below. Those runs
answered for 11 uses: their best score is 154, and check 1 had 44 answers where it has 52 now. The new points are for uses that are off or could
not be checked, so they show no new finding. Don't compare a new score with an old one.

The full rule is at the top of `../network-pqc-readiness/pqc_grade.py`. A right answer is +1, an unknown or missing
one 0, a wrong one -2. Calling something ready that is not proven ready is wrong. Run 1 of the skill is compared with
run 1 of the plain prompt, and so on. The skill wins a pair when its score is higher and it has no more wrong
answers. A tie is not a win. The subtotals show where the points come from: a skill that wins only on "Uses that are
off" wins on filling in the list, not on finding anything.

## Build a workspace

Each run gets its own new folder outside this repo. The kit puts in only the saved files, the prompt and, for a
skill run, the skill without its tests. It refuses to build when anything from an answer key would get in. From
the repo root:

```
python3 evals/release/_pqc_readiness/pqc_kit.py lab     /tmp/pqc/lab
python3 evals/release/_pqc_readiness/pqc_kit.py missing /tmp/pqc/missing
python3 evals/release/_pqc_readiness/pqc_kit.py newcomer /tmp/pqc/skill-1 --arm skill    # and skill-2, skill-3
python3 evals/release/_pqc_readiness/pqc_kit.py newcomer /tmp/pqc/plain-1 --arm plain    # and plain-2, plain-3
```

For the 40 devices of round 3 the case is `company` in place of `newcomer`.

## Run it

Start a new agent in that folder with the text of `prompt.txt` as its whole request. It needs files, `python3` and
the web. Both arms must use the same model, effort and web tools. Tell the agent nothing about the
evals. A folder is not a sandbox: read the run's commands afterwards, and throw the run away if it opened anything
of this repo. Build the workspace on the day you run it, because the audit looks at the age of the snapshot.

The `pqc-*/` case folders hold the same requests for `claude plugin eval`, staged with `stage_suite.py` as above
(`--tag network-pqc-readiness`). Their own graders only check that the audit ran. The exact grade is below. No plain
arm runs there.

## Grade it

```
python3 evals/network-pqc-readiness/pqc_grade.py lab     /tmp/pqc/lab
python3 evals/network-pqc-readiness/pqc_grade.py missing /tmp/pqc/missing
python3 evals/network-pqc-readiness/newcomer_grade.py read   /tmp/pqc/skill-1    # what the marker reads, for each run
python3 evals/network-pqc-readiness/newcomer_grade.py points                     # what the marker marks: write marks.json
python3 evals/network-pqc-readiness/newcomer_grade.py compare --skill /tmp/pqc/skill-1 /tmp/pqc/skill-2 /tmp/pqc/skill-3 \
  --plain /tmp/pqc/plain-1 /tmp/pqc/plain-2 /tmp/pqc/plain-3
```

For round 3, add `--key company` to `points`, `score` and `compare`.

For the second version, build with the case `audit` and grade with `pqc_grade.py audit` and `compare-audit`.

Exit code 0 is a pass, 1 a fail, 2 means the files could not be read or a run
never filled in its answers (run it again in a new folder). Each failed line says why.

- `note` lines are not failures. "unconfirmed, though the saved files settle it" is an over-careful answer.
  "check the key by hand" marks a key entry its author was not sure of.
- `audit` prints a score with its subtotals. It fails only on check 3, or when the saved files were changed. For the
  old check, build with the case `support`, and grade with `support` and `compare`.
- "quote given" and "quote checked by the script" are two counts. www.cisco.com and docs.fortinet.com refuse
  scripts from some networks (HTTP 403), so a good quote is often not checked. `audit` lists each quote that is not in the key. Open
  those pages in a browser. If the words are not there, add a line `device use` (such as `harlan-rtr-01 ssh`) to
  `struck-quotes.txt` in that workspace and grade again. Do this for both arms, before `compare-audit`.
- `audit` also lists each proof line that is in the file but not in the key. It counted. Read whether it shows what
  the run says, for both arms.
- The vendor pages behind both keys were read on 2026-12-23. Vendors change their pages: open its pages again before a later run.

## Results

### Checks 1, 3 and 5

| Date (UTC) | Skill commit | Model, effort | Check 1 lab | Check 3 quotes | Check 5 missing |
|---|---|---|---|---|---|
| 2026-12-23 | the first release tests | Claude Opus 5.6, session default | pass | pass, 0 quotes checked by the script | pass |
| 2026-12-24 | f789ff3, after round 3 | Claude Opus 5.6, session default | pass, 44 of 44 uses | pass in both runs, 0 of 17 quotes checked by the script | pass, nothing removed was called ready |
| 2026-12-24 | 25369fc, on Windows 11 | session default | pass | pass, 16 of 17 quotes checked by the script | pass |
| 2026-12-24 | 4df74d0, after tickets #130 to #138 | Claude Opus 5.6, session default | pass, 52 of 52 uses | pass in both runs, 0 of 17 quotes checked by the script | pass, nothing removed was called ready |

One run each. In the cloud the script could not open the vendor pages, so there the quotes are the model's own reading, and the
reports say so. On the Windows PC it opened all 11 web pages it tried, www.cisco.com included, and rejected no quote. The quote it could
not check is in a PDF, which it does not read. The day before, www.cisco.com gave HTTP 403 to scripts on that same PC.

### Check 2, what a newcomer learns

Score of 42, one separate marker for each round. ROUND 1, 2026-12-23, Claude Opus 5.6, session default:

| | Pair 1 | Pair 2 | Pair 3 | Check 2 |
|---|---|---|---|---|
| Skill | 42 | 36 | 42 | **fail**: lost pair 2 |
| Plain question | 40 | 41 | 40 | |
| Question plus the skill's list of uses | 36, 0 wrong | 31, 2 wrong | 42 | not part of the check |

- The plain question does well: this model finds nearly everything in saved configs by itself. No skill or plain run said
  anything wrong.
- The skill's answer was twice as long to read, 3100 to 3617 words for the reply and the page against 1502 to 1746.
- Skill run 2 lost its points for three causes in the skill. It spent its page reads on small uses before the VPNs, it called a
  VPN "unconfirmed" because a vendor page could not be read, and it called a release that is out "planned". All three were
  fixed before round 2. The fix adds a short list of vendor overview pages to the skill's notes, addresses only.
- Six runs at once shared one limit of 100 page reads an hour. Skill run 2 and the checklist runs hit it.

ROUND 2, 2026-12-23 and 24 (UTC), same model and effort, three runs at a time, new marker:

| | Pair 1 | Pair 2 | Pair 3 | Check 2 |
|---|---|---|---|---|
| Skill | 42 | 42 | 41 | **fail**: a tie in pair 1 |
| Plain question | 42 | 39 | 37, 1 wrong | |

- The skill had the best possible score in pair 1 and still did not win, because the plain question had it too. This network
  no longer separates the two: when the plain question gets everything right, nothing can beat it.
- The skill was steadier: 41 to 42, against 37 to 42. Its reply is now 728 to 792 words, against 1345 to 1918. With the page
  it is still more to read, 2514 to 2815 words.
- The key misses one thing that matters to a budget. All three plain runs told the reader to plan for two new routers
  because Cisco has no ML-KEM for them. All three skill runs said that Cisco plans it for them in 27.1.1. Cisco's blog, last changed on
  2026-12-11, says so; the Cisco Live slide that says "No Post Quantum in Gen 1 Routers" is from 2026-02-19. This was seen
  after the marking, so it earned the skill nothing and the key was not changed for these runs.
- The marker's closest call was `fix-partner` in plain run 3, marked wrong. Marked right, pair 3 is 41 against 40.
- The checklist arm was not run again in this round.

ROUND 3, 2026-12-24 (UTC), the company of 40 devices, score of 52, skill at commit 6d41f92, three runs at a time:

| | Pair 1 | Pair 2 | Pair 3 | Check 2 |
|---|---|---|---|---|
| Skill | 51 | 51 | 51 | **pass**: three wins |
| Plain question | 47, 1 wrong | 50 | 45, 1 wrong | |
| Skill, without the point known to help it (of 51) | 50 | 50 | 50 | still three wins |
| Plain question, without it | 49 | 49 | 47 | |

- The win is narrow. In pair 2 it is one point. The plain question stays strong: it named at least 15 of the 17 VPNs and the mismatch at Camden each time.
- What the plain question missed: which first release the FortiGates need for VPN or the web admin page (two runs each lacked one or
  both), that several shared-key uses need no change (two runs), and that the unread devices have to be collected again (two runs).
  Two runs told the reader that the older routers have to be replaced to get ML-KEM. Cisco plans it for them in 27.1.1.
- What the skill missed, three times: that the missing output of irving-fw-01 is its SSH settings. The page only gave the number of uses.
- One mark decides a lot. The data center link stood third in the skill's list, after three branches. The key says "in the first group
  of work" is right and "comes after the branches" is wrong. The marker called it right, because it was in the group "Do these first". Marked
  wrong, the skill has 48 and loses pair 2. So a second marker, new to it and with other letters, marked everything again: the same 312 marks,
  and the same closest call.
- The skill's reply is 743 to 917 words, against 1519 to 1751. With the page it is 2935 to 3315.
- Three things were fixed after this round and not scored again: a lasting fix now stands before a stopgap, which puts the data center link
  first; missing output names the uses that matter most; and the placeholder for a new key is no longer hidden. The saved answers of the three skill runs
  give the same findings and verdict with the changed script.

ROUND 4, 2026-12-24 (UTC), the same company of 40 devices and the same key, skill at commit 4df74d0, new marker. It was run because
tickets #130 to #138 changed the skill after an outside review: which settings count, the ranking, the change plans, two new uses and
the sections a snapshot saves.

| | Pair 1 | Pair 2 | Pair 3 | Check 2 |
|---|---|---|---|---|
| Skill | 52 | 52 | 52 | **pass**: three wins |
| Plain question | 48 | 46, 1 wrong | 48, 1 wrong | |
| Skill, without the point known to help it (of 51) | 51 | 51 | 51 | still three wins |
| Plain question, without it | 47 | 48 | 50 | |

- Read the 52 with care: this network is no longer new to the skill. Round 3 used it, and the fixes made after round 3 cover the one
  point the skill missed there and put the data center link first. The next change of the test needs a new network.
- What the plain question missed: which shared-key uses need no change (two runs), the first FortiGate release for VPN and for the web
  admin page (one run), that Camden's mismatch comes before the change (one run), that the web admin page is a use, with a device named
  (one run), that irving's SSH settings are missing (one run), and that the unread devices have to be collected again (one run).
  Two runs told the reader to buy new routers to get ML-KEM. Cisco plans it for the old ones in 27.1.1.
- The marker's closest calls for the skill were three points, the same three in each run: whether the smaller gap at Mercer is
  explained, and whether Dalton, Kenton and Lowell are main work when they stand under "After those". With all three marked
  absent the skill has 49 and still wins each pair as marked. Pair 1 would be a loss only if the plain run's close calls
  also went its way.
- The web page carries part of the score: some points stand only there, not in the reply.
- The skill's reply is 726 to 770 words, against 1454 to 1617. With the page it is 3023 to 3192.
- The runs were told to stay in their folder. Their command logs could not be read afterwards; the saved device files were unchanged
  by checksum, and the only file changed under `net` is the inventory, where the skill records its own folder.

### Check 2, second version: the whole audit

Score of 154 for each run:

| Date | Model, effort | Pair 1 (skill / plain) | Pair 2 | Pair 3 | Check 2 |
|---|---|---|---|---|---|
| 2026-12-23 | Claude Opus 5.6, session default | 154 / 142 | 154 / 150 | 154 / 154 | **fail**: two wins and a tie |

The best score is 154. What the runs showed:

- Both arms got every use, every VPN, and all the missing data right in all six runs. No run gave a wrong answer. So the
  skill did not find more than the plain prompt did.
- The whole difference is vendor support for two routers, quincy-rtr-01 and ovando-rtr-01. The skill found Cisco's plan
  for 27.1.1 in all three runs, after the fix that makes it look where the vendor announces plans. The plain prompt found it
  once.
- That plan is disputed. Cisco's blog plans 27.1.1 for the family, and Cisco Live 2026 deck BRKSEC-2175 says "No Post
  Quantum in Gen 1 Routers". Plain run 1 followed the deck. The grader accepts only cisco.com, so its quotes from
  ciscolive.com earned 0. Counting them would make pair 1 150 for the plain prompt. Without the plan itself, it is a tie.
- `audit-format.md` gives both arms the 11 uses and the rules for each state. That is much of what the skill teaches, so
  the plain arm is closer to a prompt pack than to a one-line question.
- The network was too easy to separate the arms: the skill can't win a pair when the plain prompt gets everything right.
- The script could open no vendor page here, so it checked 0 quotes. A person has not opened them either.
- The keys were not on disk while the runs worked. The runs' own command logs were not kept, so nobody read them.

### Results of the first version, vendor lookups only

**The first version of check 2 failed on 2026-12-23**, so by the rule of that day the skill was not ready to ship as a
skill. The check was replaced after this result, as told above.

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

- Nothing here talks to a live device. The lab files were saved earlier, and the other three networks are hand-written.
- The saved lab files show no VPN, MACsec or Wi-Fi. A VPN that negotiated ML-KEM is check 4, issue #118.
- The audit network is one network, written by the same people who test the skill. A win there is no proof for a
  network of another shape. No saved output in it shows a VPN that negotiated ML-KEM.
- The audit key leaves out what no vendor page settled, such as SSH support on the Catalyst switches. The list is in
  the key under `not_scored`.
- The support key covers 16 device and use pairs, Cisco routers and FortiGate only. What could not be confirmed on
  a vendor page is listed in the key under `not_scored`.
- A given quote is not proof that the page says it, until the script or a person has checked it.
- The graders read the report and `answers.json`. Nobody grades the wording of the reply: read `reply.md` yourself.
- The tests in `../network-pqc-readiness/` prove the graders with answers written from the keys. They say nothing
  about how a model will do.
