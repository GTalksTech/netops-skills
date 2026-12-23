---
name: network-pqc-readiness
description: Read-only audit of how ready a network is for post-quantum encryption (PQC, ML-KEM, "harvest now, decrypt later"), from network-snapshot files. Finds where routers, switches and firewalls use encryption, checks the vendor's own pages for the exact model and release, and says what to configure, upgrade or check by hand. Use when someone asks if their network is post-quantum or quantum ready, or which devices support ML-KEM. Today it covers Cisco IOS XE and FortiGate: VPN, SSH, web admin, MACsec, Wi-Fi and wired logins, SNMPv3, routing and NTP authentication, log and login servers, and certificates.
---

# Network post-quantum readiness

You read the saved output and the vendor's pages and answer. A bundled script checks your answers
and writes the report. It works from saved files. When an answer needs output the snapshot lacks, it
asks the user, and only after a yes does network-snapshot run those read-only commands.

It answers for every use of encryption in its list on Cisco IOS XE and FortiGate today. A VPN is one
finding with two ends, and the weaker end decides. The report lists every other platform as not covered yet: say so,
and never let the user read silence as a pass.

## Rules

- Read-only. Never connect to a device, change one, or offer to push a change. Never run a device
  command yourself or start network-snapshot's `--run-commands`: the script does that.
- Never send device names, addresses or configs to an outside service. Search by product, release
  and feature only.
- Never answer vendor support from memory, and never write a status yourself. The script works it
  out.
- When the script prints `"status": "question"`, ask the user its `question` word for word. Then run
  the same command with the flag of their answer. Never answer for them, and never add
  `--run-missing` or `--skip-missing` on your own.
- The report names real weak spots. Keep it local.
- Never ask the user to paste VPN status into the chat, and never open a file in the `supplied` folder
  yourself when its `supply` has a `problem`: it may hold session keys.

## Run

```
python <skill folder>/scripts/readiness.py run [--network NAME | --repo PATH] [--site S | --device D]
```

With no snapshot repo the run exits with `"error": "no_snapshot_repo"`: follow network-snapshot's
first-time setup, then run again.

1. **First pass.** The first run asks where to keep its data: its own folder beside the snapshot
   repo and outside git. Then it prints `"status": "judge"` with the devices, the uses to answer
   for, the files to look in and the age of the snapshot. Tell the user how old the snapshot is. If
   it is days old, suggest a new one with network-snapshot before you go on.
2. **Your answers.** Read `findings_format`, then the `notes` of each platform listed. Read the
   saved files, look up support on the vendor's pages, and write `findings_file`. Where missing
   output would settle an answer, name the exact command in its `commands`.
   Each device's `vpns` lists the VPN ends the script found, which ends it paired and why not.
   Where a device has a `supply` that is not `saved`, and it has a VPN with ML-KEM configured, offer the
   user its `command` word for word: only they can run it. They save its output, and nothing else, as
   `save_as`. When they did, run the first pass again. If they do not want to, carry on.
3. **Second pass.** Run the same command with `--judged`.
   - `"status": "rejected"` (exit code 1): nothing was reported. Each entry of `rejected` names the
     device, the use and the reason. Go back to the saved output or the page and correct it. When
     nothing settles it, the answer is `unconfirmed`. Then run `--judged` again.
   - `"status": "question"`: output is missing. Show the user every command and device it lists.
     - **Yes** (`--run-missing`): network-snapshot runs only those commands. When any output was
       saved, you get `"status": "judge"` again: go back to step 2, read each device's
       `asked_output` too, and correct the findings file. Then run `--judged` without
       `--run-missing`. When nothing was saved, the report is written.
     - **No** (`--skip-missing`): nothing runs, those answers stay as they are, and the report is
       written.
   - `"status": "done"`: the report is written.

## Tell the user

In this order, in plain words:

1. The `verdict`, and where the report is (`report.html`).
2. `wrong_pairs`: a model listed on a release it never ran. The inventory or snapshot has to be
   corrected before anything else about that device counts.
3. Each finding: its status and what comes next. For "Not supported here", give the release that
   adds it or what is planned. Never suggest new hardware when `planned` was not checked.
   For a VPN, name both ends, say which key exchange lacks ML-KEM, and give the `stopgap` with what it
   does not protect. When a proof came from output the user supplied, say so.
4. Uses that need no change: one short line, never a list of reasons. Then `certificates`: any that
   expired or could not be decoded.
5. What stays open: `Unconfirmed` items with what settles each, and the pages in `pages_not_opened`
   for the user to open. A `lead` is what the evidence suggests, never a result.
6. `missing_output`: what the user declined, and two lists to keep apart. `refused` is a command the
   device or a guard turned down: give its `why` and the `permission` that fixes it, for the user to
   change. `not_run` never got an answer, such as a device that could not be reached: give its `why`.
   After either is fixed, a new audit asks again.
7. What was not covered: `not_covered` and `uses_not_covered`, and `seen_not_audited`: far ends of VPNs
   that are not in the inventory.
8. A note that says to delete a supplied file: pass it on first, before the list above. Never repeat
   what the file holds.

Never say that every use of encryption was found.

Python 3.9+ with `pyyaml`. `cryptography` decodes certificates; without it they are listed as not
decoded. The second pass needs HTTPS to the vendors' sites. Without it the audit
still finishes, and the support answers stay unconfirmed. Running missing commands needs what
network-snapshot needs (`netmiko`, `keyring`, the read-only account): use the Python it runs with.
