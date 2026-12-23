---
name: network-pqc-readiness
description: Read-only audit of how ready a network is for post-quantum encryption (PQC, ML-KEM, "harvest now, decrypt later"), from network-snapshot files. Finds where routers use encryption, checks the vendor's own pages for the exact model and release, and says what to configure, upgrade or check by hand. Use when someone asks if their network is post-quantum or quantum ready, or which devices support ML-KEM. Today it covers SSH on Cisco IOS XE.
---

# Network post-quantum readiness

You read the saved output and the vendor's pages and answer. A bundled script checks your answers
and writes the report. It reads files only and never touches a device.

It answers for SSH on Cisco IOS XE today. The report lists every other use and platform as not
covered yet: say so, and never let the user read silence as a pass.

## Rules

- Read-only. Never connect to a device, change one, or offer to push a change.
- Never send device names, addresses or configs to an outside service. Search by product, release
  and feature only.
- Never answer vendor support from memory, and never write a status yourself. The script works it
  out.
- When the script prints `"status": "question"`, ask the user its `question` word for word. Then run
  the same command with the flag of their answer. Never answer for them.
- The report names real weak spots. Keep it local.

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
   saved files, look up support on the vendor's pages, and write `findings_file`.
3. **Second pass.** Run the same command with `--judged`.
   - `"status": "rejected"` (exit code 1): nothing was reported. Each entry of `rejected` names the
     device, the use and the reason. Go back to the saved output or the page and correct it. When
     nothing settles it, the answer is `unconfirmed`. Then run `--judged` again.
   - `"status": "done"`: the report is written.

## Tell the user

In this order, in plain words:

1. The `verdict`, and where the report is (`report.html`).
2. `wrong_pairs`: a model listed on a release it never ran. The inventory or snapshot has to be
   corrected before anything else about that device counts.
3. Each finding: its status and what comes next. For "Not supported here", give the release that
   adds it or what is planned. Never suggest new hardware when `planned` was not checked.
4. What stays open: `Unconfirmed` items with what settles each, and the pages in `pages_not_opened`
   for the user to open. A `lead` is what the evidence suggests, never a result.
5. What was not covered: `not_covered` and `uses_not_covered`.

Never say that every use of encryption was found.

Python 3.9+ with `pyyaml`. The second pass needs HTTPS to the vendors' sites. Without it the audit
still finishes, and the support answers stay unconfirmed.
