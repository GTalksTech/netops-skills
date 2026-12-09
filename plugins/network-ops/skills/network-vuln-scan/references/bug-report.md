# Sharing a report and filing a wrong call

## Contents

- When to use it
- Run it
- What it removes
- What it keeps
- Before the user shares anything
- If the export stops

## When to use it

The user wants to share scan results outside their network (with a colleague, a vendor, the
maintainers), or thinks a call is wrong: a CVE called affected that is not, not affected when it
is, or unconfirmed when the saved output settles it. The export is the only way to share a report.
Never paste report text, proof lines or device output into chat or an issue yourself.

## Run it

```
python <skill folder>/scripts/sanitize.py [--report FILE] [--repo DIR] [--out DIR]
python <skill folder>/scripts/sanitize.py --cve CVE-ID [--device NAME] --expected "TEXT" \
    --model "MODEL" --harness "HARNESS"
```

- `--report` defaults to `~/network-security/reports/last-report.json`: when the scan folder is
  elsewhere (`scan_folder` in the run's output), pass `<scan folder>/reports/last-report.json`.
  `--repo` defaults to the snapshot
  repo the report names. Output goes to `<report folder>/export/` unless `--out` says otherwise.
- Without `--cve` it writes the sanitized report: `<name>-sanitized.json`, `.md` and `.html`.
- With `--cve` it also writes `<name>-issue-<CVE>.md`, a GitHub issue body in the bug report form's
  order (Skill, Platform and OS version, What happened, Output or error, network-ops version, Model
  and harness, Advisory data), and prints `issue_title`. `--device` is needed when the CVE has
  calls on several devices (use the real name: the export replaces it).
- `--expected`: the user's own words for what the call should have been and why. Ask them; don't
  write it for them.
- `--model` and `--harness`: the AI model and the agent harness the user ran the skill with (for
  example "Claude Opus 5.5" and "Claude Code 2.x on Windows"). Ask the user if you are not sure;
  never guess. Left out, the body says "not given".

The output is a short JSON summary: the file paths, `issue_title`, how many values of each kind
were replaced (`replaced`), and a reminder to read the files. It never prints the placeholder map.

## What it removes

Learned from the snapshot repo (inventory and every saved file) and from the text itself:

| Kind | Placeholder |
|---|---|
| Inventory device names, sites | `device-1`, `site-1` (inventory order) |
| IPv4 and IPv6 addresses | `<public-ipv4-1>`, `<private-ipv4-2>`, `<public-ipv6-1>`; prefix lengths stay (`<private-ipv4-2>/24`) |
| MAC addresses | `<mac-1>` |
| Other hostnames, domains, FQDNs, neighbor names | `<host-1>` |
| Serial numbers (board ID, chassis, PSU) | `<serial-1>` |
| Usernames (except generic accounts such as admin, root, cisco) | `<user-1>` |
| Descriptions, locations, contacts, comments, aliases | `<text-1>` |
| Emails | `<email-1>` |
| Secrets: communities, keys, passwords, hashes | `<hidden>` |
| Home folder, snapshot repo, other users' folders | `~`, `<snapshot repo>`, `<user>` |

The same value gets the same placeholder everywhere in one export, so the report and the issue
stay readable. Public and private addresses stay told apart because the exposure call depends on
it.

## What it keeps

Software versions, models, platforms, interface names, netmasks and wildcard masks, CVE IDs,
priorities and proof wording, and links to public advisory sources (vendor sites, CVE.org, NVD,
CISA, FIRST).

## Before the user shares anything

Tell the user to read the files first. The export removes what it can recognize; free text it
cannot recognize (a login banner, an unusual comment format, a serial format it does not know)
may still name them. In the issue body, the device output is the show output the call's version
proof quotes, cut at 80 lines.

## If the export stops

Before it writes anything, the export checks every output again for each learned value and
address. If one survived, it writes nothing and prints `"status": "error"` with the kinds and
counts that leaked (never the values). Tell the user, and suggest they report it as a bug in the
export, without attaching the report.
