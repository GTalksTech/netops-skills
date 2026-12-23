---
name: network-setup
description: Gets the network-ops skills ready to use, or finds out why they aren't working. Checks Python, git, packages, the snapshot repo, the inventory and device passwords, then helps with only what is missing. Read-only toward devices and safe to rerun. Use on first use of any network-ops skill, when one reports something missing, when the user says "set up the network skills", or to add devices.
---

# Network setup

Get the user from a fresh install to a working first snapshot, quickly. Run the check, fix the
first gap, run the check again, and stop when it says ready. Skip everything that is already
ready, and don't turn this into an interview: one question at a time, only for what is missing.

## Rules

- Never change a device, and never send it a command yourself.
- Never ask for, print or write a password. The user stores it from their own terminal.
- Ask before installing anything, and before choosing where files go.
- The skills run on this computer, so it needs a network path to the devices. In a cloud session
  there is none: say so first, and point the user to Claude Code on their own computer.

## Check

```
python <skill folder>/scripts/check.py [--network NAME | --repo PATH] [--credential NAME]
```

Use `python3`, `python` or `py`, whichever runs. It prints JSON: `ready`, `next` (the first
required item to fix) and `items`, each with `status`, `detail`, `fix` and `for`. `waiting` means
an earlier item comes first. It changes nothing and contacts no device.

Show the user a short list: what is ready, what is missing, and what is optional. If `ready` is
true, go to Finish. In PowerShell, put `& ` before a `fix` command that starts with a quote.

## Fix what is missing

- **python**, **git**: say what to install and where from. Wait for the user, then check again.
- **packages**: name the packages and ask. After a yes, run the `fix` command as given: it installs
  into the same Python the skills will use. If pip says the environment is externally managed,
  don't override it. Offer a virtual environment, and use its Python for every skill from then on.
- **snapshot_repo**: say in a sentence or two that snapshots live in their own git repo, apart from
  any project, because the configs in it are sensitive. Ask where to keep it and suggest
  `~/network-snapshots`. Then run the `fix` command with their path. If `detail` describes a
  different problem (a network name that isn't known, a folder that is gone), relay it and ask.
  Never edit the settings file to get around it.
- **account** (before the inventory, which needs its username): ask which platforms they have and
  whether a read-only account exists. If not, show the recipe for their platform from
  [references/accounts.md](references/accounts.md), with its tested or untested status and the
  TACACS+ and RADIUS note. They apply it themselves; never apply it for them. Ask for the username
  only.
- **inventory**: ask the user to paste their devices (name, address, platform) or name a CSV file,
  and ask once for the site and the username of the read-only account. Then run
  `python <skill folder>/scripts/inventory.py add --from FILE --site SITE --username USER`
  (`--from -` reads a pasted list from stdin; add the same `--network` or `--repo` as the check).
  It saves nothing. Show the user `preview`, and `already`, `clashes` and `problems` in plain
  words. Ask about each device in `ask_platform` (`platforms` lists the choices) and each clash;
  never guess. Put the answers in the list and run it again. After a yes to the final preview,
  run the same command with `--write`. It only adds devices, so rerun it to add more. Never edit
  the file by hand. If it can't be read or added to, relay the error and let the user decide.
- **password**: give the user the `fix` command to run in their own terminal, not in this chat and
  not with the `!` prefix. It asks for the password without showing it and saves it in Windows
  Credential Manager, macOS Keychain or Linux Secret Service. An environment variable
  (`NETOPS_SECRET_<NAME>`) or a vault command in the inventory works too (plugin README,
  Credentials). Check again: the report says whether it was found and where, never what it is.
  For the command before there is an inventory, run the check with `--credential NAME`. Names in
  `not_found` belong to devices that will be skipped until their password is stored.
  Only if they want network-push: it uses a separate change account, stored the same way with
  `python <skill folder>/../network-push/scripts/push.py --set-credential NAME`.
- **login**: say that this logs in once to each inventory device, then once more to one device per
  platform to try the commands a snapshot sends, and changes nothing. Run the `fix` command
  (`scripts/access.py`) with `--commands` added. List the devices that failed, each with its
  `reason`. One working device is enough to go on, so don't hold setup up for the rest. After the
  user fixes something, offer to run it again with `--failed`, which tries only the devices without
  a working login. If `stopped` is not empty, or every login was refused, have the user correct the
  username or the stored password before any rerun: more refused logins could lock the account.
  - `commands`: per platform, the commands the device `refused`, with its `note`. Say what a
    snapshot will miss and point to the recipe. After they change the account, rerun with
    `--device NAME --commands`. Refused commands never hold setup up.
  - `notice`, when not null: relay it once, as written, and go on. `level_unknown`: say each line;
    never call such an account read-only.

## Finish

Say setup is done, and offer to take the first snapshot now with network-snapshot. After it,
network-diagram, network-health-check and network-vuln-scan have what they need. Then mention the
optional items that are missing, one line each with what it adds (`for`), and leave them there.
