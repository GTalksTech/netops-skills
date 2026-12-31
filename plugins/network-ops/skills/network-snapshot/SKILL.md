---
name: network-snapshot
description: Takes a read-only snapshot of every network device over SSH (configs, routing in every VRF, neighbors, ARP and MAC tables), commits the stable part to git, builds a host table of where each IP and MAC sits, and explains what changed. Multi-vendor (Cisco, FortiGate and others). Use when the user asks to snapshot, back up or document the network, asks what changed on the network, wants a before/after around a change, or asks where a host is connected.
---

# Network snapshot

You run a bundled script that does all device access, then you explain the result. One run:

1. Logs in over SSH with a read-only account and runs the read-only commands in the device's
   platform profile.
2. Commits the **committed output** (config and stable structure: interfaces, VLANs, every VRF's
   routes, neighbors, protocols) to a git repo, with clocks, timers and counters removed. A quiet
   network gives an empty diff, so anything in the diff is a real change.
3. Saves **device state** (ARP per VRF, MAC tables, DHCP bindings, protocol detail) outside git,
   keeping this run and the one before.
4. Joins ARP, MAC tables, CDP/LLDP and DHCP into a **host table**, `.snapshot/hosts.csv`, one row
   per address with the tables that showed it.
5. Reads three web APIs, read-only, when the inventory asks: FTD versions from each FMC under
   `fmc:` (committed), the VPN settings of Check Point gateways from each management server under
   `checkpoint_mgmt:` (committed), and the IPS log of each FortiGate with an `api_credential` (kept outside
   git). Details: [references/coverage.md](references/coverage.md), REST API collectors.

Files in this skill's folder:
- `scripts/snapshot.py`: the engine. It logs in through the plugin's shared read-only login
  (`lib/devicelogin`).
  `scripts/api_collectors.py` with `fmc_api.py`, `checkpoint_api.py` and `fortigate_logs.py`: the web API reads.
- `platforms/<device_type>.yaml`: one platform profile each, with its status (untested,
  lab-tested, tested).
- `inventory.example.yaml`, `requirements.txt`.
- [references/reading-results.md](references/reading-results.md): every report field and how to explain it. Read it
  before your first report in a session.
- [references/coverage.md](references/coverage.md): what a run collects and what it cannot see.
  Read it when the user asks "does it get X" or a result looks incomplete.
- [references/profiles.md](references/profiles.md): profile keys, for fixing or adding a platform.

First time here? `/network-ops:network-setup` gets everything ready.

## Rules

- Read-only. Never configure a device, and never run device commands yourself (SSH, Netmiko, an
  MCP tool or anything else). All device access goes through `scripts/snapshot.py`.
- Never ask for, print or write a password. The script finds each one itself: an environment
  variable `NETOPS_SECRET_<NAME>`, the inventory's `credentials: command:` (a vault CLI), then the
  OS credential store. The user sets them up in their own terminal (network-setup).
- Do not edit files inside the snapshot repo or its `.snapshot/` folder, and do not commit there.
  The script owns it.
- Never present a host table row as more certain than its `sources` and `note` say.

## When something is missing

When a run exits with code 3, give the user the `message` from the last line on stderr (JSON). When
it names `/network-ops:network-setup`, start that skill, then run again: it does the packages, the
snapshot repo, the account, the password and the inventory. To change where snapshots go, or add a
second network, run `python <skill folder>/scripts/snapshot.py --set-repo PATH [--network NAME]
[--replace]` with the path the user chose. A project folder can pick its network with a `.netops.yaml`
holding `network: NAME`. Relay `unknown_network`, `network_exists` and `path_in_use` errors; never edit
the settings file to get around them.

## Run

```
python <skill folder>/scripts/snapshot.py [--network NAME | --repo PATH] [--site SITE | --device NAME] [--no-state] [--full]
```

With no `--network` or `--repo`, the run uses the snapshot repo chosen on first use (or the
network a `.netops.yaml` in the project names). It prints `Snapshot repo: <path> (network:
<name>)` on stderr and `repo` and `network` in the report: tell the user where the files went.
If it also prints that it adopted `~/network-snapshots` (an older install), pass that line on
once. No target means every device. `--no-state` skips device state and the host table (the faster,
config-only run). `--full` adds heavy commands (full OSPF database, crypto SAs, the FortiGate route
database); use it only when the user asks for depth. The script prints a JSON report, also saved
to `<repo>/.snapshot/last-report.json`.

`--run-commands FILE` runs only the read commands another skill asked for, per device, after the
user said yes to that exact list (network-vuln-scan writes the file and starts it; never write one
yourself). Every command is checked like a profile command (show, get or display, no pipe that
writes) and a refused one is never sent. The output is saved and committed like a profile
command's, except VPN status, which stays out of git with the device state. Its report goes to
`.snapshot/last-asked-report.json`, not `last-report.json`.
The next full snapshot removes that file again (`retired_files`) unless the command was added to
the device's profile, so asked output never goes stale in the repo.

## Report to the user, in this order

1. **Failures first**, with the likely fix. A FortiGate refused for paging or VDOMs is a failure
   with a one-line fix the user makes; say it plainly. Then `api_failures` (an FMC, Check Point management server or
   FortiGate API read that failed), each with its fix. Then `warnings`: devices that logged in but refused the
   config command, so this run saved no config for them. Never call these OK.
2. **Reboots.**
3. **What changed, per device**, from `git -C <repo> diff HEAD~1 HEAD -- <site>/<device>/`, in
   network terms, quoting the key lines.
4. **Hosts**: rows in the host table and the hosts new and gone since the last run.
5. **Unchanged**: one line with the count.
   If the report has `redaction.history_warning`, say it once here in plain words: secrets are
   now hidden, older commits still hold them, and the README section "Secrets in older commits"
   says how to clear them and that exposed secrets should be rotated.
   If it has `redaction.vpn_keys`, say first of all which files held live VPN keys (`files`, and
   `removed` for the deleted ones), and give its `warning` in plain words.
6. **Coverage**: rejected commands per device type (with the account's privilege level), commands
   with no data, and anything `references/coverage.md` says this run could not see. Short.
   For a Check Point gateway always say that the security policy is not in the snapshot: it lives
   on the management server. Its VPN settings are, when `checkpoint_mgmt:` lists that server.

Field-by-field detail, the first-snapshot and first-run-after-upgrade cases, and how to answer
"where is host X": [references/reading-results.md](references/reading-results.md).

## Unattended runs

A scheduled run never prompts, so it always names its snapshot repo: `--network NAME` (as saved
with `--set-repo`) or `--repo PATH`. Then a changed default can't move it. When the user asks how
to schedule it, show them the exact line for their system, with the skill folder and their network
filled in. Create the scheduled task only if they then ask you to; never on your own:

- Linux or macOS cron, every day at 06:00:
  `0 6 * * * python3 <skill folder>/scripts/snapshot.py --network NAME`
- Windows Task Scheduler: `schtasks /Create /SC DAILY /ST 06:00 /TN network-snapshot /TR
  "py <skill folder>\scripts\snapshot.py --network NAME"`

The password must come from somewhere a scheduled task can read (the OS store of the same
user, or `NETOPS_SECRET_<NAME>`).

## Before and after a change

Run a snapshot before the change and another after it, then report the diff between the two
commits (`git -C <repo> diff <before> <after>`) and the host changes. Profiles marked `untested`
were written from vendor docs; if their output looks wrong (a command rejected, a noisy line that
changes every run), say so and suggest the profile fix (`references/profiles.md`).
