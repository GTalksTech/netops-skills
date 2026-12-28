# network-ops shared library

Code that more than one network-ops skill uses lives here once, not copied into each skill
(ADR 0001, `docs/adr/0001-split-security-skills-share-plugin-code.md`). Skills ship together in
this plugin, so a skill's scripts can rely on this folder being next to `skills/`.

## Layout

One Python package per job, each a folder directly under `lib/`:

| Package | What it does | Used by |
|---|---|---|
| `devicefacts/` | Device facts from saved snapshot files (and, for FTD, saved FMC device records): version, model, internet-facing interfaces, general features (web UI, SNMP, IKE, SSL VPN, Smart Install; never one invented for a single advisory) on / off / unknown, each with the lines that prove it | network-vuln-scan, network-snapshot (host table; the inventory's `fmc:` scope), network-diagram (role and kind) |
| `devicelogin/` | The read-only login: `load_profile` (a platform profile, refused unless every command is a plain read), `connect` and `conn_params` (Netmiko, with the FortiGate guard), `send_read` (one command's output, ended by the profile's `prompt` when it has one), `is_unsupported` (the device refused a command); `tls.context`, the certificate check of a server read over HTTPS | network-snapshot, network-setup |
| `credentials/` | A device password by credential name: environment variable, then the inventory's command, then the OS credential store | network-snapshot, network-push, network-setup, and the Switch Bench (`bench/switch/`) |
| `snapshotfiles/` | Where network-snapshot saves what it collects: `slug(cmd)`, the file a show command's output goes to (`show running-config` → `show-running-config.txt`); `fmc_records_path` and `api_state_path`, the files its REST API collectors write (FMC device records, committed; collector state and the FortiGate IPS log under `.snapshot/api/`); `read_json`; `check_command`, the read-only rule for every command network-snapshot sends (show, get, display; no pipe that writes), which a skill asking it to run a command checks first; `state_dir` and `saved_path`, a device's state folder outside git and one saved file wherever it is kept | network-snapshot, network-vuln-scan, network-diagram, network-pqc-readiness |
| `devicefacts/fortigate_api.py` | Which FortiGates have their IPS log read over the REST API: `entries(devices)` from the inventory (`api_credential` and its settings), with the problems of any left out | network-snapshot, network-vuln-scan |
| `devicetags/` | The device tags every skill reads from the inventory (role, criticality, exposure; ADR 0002): role guessing, `kind` derived from role, and the approved-only tag writer | network-diagram, devicefacts |
| `topology/` | Devices and links from saved show output: CDP/LLDP neighbor links (with each neighbor's address, capabilities and version text), subnet and tunnel links, port-channels, VLANs, trunks, spreadsheet links | network-diagram, network-setup |
| `devicefacts/tables.py` | Rows from host and link tables: ARP, MAC table, trunks, CDP/LLDP, DHCP snooping and server bindings, FortiGate ARP and interface addresses, Arista EOS ARP, MAC table, LLDP and interface addresses; `norm_mac`, `short_if` | hosttable |
| `snapshotrepo/` | Which snapshot repo a run uses (flags, `NETOPS_REPO`, a `.netops.yaml` pointer, the saved default), and `--set-repo`'s writer of the user settings file (ADR 0003) | network-snapshot (and health check through it), network-diagram, network-push, network-setup |
| `prereq/` | What each skill needs before it can run (packages, snapshot repo, inventory, password, a first snapshot) and the message it stops with when one is missing | every skill with a script, snapshotrepo |
| `askedcommands/` | Which read-only command network-snapshot would run for one a skill needs (`runnable`), and the run of the commands the user said yes to through `snapshot.py --run-commands` (`run`) | network-vuln-scan, network-pqc-readiness |
| `snapshotage/` | When each device's saved output was taken (network-snapshot's last run report, else git), and an age in words | network-vuln-scan, network-pqc-readiness |
| `datafolder/` | The folder a skill keeps one network's data in, outside git: read from the inventory, refused inside the snapshot repo, saved there keeping comments | network-vuln-scan, network-pqc-readiness |
| `vpnfacts/` | What the engineer said about a VPN, kept in the inventory's `vpns:` list (ADR 0002): whether its data must stay private for more than 5 years. Reads it, finds one VPN's answer, and is the approved-only writer | network-pqc-readiness |
| `tablefile/` | Tables a person opens in Excel: a workbook sheet with a frozen header, filters, widths and links, or a CSV without `openpyxl`. Text is never a formula | network-vuln-scan, network-pqc-readiness |
| `inventoryedit/` | How a writer changes `inventory.yaml`: as text, so comments, layout and line endings stay, written beside it and swapped in only when it reads back as it should | devicetags, datafolder, vpnfacts |
| `hosttable/` | The host table: those rows joined into one row per address (ip, mac, vrf, vlan, device, port, kind, sources, note), CSV in and out, new and gone since the last run | network-snapshot |

Rules for a new package:

- Its own folder with an `__init__.py` that says, in its header, what it does and how to call it.
- Settings it owns (YAML) sit inside its folder; skill-specific settings stay in the skill.
- Tests in `lib/tests/test_<package>.py`, run by `py -m pytest` from the repo root.
- Only Python 3.9+ and `pyyaml` (`credentials` also uses `keyring`, already a snapshot
  dependency). Read-only unless the package's job is to write.

## Importing from a skill

A skill script puts `lib/` on the import path, then imports the package. Each skill that uses the
library does it with the same three-line module, `scripts/pluginlib.py`:

```python
import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import devicefacts
```

## prereq

```python
import pluginlib, prereq
prereq.require_packages("network-diagram")                  # before the script's own `import yaml`
inv = prereq.read_inventory("network-push", repo / "inventory.yaml")
prereq.stop("network-snapshot", "no_password", names=["svc-ro"], failures=failures)
```

`prereq.SKILLS` lists, per skill, the packages its script imports and what else it can stop for. A
new skill adds its entry there and writes no message of its own. When something is missing the run
prints one JSON line on stderr and exits 3; nothing ever prompts, so a scheduled run gets the same.
It is the last line on stderr (the snapshot repo banner may come before it):

| `error` | Extra keys | The message sends the user to |
|---|---|---|
| `missing_packages` | `packages` (requirement lines), `python` | network-setup |
| `no_snapshot_repo` | `settings` | network-setup |
| `no_inventory` | `inventory` (path), `found` (the file is there but lists nothing) | network-setup |
| `no_password` | `names`, `failures` (per device: the methods tried) | network-setup |
| `no_snapshot` | `repo` | network-snapshot |

Every one also has `message` and `skill`. One device with no password is that device's failure in
the report, not a stop. `no_snapshot_repo` with a `networks` key (several networks, no default) or a
`needs` key (a diagram from a spreadsheet, no `--out`) is not a setup gap: its message says which
flag to add.

## snapshotrepo

```python
loc = snapshotrepo.resolve(repo=args.repo, network=args.network)   # RepoError if none
snapshotrepo.announce(loc)              # "Snapshot repo: <path> (network: <name>)" on stderr
report.update(snapshotrepo.report_fields(loc))                     # repo, network (, repo_note)
snapshotrepo.set_repo(path, network=None, replace=False)           # what --set-repo does
```

One snapshot repo per network, outside project folders, its location asked on first use
(docs/adr/0003). `resolve` tries, in order, and the first that answers wins:

1. `--repo PATH` or `--network NAME`.
2. `NETOPS_REPO` (a path).
3. `.netops.yaml`, the nearest one at or above the current folder. It holds only
   `network: NAME` and no data, so a project may commit it.
4. The settings file's `default:` network (or its only network).
5. Back-compat: no networks saved yet, but `~/network-snapshots/inventory.yaml` exists (the
   default before 0.3.2). That folder is saved as network `main`, the default, and `loc["note"]`
   says so once; `announce` prints it.
6. Nothing: `RepoError` with `code` `no_snapshot_repo`. The script never prompts, guesses or
   creates a repo; `snapshotrepo.fail(e, skill)` prints one JSON line on stderr and exits 3, with
   the message from `prereq` that sends the user to network-setup.

Other codes: `unknown_network` (a name no network has), `bad_settings`, and from `set_repo`,
`network_exists` (the name already points to another folder: needs `replace=True`, the old folder
is left alone) and `path_in_use` (another network already uses that folder). `set_repo` creates
the folder, never touches another network's entry, and makes the first network the default.

The banner and the JSON report go to different streams on purpose: stdout stays one JSON
document that tests and callers parse.

**Settings file.** `networks: {NAME: PATH}` and `default: NAME`, at:

- `NETOPS_CONFIG`, when set (tests always set it, through `plugins/conftest.py`);
- else `$XDG_CONFIG_HOME/netops/config.yaml`, default `~/.config/netops/config.yaml`, on Windows too.

Not `%APPDATA%`, where it was up to 0.4.1: Windows gives the Microsoft Store's Python a private copy
of that folder (docs.python.org/3.11/using/windows.html, "Redirection of local data"), so on a PC with two Pythons each saw its own
settings (found in the lab, 2026-12-23). What is saved there is copied over once.

Why not the plugin data folder: the Claude Code plugins reference
(code.claude.com/docs/en/plugins-reference, "Environment variables", checked 2026-11-28) defines
`${CLAUDE_PLUGIN_DATA}` (`~/.claude/plugins/data/<id>/`), but exports it only to hooks, MCP and
LSP servers, not to commands Claude runs through the Bash tool, and cron or Task Scheduler never
see it. It is also deleted when the plugin is uninstalled. The snapshot repo's location has to
outlive the plugin and be found the same way from Claude and from a scheduled run, so it lives
in the user's home folder.

## devicefacts

```python
platforms = devicefacts.load_platforms()            # devicefacts/platforms.yaml
rec = devicefacts.read_device(entry, repo, platforms)
```

`entry` is one inventory entry (`name`, `site`, `device_type`, optional `kind` and
`exposure: public|internal`); `repo` is the network-snapshot repo. The device's files are read
from `<repo>/<site>/<name>/`. A skill may merge its own per-platform settings into `platforms`
(network-vuln-scan adds its CVE settings); each entry needs `vendor`, `kind`, `version` and
`config`.

The record:

| Field | Meaning |
|---|---|
| `version`, `model` | Read from the show output named in `platforms.yaml` |
| `version_evidence`, `model_evidence` | `<file>: <the line read>` |
| `os`, `os_evidence` | Which OS the device runs where one platform covers two (`cisco_ios`: `IOS XE` or `IOS`), from the `os:` rules in `platforms.yaml`; `None` elsewhere |
| `internet_facing`, `exposure_reason` | Whether the device faces the internet, and why (inventory override, interfaces, or an assumption for firewalls and unparsed configs) |
| `internet_interfaces` | `[{name, why, evidence}]`: each internet-facing interface or zone and its config lines |
| `interface_ips` | Every interface address (used to match event targets to a device) |
| `features` | `{name: {state, internet, where, evidence, detail}}` |
| `hostname`, `vendor`, `kind`, `notes` | `notes` lists what could not be read and why |
| `_parsed` | `{text, facts, dev}`: the parsed config, for a caller that runs config checks on the same facts. Drop it before saving the record |

A feature's `state` is `on`, `off` or `unknown`:

- `on` and `off` carry the lines that decided them in `evidence` (secrets masked), or, when a
  feature is off because no line turns it on, a `detail` that says which line is missing.
- `unknown` means the saved output cannot show it: a missing `vstack` line on a Catalyst
  switch, a nearly empty config, a config that parsed to no interfaces. Its `internet` is
  `None`. A caller must never treat it as off.

Readers: `ios.py` (IOS, IOS-XE), `asa.py`, `fortios.py`, `panos.py`, `junos.py`; each has
`read(text, dev) -> facts` and a `FEATURES` tuple. Text parsers are in `parsers.py`, address
and naming rules in `net.py` and `naming.yaml` (the interface names that mean "internet" or
"segment": edit for your naming), secret masking in `mask.py`.

### FTD through FMC (`devicefacts.fmc`)

Cisco FTD is managed through its Firewall Management Center, so its facts do not come from a
snapshot folder. The inventory lists each FMC under `fmc:` (next to `devices:`; network-snapshot's
SSH logins ignore it, its FMC collector reads it):

```python
entries, problems = devicefacts.fmc.entries(inventory)     # [{name, host, site, username, ...}], [why left out]
entries, problems = devicefacts.fmc.in_scope(inventory, site, device)   # the FMCs a run targets
recs = devicefacts.fmc.read(entry, saved, platforms, inventory.get("defaults"))
tags_entry = devicefacts.fmc.ftd_entry(entry, rec["name"], inventory.get("defaults"))
```

`saved` is that FMC's device records as network-snapshot's FMC collector read them from FMC's
read-only REST API (`skills/network-snapshot/scripts/fmc_api.py`), committed to
`<repo>/<site>/<fmc name>/fmc-device-records.json` (`snapshotfiles.fmc_records_path`):
`{fmc, server_version, domains, tls, devices: [{id, name, domain, sw_version, model,
model_number, ftd_mode}]}`, plus `collected`, the read time a caller takes from the collector's
status file (`snapshotfiles.api_state_path(..., FMC_STATUS)`, field `read_at`). Each FTD gets a normal record (platform `cisco_ftd`, `version` from
`sw_version` with the FMC and read time as its evidence, `model`), plus `source: fmc`,
`managed_by`, `collected` and `domain`. There is no config: `features` is empty and exposure is
the FTD's `exposure` tag (under the fmc entry's `ftd: {<name>: {criticality, exposure}}`), else
a firewall's assumed edge. `cisco_ftd` in `platforms.yaml` has `source: fmc` and no `version` or
`config` block; `read_device` on one listed under `devices:` returns a note saying to use `fmc:`.

### Check Point management servers (`devicefacts.checkpoint`)

A Check Point gateway doesn't hold its own VPN settings. `checkpoint.entries(inventory)` reads the servers under
`checkpoint_mgmt:`, `checkpoint.in_scope(inventory, devices)` gives the ones a run reads: all of them when it has a
`checkpoint_gaia` device. network-snapshot saves each gateway's VPN settings in that gateway's own folder
(`snapshotfiles.CHECKPOINT_VPN`), where network-pqc-readiness reads them.

Adding a platform: an entry in `devicefacts/platforms.yaml` (version file and regex, config file,
`parser: none` until a reader exists). A new reader is a module with `read(text, dev)` added to
`READERS` in `devicefacts/__init__.py`.

## credentials

```python
creds = credentials.Credentials(inventory.get("credentials"))   # CredentialError on a bad setting
pw = creds.get(name)          # the secret, or CredentialError naming each method tried
creds.source(name)            # which method had it, in words for a report; None if none did
credentials.store(name, pw)   # what --set-credential does: into the OS store
```

`name` is a credential name: the inventory entry's `credential`, else its `username`. `get` tries,
in order, and the first that has a secret wins:

1. `NETOPS_SECRET_<NAME>` (`credentials.env_name(name)`: capitals, other characters as `_`).
2. The inventory's `credentials.command` (argv list, or one line split like a shell), with
   `{name}` replaced. Run with no shell, stdin closed, `credentials.timeout` seconds (30; on
   timeout the command and its children are killed). Its stdout, read as UTF-8, minus the
   trailing newline is the secret. A non-zero exit, empty or non-UTF-8 output, a timeout or a
   missing program passes to the next method; the reason keeps only the exit code or the kind of
   failure, never anything the command printed on stdout or stderr.
3. The OS credential store via `keyring`, service `netops-skills` (the same entries network-snapshot
   and network-push always used).

A caller makes one `Credentials` per run: each name is looked up once and kept in memory only, so
a run asks the vault once per name, not once per device. Never print, log or save what `get`
returns; the `CredentialError` text is safe to put in a report.
