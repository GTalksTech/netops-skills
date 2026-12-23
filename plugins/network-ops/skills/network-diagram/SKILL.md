---
name: network-diagram
description: Draw an editable draw.io network diagram from the show output network-snapshot already saved (CDP, LLDP, interface addresses, VLANs, trunks, port-channels) and/or a spreadsheet of links. One file with a page per layer (physical L1, subnets L3 with OSPF/EIGRP/BGP adjacencies, VLANs L2 with spanning-tree roots and blocked ports), finds firewalls and tunnels that neighbor discovery can't see, and keeps the diagram in git next to the snapshots. Read-only. Use when the user asks for a network diagram, topology map, L1/L2/L3 drawing, "draw my network", or a diagram from a spreadsheet of links.
---

# Network diagram

You run a bundled script, then explain its report. The script never touches a device: it reads
the snapshot repo network-snapshot keeps (the one the user chose on first use), and any
spreadsheet of links the user gives. It writes one draw.io file with three pages, an SVG preview of the Physical
page, a Markdown and a JSON report, and a links CSV into `<repo>/diagrams`, and commits them there.

Files in this skill's folder:
- `scripts/diagram.py`: the engine (`run`, `tag`).
- `scripts/preview.py`: draws the Physical (L1) page as one SVG for the chat.
- `scripts/drawio.py`: draws the pages. Parsers and link finding live in the plugin's shared
  library (`lib/topology`, `lib/devicetags`), shared with the other network-ops skills.

First time here, with no snapshots yet? `/network-ops:network-setup` gets everything ready. A
spreadsheet of links needs no setup.

## Rules

- Read-only. Never configure a device and never connect to one (no SSH, API or MCP calls to
  devices). Fresh data comes from network-snapshot: if the snapshot is old or missing, offer to
  run that skill first, then run this one.
- Never change `inventory.yaml` yourself. The `tag` command shows a role change; it is written
  only with `--write`, after the user approved that exact change.
- Don't move devices or redraw in the .drawio file by hand: the next run overwrites it. Tell the
  user to fix a device's place with its role tag, and a missing link with the spreadsheet.

## Run

```
python <skill folder>/scripts/diagram.py run [--network NAME | --repo PATH] [--links links.csv ...]
       [--site SITE] [--no-subnet] [--out DIR] [--no-export] [--no-commit] [--title TEXT] [--open]
```

- Snapshot repo: with no `--network` or `--repo`, the one network-snapshot uses (same settings).
  The run prints `Snapshot repo: <path> (network: <name>)` on stderr and `repo` in the report;
  tell the user where the diagram went.
- Exit code 3: something it needs is missing. Give the user the `message` from the last line on
  stderr (JSON). When it names `/network-ops:network-setup`, start that skill, then run this
  again. On `"error": "no_snapshot"`, offer to run network-snapshot first instead. Any other
  message says what to change in the command.

- `--links`: a CSV of links, repeatable. Columns `device, port, port, device` (header row
  optional); with a header, the columns `description`, `vlan`, `speed` and `site` are read too.
  Common header names (hostname, local interface, remote hostname, remote port, neighbor, a-end,
  z-end) are matched; the report's `spreadsheets` shows the mapping used. A sheet whose four link
  columns can't be mapped exits 2 with `"error": "bad_spreadsheet"` and writes nothing.
  With no snapshot repo set up, a spreadsheet alone is enough (`--out` then picks the folder).
- Any other sheet (other columns, `.xlsx`, a pasted table, or a `bad_spreadsheet` error): write
  a new CSV with the header `device_a,port_a,port_b,device_b` (plus `description`, `vlan`,
  `speed`, `site` when the sheet has them), show the user which of their columns went where,
  then pass the new file to `--links`. Never edit the user's original file.
- `--no-subnet`: neighbor and spreadsheet links only. Shows what CDP/LLDP alone miss.
- PDF and `.drawio.svg` copies are made when draw.io Desktop is installed; otherwise the report
  says so. The `.drawio` file needs nothing installed: app.diagrams.net, File > Open from > Device.
- `--open`: once every file is written, shows the diagram: in draw.io Desktop when installed,
  else in the default browser at app.diagrams.net with the diagram packed into the link (after
  `#`, so it never reaches draw.io's server). A diagram too big for a link isn't opened; the
  report says to use File > Open from > Device or install draw.io Desktop. Never pass it on your
  own: after an interactive run, ask "Open it in draw.io?" and run the same command plus `--open`
  only if the user says yes. A run without `--open` never opens anything.

The script prints a JSON report (also `<out>/report.json`): `links_by_kind`, `spreadsheets`, `subnet_links`,
`port_channels`, `roles`, `roles_to_confirm`, `roles_missing`, `unlinked_devices`,
`unknown_neighbors`, `spanning_tree` (`roots`, `blocked_ports`, `not_read`), `routing`
(`adjacencies`, `not_up`, `unplaced`), `coverage_gaps`, `files`, `exports`, `opened` (`how`: `desktop`, `browser`
or null, and `why`), `git`. `files.preview` is the Physical (L1) preview SVG.

## What the pages show

- **Physical (L1)**: every device by site, top to bottom by device role (provider, edge,
  firewall, core, distribution, access). Interface names at each end; a port-channel is one thick
  link with its member count. Hover a link for both interface descriptions.
- **Subnets (L3)**: each subnet as a node, with the interface and host address that joins it.
  Each OSPF, EIGRP or BGP adjacency is a line on the subnet it forms over ("OSPF area 0",
  "eBGP 65010-64500"); red with its state when not up. BGP between loopbacks is a dotted line
  between the two routers. The Physical page's link hover shows the same routing. Route tables
  and static routes are never drawn.
- **VLANs (L2)**: trunks labelled with their allowed VLANs, each switch's VLANs under its name.
  Each VLAN's spanning-tree root is an orange switch ("root: VLANs 10, 30"); a blocked port gets an
  ALT/BKP tag on its link end and "BLK <interface> <VLANs>" under its switch. Only drawn when the
  snapshot has VLAN output (Cisco IOS/IOS-XE today).

Link kinds (CONTEXT.md): a **neighbor link** is one a device reported by CDP or LLDP (solid
blue). A **subnet link** is two interfaces sharing a /30 or /31 that no neighbor protocol saw
(red dashed), a **tunnel** the same over tunnel interfaces (purple dashed). Spreadsheet links are
green. Firewalls and tunnels usually show up only as subnet links: say so, it's expected.

## Report to the user, in this order

0. **Show the Physical (L1) preview, every run.** Read `files.preview` and pass the SVG text,
   unchanged, to the client's inline visual tool (for example Claude desktop's visual or widget
   tool). Without one, show the `mermaid` block from `report.md`, or give the SVG's path. Say in
   one line: "The Physical (L1) page; the .drawio file has all three pages." Never redraw it yourself.
   Verified in Claude desktop on 2026-12-01: the preview draws inline in the chat.
1. One line: devices, links by kind, the pages written, and where the file is.
2. **Links neighbor discovery can't see** (`subnet_links`): which devices only appear through
   shared addresses, and that turning on LLDP where the device supports it would confirm them.
3. **Control plane**: one line each. Spanning tree: the root per VLAN (`spanning_tree.roots`) and
   any blocked ports, which on a redundant design are expected, not a fault. Routing: every
   adjacency in `routing.not_up` first, with its state; then the count of adjacencies up. Say it
   is network state at snapshot time, never the design intent.
4. **Coverage gaps**: devices with no CDP/LLDP output, LLDP off, or no snapshot, with the fix. A
   switch in `spanning_tree.not_read` or a protocol configured with no neighbor output is a gap:
   never fill it in from the neighbors.
5. **Unknown neighbors** (in CDP/LLDP, not in the inventory) and **unlinked devices** (in the
   inventory, no link found): both are drawn, never dropped.
6. **Device roles to confirm**: each guessed role with the reason, and the tag command to accept
   it. Ask before running any of them with `--write`:
   `python <skill folder>/scripts/diagram.py tag --device NAME --role ROLE [--network NAME | --repo PATH] [--write]`
   Roles are shared with every network-ops skill: a device is described once (docs/adr/0002).
7. Exports and git: whether the PDF/SVG copies were made, and whether the run was committed.
8. Opening it: without `--open`, ask "Open it in draw.io?" (interactive runs only). With it,
   say how it opened (`opened.how`); for `browser`, that the diagram stays in their browser and
   edits there aren't saved to the file. If `how` is null, give `opened.why`.

## Unattended runs

Run it right after the scheduled network-snapshot, so the diagram in git is always as current as
the last snapshot. A scheduled run never prompts, so it names the same network (or folder) as the
snapshot job: `--network NAME` or `--repo PATH`, never the default, which can change. When the
user asks how to schedule it, show them the exact line for their system, with the skill folder and
their network filled in. Create the scheduled task only if they then ask you to; never on your own:

- Linux or macOS cron, every day at 06:15:
  `15 6 * * * python3 <skill folder>/scripts/diagram.py run --network NAME`
- Windows Task Scheduler: `schtasks /Create /SC DAILY /ST 06:15 /TN network-diagram /TR
  "py <skill folder>\scripts\diagram.py run --network NAME"`

A scheduled run never changes the inventory: guessed roles are only listed in the report. It
never uses `--open` either: nobody is there to look, and it would start an app or browser on the
machine every day. Leave it out of the scheduled line.

## Platforms

Neighbor links read Cisco CDP and LLDP (IOS, IOS-XE, NX-OS) and Arista-style LLDP. Addresses come
from Cisco configs and FortiOS. VLANs, trunks, port-channels and spanning tree: Cisco IOS/IOS-XE.
OSPF and BGP: Cisco IOS/IOS-XE and FortiOS; EIGRP: Cisco IOS/IOS-XE. Lab-tested: spanning tree,
OSPF and eBGP on Cisco IOS (IOL), OSPF on FortiGate-VM. EIGRP and FortiOS BGP peers are read from
the vendors' documented output but untested. Other
platforms' devices are still drawn, with their missing pieces listed as coverage gaps. To add
one, add its parser to `lib/topology/parsers.py` and a test with real (redacted) output.
