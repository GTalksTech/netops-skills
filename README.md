# NetOps Skills

AI skills for network engineers. Install once with Claude Code, then run real workflows against your network.

<img src="docs/assets/install-demo.svg" width="100%" alt="Claude Code terminal: the two install commands, then &quot;is the network ok at hq?&quot; runs network-health-check on 9 devices and reports one High finding">

Watch them in action: [How to Use Claude Code as a Network Engineer](https://youtu.be/njerxFIa974)

Built and maintained by [Garrett Masters](https://gtalkstech.com) of **G Talks Tech · The AI-Augmented Engineer**.

## Install

Add the marketplace once, then install the plugin:

```
/plugin marketplace add GTalksTech/netops-skills
/plugin install network-ops@netops-skills
```

Then run `/network-ops:network-setup`. Give it one device's address and it finds the rest, asks before it logs in to them, and gets you to a first snapshot.

## What's inside

**network-ops**, one plugin with every skill. New skills arrive as plugin updates. What changed in each: [release notes](CHANGELOG.md).

| Skill | What it does |
|---|---|
| network-setup | Start here. Gets everything ready: checks what is missing, finds your devices from one address over CDP and LLDP (it logs in only to the ones you approve), tests the logins and offers the first snapshot. Never changes a device. New: lab-tested on Cisco IOS and FortiGate. |
| network-snapshot | Read-only snapshot of every device (configs and key state), saved to git, with Claude explaining what changed since last time. Cisco IOS/IOS-XE, FortiGate, Arista EOS, Check Point Gaia and Extreme EXOS lab-tested; nine more platforms included and marked untested. [Help test them](CONTRIBUTING.md). |
| network-health-check | Is the network healthy right now: whole network, one site or one device. Checks hardware, redundancy, routing, links, errors, spanning tree, CPU, logs and time, and reports findings worst first with the evidence. Read-only. |
| network-vuln-scan | Read-only vulnerability scan from your snapshots: CVEs on the versions you run, checked against the features you have on, ranked with CISA's BOD 26-04 method. Preview. |
| network-pqc-readiness | Is the network ready for post-quantum encryption: where Cisco IOS XE, FortiGate and Check Point devices use encryption, what the vendor's own pages say each release supports, and what to do first. One page and an Excel workbook. Read-only. Preview. |
| network-diagram | Editable draw.io diagram from your snapshots and/or a spreadsheet of links: physical, subnet and VLAN pages, including the firewalls and tunnels CDP/LLDP can't see. Read-only, kept in git next to the snapshots. |

Setup and vendors: [plugins/network-ops/README.md](plugins/network-ops/README.md). Read-only account steps: [accounts.md](plugins/network-ops/skills/network-setup/references/accounts.md).

## Contributing

Help is welcome, and you don't need to write code. The most useful thing you can do is run a skill on your own lab or network and [send a test report](https://github.com/GTalksTech/netops-skills/issues/new?template=1-test-report.yml). Questions and show-and-tell go in [Discussions](https://github.com/GTalksTech/netops-skills/discussions). Everything else, pull requests included: [CONTRIBUTING.md](CONTRIBUTING.md).

## Related

Scripts, prompt packs, and lab templates live in [netops-toolkit](https://github.com/GTalksTech/netops-toolkit).
