# NetOps Skills

AI skills for network engineers. Install once with Claude Code, then run real workflows against your network.

Watch them in action: [How to Use Claude Code as a Network Engineer](https://youtu.be/njerxFIa974)

Built and maintained by [Garrett Masters](https://gtalkstech.com) of **G Talks Tech · The AI-Augmented Engineer**.

## Install

Add the marketplace once, then install the plugin:

```
/plugin marketplace add GTalksTech/netops-skills
/plugin install network-ops@netops-skills
```

## What's inside

**network-ops**, one plugin with every skill. New skills arrive as plugin updates.

| Skill | What it does |
|---|---|
| network-snapshot | Read-only snapshot of every device (configs and key state), saved to git, with Claude explaining what changed since last time. Cisco IOS/IOS-XE and FortiGate lab-tested; eleven more platforms included and marked untested. [Help test them](CONTRIBUTING.md). |
| network-health-check | Is the network healthy right now: whole network, one site or one device. Checks hardware, redundancy, routing, links, errors, spanning tree, CPU, logs and time, and reports findings worst first with the evidence. Read-only. |
| network-vuln-scan | Read-only vulnerability scan from your snapshots: CVEs on the versions you run, checked against the features you have on, ranked by real risk with CISA's BOD 26-04 method. Preview. |

Setup, vendors and read-only account steps: [plugins/network-ops/README.md](plugins/network-ops/README.md).

## Contributing

Help is welcome, and you don't need to write code. The most useful thing you can do is run a skill on your own lab or network and [send a test report](https://github.com/GTalksTech/netops-skills/issues/new?template=1-test-report.yml). Questions and show-and-tell go in [Discussions](https://github.com/GTalksTech/netops-skills/discussions). Everything else, pull requests included: [CONTRIBUTING.md](CONTRIBUTING.md).

## Related

Scripts, prompt packs, and lab templates live in [netops-toolkit](https://github.com/GTalksTech/netops-toolkit).
