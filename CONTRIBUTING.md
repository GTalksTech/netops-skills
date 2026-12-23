# Contributing

Contributions of any size and skill level are welcome. You don't have to write code to help.

## Ways to help

**Test a skill on your gear.** This is the most useful thing you can do. Most platforms are
written from vendor docs and have never run on a real device. Run a skill in your lab or
network, then open a [test report](https://github.com/GTalksTech/netops-skills/issues/new?template=1-test-report.yml).
"It just worked" counts. Looking for a place to start? Pick an issue labeled
[`good first issue`](https://github.com/GTalksTech/netops-skills/labels/good%20first%20issue).

**Report a bug** or **suggest a skill** from the [new issue page](https://github.com/GTalksTech/netops-skills/issues/new/choose).

**Ask a question or show what you built** in [Discussions](https://github.com/GTalksTech/netops-skills/discussions).

**Send a pull request.** Fixes, profile tweaks and docs can go straight to a PR. For a new
skill or a big rework, open an issue or discussion first so your time isn't wasted on something
that can't merge.

## Platform status

Each platform has a status for each skill:

| Status | Means |
|---|---|
| untested | Written from vendor docs, never run on a device |
| lab-tested | Passed the lab check on a virtual image (CML, containerlab, a vendor VM) |
| tested | Ran on real hardware |

A test report with evidence is how a platform moves up. If you tested it, your GitHub handle
goes in the profile as `tested_by`.

### What lab-tested takes

The platform passes the [lab check](evals/lab-check/README.md) on a virtual image, and the pull
request includes the recording it saved. One command takes three snapshots of one device and says
pass or fail:

1. The device is read with no errors. Every command it rejects is fixed in the profile, or listed
   with a reason as a limit of the virtual image.
2. A second snapshot with nothing changed commits nothing.
3. A third snapshot after one deliberate change, such as an interface description, commits only
   that change.

No secret value may appear in committed output. The recording has secret values hidden, and the test
suite replays it on every run, so a later change can't quietly break the platform. Read the
recording before you commit it: hostnames and addresses stay in.

The snapshot includes health output, so one recording backs the status of both network-snapshot and
network-health-check. Other skills still use the plain meaning: it ran on a virtual image.
FortiGate was marked lab-tested before this bar existed and has no recording
yet. No lab? A test report from your own gear still counts as evidence.

## The one rule: real evidence

Use AI to write your issue or PR, that's fine and encouraged. The output you paste has to come
from a real run, in a lab or on a real network. Redact hostnames, IPs, usernames and secrets
before you paste. A lab check recording is the one exception: it comes from a lab, so names and
addresses stay, and its secrets are already hidden.

## network-push

network-push changes device config, so its code is written by the maintainer. Bugs and ideas for
it are very welcome as issues.

## What to expect

I read every issue and PR within a week. If something doesn't fit the project, I'll say why.
Everyone here follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Thanks for helping make these skills work on more networks.
