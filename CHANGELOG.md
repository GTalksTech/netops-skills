# Release notes

What's new in the network-ops plugin, newest first.

To update, run `/plugin` in Claude Code, open the **Marketplaces** tab, select `netops-skills` and choose **Update
marketplace**. Then start Claude Code again.

## 0.5.4 (2026-12-29)

**Vuln scan: Check Point Gaia advisories and Jumbo Hotfix takes**

The vulnerability scan now covers Check Point Gaia Security Gateways (`checkpoint_gaia`), matching both major version
and Jumbo Hotfix take against Check Point's public Security Advisories index with CVE.org as cross-check and fallback.

- **Jumbo Hotfix takes without expert mode:** reads the installed Jumbo Hotfix take from saved clish output
  (`show installer cpinfo`, fallback `show installer packages installed`), reporting `Take 0` when no Jumbo Hotfix is
  installed instead of guessing. When `show version all` is absent, falls back to the Management API output for the
  major version.
- **Clear coverage gap when the take can't be read:** if neither clish command is saved or allowed, the report opens
  with a coverage gap naming the read-only Gaia clish `installer` role permission and Management API read-only login.
- **Advisory index and fixed takes:** reads Check Point's public `getAllActive` index for affected ranges, fixed Jumbo
  Hotfix takes (`Prior to JHF Take N` / `Below take N`), vendor severity and CVSS. Each advisory's `sk` article is read for its solution (the workaround) and check commands; when the index only says `Details in SK` or gives bare take numbers, the fixed Jumbo Hotfix takes named in the `sk` article are used.

Tested on saved copies of Check Point's advisory index, CVE.org records and the R82 lab VM recording (not yet tested
against a gateway with an installed Jumbo Hotfix Accumulator).

## 0.5.3 (2026-12-29)

**Vuln scan: a first FortiGate scan no longer gets your PC refused by Fortinet**

The first scan asked Fortinet for hundreds of advisories, six at a time, and Fortinet's site started refusing the PC
partway through. The scan now asks for one at a time, starting with the CVEs most likely to affect your FortiGates.

- **The first scan takes longer:** allow 5 minutes or more for Fortinet's advisories. Later scans reuse them.
- **If Fortinet still refuses:** the scan stops asking, the report says how many advisories are missing, and your next
  scan carries on from there.
- **Good data stays:** a refusal never replaces Fortinet advisories you already have with less exact data.

## 0.5.2 (2026-12-29)

**Vuln scan: upgrade targets for Fortinet, HPE Aruba and SonicWall**

The scan now reads which release fixes each CVE from these vendors' own advisories, so it can name an upgrade target for
FortiGate, Aruba AOS-CX, ArubaOS-Switch, ArubaOS and SonicWall devices. Before, it often had none to give.

- **It stays on your hardware:** a Gen 6 SonicWall is never told to install Gen 7 software, and an Aruba switch is never
  offered a build made for another switch family. If no fix exists for your hardware, the scan doesn't invent one.
- **Unreleased fixes are skipped:** a release the vendor only calls "upcoming" is never your target.
- **No waiting after the update:** your next scan with internet access reads the advisories that affect your devices
  again, instead of using saved copies for up to 30 days. If a vendor's site can't be reached, the saved copy is kept.

The Aruba and SonicWall parts are tested on the vendors' advisories, not on a real device.

Thank you to [willowquant](https://github.com/willowquant) for these fixes
([#145](https://github.com/GTalksTech/netops-skills/pull/145), [#147](https://github.com/GTalksTech/netops-skills/pull/147)).

## 0.5.1 (2026-12-28)

**Vuln scan: no more blank upgrade target when the fixes are on different trains**

With a Cisco PSIRT key, the scan could leave "upgrade to" blank when one CVE was fixed on an in-between release train and
another on a later one. On IOS XE 17.16.1a, for example, it never saw that 17.18.4 fixes them all.

- **The scan now checks with Cisco:** it asks about the fix releases Cisco's advisories name, and picks one only when
  Cisco's data shows it is clear of your CVEs.
- **If no single release can be shown to fix everything,** the report tells you which releases it looked at and which CVEs
  are in the way.

Tested with real Cisco data on saved snapshots of 11 virtual IOS XE 17.16.1a devices. The "no single release" message is
covered by offline tests only.

Thank you to [willowquant](https://github.com/willowquant), our first community contributor, for this fix
([#143](https://github.com/GTalksTech/netops-skills/pull/143)).

## 0.5.0 (2026-12-28)

**New skill: is your network ready for post-quantum encryption?**

Someone can record encrypted traffic today and read it years from now, once a quantum computer can break the key
exchange. `network-pqc-readiness` tells you where you stand. You don't need to know anything about post-quantum
encryption first.

Take a snapshot, then ask "is my network ready for post-quantum?". You get:

- **A one-page report:** a table of your VPNs, what to fix first and how, and what can wait.
- **An Excel workbook:** every finding with its proof and a link to the vendor's page. It needs `pip install openpyxl`; you
  get CSV files without it.
- **A change plan for the finding you pick:** checks before and after, and a rollback. You make the change; the skill
  never does.

A saved config can't prove that a VPN really uses post-quantum encryption. For a FortiGate or a Check Point, the skill
gives you a command to run and tells you where to save its output.

It covers Cisco IOS XE, FortiGate and Check Point. It also calls out GRE tunnels that have no encryption at all.

**Check Point support**

- network-setup can add a Check Point and its management server.
- network-snapshot saves the gateway's config, and its VPN settings from the management server with a read-only login.

**More platforms lab-tested**

- network-snapshot and network-health-check are now lab-tested on Arista EOS, Extreme EXOS and Check Point Gaia, on
  virtual devices.

**Better FortiGate snapshots**

- 31 more config sections are saved, so your first snapshot after the update shows them as new.
- More secrets are hidden, such as tokens and webhook headers. Snapshots you took before this update may still hold
  them in the git history, so keep that repo private.

**Live VPN details on Cisco**

- A snapshot also runs `show crypto ikev2 sa detail` and `show crypto ipsec sa detail`. If your read-only account can only
  run listed commands, it may need both added. See the
  [account steps](plugins/network-ops/skills/network-setup/references/accounts.md).

**Good to know**

- The new skill is lab-tested on 11 virtual Cisco IOS XE devices, a FortiGate and a Check Point on
  R82.10, with a live post-quantum VPN between the two firewalls.
- Not tested yet: Cisco hardware, a live Cisco VPN, a VPN between two FortiGates, and Check Point clusters and star
  communities.
- Something wrong or unclear? [Send a test report](https://github.com/GTalksTech/netops-skills/issues/new?template=1-test-report.yml).

## Before 0.5.0

See the [merged pull requests](https://github.com/GTalksTech/netops-skills/pulls?q=is%3Apr+is%3Amerged).
