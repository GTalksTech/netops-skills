# Release notes

What's new in the network-ops plugin, newest first.

To update, run `/plugin` in Claude Code, open the **Marketplaces** tab, select `netops-skills` and choose **Update
marketplace**. Then start Claude Code again.

## 0.5.8 (2027-01-02)

**Setup: every device is checked for a config it can't show**

Setup tried a snapshot's commands on one device per platform. If that device's account had more rights than the others',
setup looked fine and the first snapshot then had no config for them. Now it also asks every other device that let it in
for its config, and names:

- **devices that refuse it,** so you can fix the account before the first snapshot
- **devices that gave no answer,** with the reason

What changes for you: this is one more login on each device during setup. A wrong password still stops after three
refused logins across all devices, to keep the account from being locked.

Tested with simulated devices, not on a live network.

Thank you to [willowquant](https://github.com/willowquant) for this one
([#166](https://github.com/GTalksTech/netops-skills/pull/166)).

## 0.5.7 (2027-01-01)

**Check Point: failed commands and cut logs are no longer read as good answers**

- **More R82.10 errors are recognized:** a cluster or syslog command that fails is now reported as refused. Before, its
  error text was saved as if it were the answer.
- **Long logs:** `show syslog logs` appears to stop at 512 KiB, which can drop the newest entries. The health check now
  warns you when a log is that long.

Tested on error text and log sizes recorded from real R82.10 gateways, not on a live gateway.

Thank you to [willowquant](https://github.com/willowquant) for both fixes
([#163](https://github.com/GTalksTech/netops-skills/pull/163),
[#164](https://github.com/GTalksTech/netops-skills/pull/164)).

## 0.5.6 (2026-12-31)

**Post-quantum check: in line with the new NSA and NIST guidance**

On December 30, 2026, NSA, CISA and NIST asked everyone to
[replace some older algorithms before the rest](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/).
The check now reads which Diffie-Hellman groups each VPN allows and ranks by that too.

- **Replace now:** groups 22, 23 and 24, which NSA names, and 1, 2, 5 and 25, which NIST no longer allows. These come first,
  with a step you can do today, even where ML-KEM needs an upgrade.
- **Replace soon:** elliptic curves other than P-384 and P-521, such as group 19 (P-256). On a VPN that crosses the internet they
  now rank ahead of how long its data must stay private.
- **Groups 20 and 21 are a stopgap.** NIST [deprecates them after 2028](https://csrc.nist.gov/projects/crypto-transitions). ML-KEM is
  still the goal.
- **Certificates and host keys** no longer all "can wait": P-256 and Ed25519 keys are due by the end of 2027, and a DSA key goes to
  the top of the list.

Also fixed: on a Check Point, a "how to fix it" text could show `<hidden>` in place of the VPN community's name.

What changes for you: the order in your next report can differ. The workbook has a new column with the groups of each VPN, and
one for certificates.

Not covered: the groups of a remote-access VPN, and a group your saved output leaves out, such as a default. The report never
guesses those. Neither agency names Curve25519 key exchange (group 31), so the report says that too.

## 0.5.5 (2026-12-31)

**Snapshot: a device that refuses its config command is no longer counted as OK**

A read-only account with too few rights could log in, have its config refused, and still show as OK. The report now has
a warning for that device with the likely fix, and the commit message counts it separately, such as
`3 ok, 0 failed, 4 with rejected config`. This works on every platform.

**Snapshot: Check Point with LLDP off no longer commits a change on every run**

`show lldp peers` printed the time in its warnings, so every run looked like a change. The time is now hidden. Your
first snapshot after this update shows that one change, then it stays quiet.

Tested on output recorded from real gateways, not on a live Check Point.

Thank you to [willowquant](https://github.com/willowquant) for both fixes
([#159](https://github.com/GTalksTech/netops-skills/pull/159),
[#160](https://github.com/GTalksTech/netops-skills/pull/160)).

## 0.5.4 (2026-12-29)

**Vuln scan: Check Point gateways**

The scan now covers Check Point Gaia Security Gateways. It matches your version and Jumbo Hotfix take against Check
Point's own security advisories, with CVE.org as a cross-check.

- **No expert mode:** the take comes from the saved output of `show installer cpinfo` or
  `show installer packages installed`.
- **If the take can't be read:** the report says so and names the read-only permission to grant. It never guesses.
- **Fixes and workarounds:** each advisory's article is read for the fixed takes and the solution text.

Tested on saved copies of Check Point's advisories and a recording of an R82 lab gateway. Not tested on a gateway with a
Jumbo Hotfix installed.

**Reports:** two scans that finish in the same minute now keep their own reports. The second gets `_2` in its name.

Thank you to [willowquant](https://github.com/willowquant) for the Check Point work
([#152](https://github.com/GTalksTech/netops-skills/pull/152)).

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
