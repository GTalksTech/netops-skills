# How a finding is ranked

network-vuln-scan gives every CVE and event finding a **priority P1 to P4** from fixed rules, and
a **score from 0 to 100** that orders findings inside one priority. The priority does the real
work; the number only sorts findings that share a priority.

The parked configuration checks (seccheck.py, the future network-hardening-audit and
network-lifecycle-check skills, ADR 0001) still use the CISA BOD 26-04 deadline model described
in the second half of this file. The parts about config findings (house rules 4, 5, 8, 10,
the config waivers under accepted risk, and counting rules 11-13 beyond CVEs) belong to those checks. They are kept here
because those skills will reuse the same method.

## Contents

- The short version
- Why this method
- The questions
- The priority rules
- Asset criticality
- How the priorities line up with BOD 26-04 Table 1
- The score inside a priority
- Checked against the lab
- Parked config checks: CISA BOD 26-04, Table 1
- House rules (our judgment, not CISA's)
- Passes, not applicable, not visible (config checks)
- Accepted risk (config checks)
- Counting: distinct problems, hygiene and dependent checks
- Reading a finding

## The short version

1. Answer the questions below about the finding on each device: reachable from the internet?
   actively exploited? targeted on this network? automatable? total control?
2. The priority rules turn the answers into P1, P2, P3 or P4. Only the device's asset
   criticality can then move it, by one level at most. Nothing else can: not CVSS, not EPSS.
3. The score places the finding inside its priority's band: more of the decision factors and a
   higher severity score higher. EPSS breaks ties between equal scores and nothing else.

## Why this method

- **CVSS alone is not risk.** FIRST, who publish CVSS, say the base score "should not be used
  alone for patch prioritization". A CVSS 9.8 bug on an internal switch nobody can reach
  matters less than a CVSS 7.2 bug being exploited on your internet-facing firewall.
- **Rules, not weights, set the priority.** A weighted sum can let a high-CVSS internal finding
  outrank an actively exploited, internet-reachable one. Fixed rules make that impossible: an
  actively exploited, internet-reachable vulnerability is always P1.
- **CISA already chose the decision factors.** CISA BOD 26-04 (June 2026) ranks every
  vulnerability on four questions (publicly exposed, in the KEV, automatable, technical impact),
  "informed by" CISA's Stakeholder-Specific Vulnerability Categorization (SSVC). We use the same
  factors. Both are US government work, so they can be reused freely. We implement from the CISA
  documents, not from the CERT/CC SSVC material (CC BY-NC).
- **A forecast never sets a priority.** EPSS estimates how likely exploitation is in the next 30
  days. FIRST says there is no universal EPSS threshold and EPSS should never be multiplied by
  CVSS. "Actively exploited" means real attacks (CISA KEV or the vendor), never a forecast.

## The questions

| Question | For a CVE | For an event finding | For a config finding (parked) |
|---|---|---|---|
| **Reachable from the internet** (BOD 26-04: publicly exposed)? Can an untrusted host on the internet reach the vulnerable thing? | If the advisory names a feature (web UI, SSL VPN, GlobalProtect, AnyConnect, J-Web, management interface), is that feature on an internet-facing interface in this config? If it names none: does the device face the internet? | Did the events come from a public address? | Is the misconfigured service reachable from an internet-facing interface? |
| **Actively exploited?** Attackers are known to be using it anywhere in the world. | In CISA KEV, or the vendor's advisory reports exploitation | The signature is tied to a KEV CVE | (known exploited) The check cites documented attacks on this exact weakness (listed per check in `research/sources.md`), and the instance is exposed |
| **Targeted?** This network's own logs show attempts against a vulnerability a device here is affected by. | Your IPS or threat events show attempts at this CVE | EV-TARGETS-VULNERABLE: yes | Not used |
| **Automatable?** Can an attacker script every step? | CISA's answer for that CVE (Vulnrichment). If CISA has none yet: network attack, no privileges, no user interaction in the CVSS vector | Yes (it's traffic hitting your firewall) | Set per check in `settings/checks.yaml`, with its source |
| **Total control?** Does the attacker end up controlling the device, or what it guards? | CISA's answer (Vulnrichment). If none: CVSS confidentiality AND integrity impact both High | The tied CVE's answer, else yes only when the signature is critical | Set per check |

**Attack vector overrides exposure.** If the CVE's CVSS vector says Adjacent, Local or Physical,
the CVE is scored as not reachable from the internet, whatever the device faces. In CVSS,
Adjacent means the attack can't cross a routed boundary, and Local or Physical need access to the
device itself (FIRST CVSS specification, Attack Vector).

"Internet-facing" comes from the config: a public IP on the interface, a FortiOS `role wan`,
or an interface or zone named like untrust/outside/wan/internet. You can override any device
in the inventory with `exposure: public` or `exposure: internal`. If the check can't read
a firewall's interfaces, it assumes the firewall faces the internet for its CVEs, the same way
BOD 26-04 says "if one method finds it exposed, the answer is yes". It also stops trusting that
config for feature checks, so no CVE gets marked "feature off" from a config it couldn't read.
Interfaces in a management VRF or a management-only interface never count as internet-facing.
IPv6 (Cisco IOS): IPv6 LANs use global addresses too, so a global unicast address counts only with
a sign that the interface is the outside: it also faces the internet over IPv4, the IPv6 default
route leaves through it, an eBGP neighbor sits in its subnet, it requests a delegated prefix
(`ipv6 dhcp client pd`), or its name or description reads like an internet link.

## The priority rules

Checked in this order; the first rule that matches sets the priority.

| Priority | Rule | In words |
|---|---|---|
| **P1** | targeted, or (actively exploited and reachable from the internet) | Attackers use it and can reach it here, or are already trying it here. Fix now. |
| **P2** | actively exploited, or (reachable from the internet and automatable and total control) | Exploited but only reachable from inside, or a scriptable full takeover from the internet. Fix next. |
| **P3** | reachable from the internet, or total control | Any other internet-reachable flaw, or a full takeover from inside. Plan the fix. |
| **P4** | anything else | Internal, not exploited, partial impact. Fix at the next planned upgrade. |

Each finding carries `rule` (the rule that set its priority, in words) and `drivers` (exposure,
exploitation, automatable, technical impact), so the ranking can be explained to someone else.
The report prints both on every CVE line ("Why P2: ... (drivers: ...)") and on every unconfirmed
item. Targeted is decided per CVE: attempts at a CVE make it targeted on every device here that
is affected by it, as CONTEXT.md defines the term; an unconfirmed or not-affected call on the same
CVE is never targeted (issue #36). The attempts come from `--events` exports or a FortiGate's IPS
log read over its REST API (references in fortinet.md).
After the rules, the device's asset criticality can move the priority by one level (next section).

Sources: CISA BOD 26-04 "Prioritizing Security Updates Based on Risk", 2026-06-10, Appendix A
(the four decision factors: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk);
CISA SSVC Guide, November 2022 (definitions of exploitation, automatable and total versus partial
technical impact: https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf);
CISA KEV and CISA Vulnrichment (CC0) for the per-CVE answers. There is no published standard for
P1 to P4 on vulnerabilities: the four levels and where each rule draws the line are our judgment
on CISA's factors, set in spec #16 and written down here so you can disagree with them.

## Asset criticality

Each device can carry `criticality:` in the inventory: how much the business depends on it. The
three levels are CISA SSVC's Mission Prevalence (CISA SSVC Guide, November 2022): **essential**
(the business stops or is badly hurt without it), **support** and **minimal**. NIST CSF 2.0 ID.AM-05
asks for assets to be prioritized by criticality; how far criticality may move a priority is our
judgment (spec #16, story 27):

| Criticality | Effect on the rule's priority |
|---|---|
| essential | one level up (P2 to P1, P3 to P2, P4 to P3) |
| support | none |
| minimal | one level down (P2 to P3, P3 to P4); a P1 stays P1 (below) |
| not tagged | none; the device is listed under "Untagged devices" in the report |

- **Never more than one level**, and never below P4 or above P1.
- **Never drops an actively exploited, internet-reachable P1** (spec #16, story 27). A targeted
  P1 (attempts in this network's own logs) is kept too (house rule): attackers are already
  trying it here. Those are the only two ways a finding reaches P1 under the rules, so in practice
  minimal never lowers a P1; it lowers P2 and P3.
- **Never past a cap.** Criticality is applied before the caps, so a not-affected call stays at
  P4 on an essential device.
- Applies to CVE calls, per device. Event findings are not tied to one device and are not moved.
- The finding says what happened: `rule` ends "(raised to P1: essential device)", "(lowered to
  P3: minimal device)" or "(kept at P1 on a minimal device: never dropped)"; `inputs.criticality`,
  `drivers.criticality` and `why.criticality` give the tag and where it came from. The score
  follows the new priority's band.

**Untagged devices and suggestions.** A device without `criticality` or `exposure` in the
inventory is untagged. The report lists every one with a suggestion and the evidence behind it,
or the question to answer when there is none; it never guesses:

- Exposure: `public` when the config shows an internet-facing interface (its config lines are the
  evidence), `internal` when the config parsed and shows none. When exposure was only assumed (no
  config parser, an unreadable config) it asks; with no snapshot it points to network-snapshot.
- Criticality: `essential` only for an internet edge, a device whose config shows the site's
  internet link (those lines are the evidence). For any other device it asks.
- Nothing is written until the user approves a tag; `vulnscan.py tag ... --write` then sets it.

## How the priorities line up with BOD 26-04 Table 1

The same four answers, with the deadline BOD 26-04 Table 1 gives them and the priority our rules
give them (not targeted; targeted is always P1):

| Exposed | Actively exploited | Automatable | Impact | BOD 26-04 deadline | Priority |
|---|---|---|---|---|---|
| Yes | Yes | Yes | Total | 3 days + check for compromise | P1 |
| Yes | Yes | No | Total | 3 days + check for compromise | P1 |
| Yes | Yes | Yes | Partial | 3 days | P1 |
| Yes | Yes | No | Partial | 14 days | P1 |
| No | Yes | Yes | Total | 3 days + check for compromise | P2 |
| No | Yes | Yes | Partial | 14 days | P2 |
| No | Yes | No | Total | 14 days | P2 |
| No | Yes | No | Partial | 14 days | P2 |
| Yes | No | Yes | Total | 3 days | P2 |
| Yes | No | Yes | Partial | 14 days | P3 |
| Yes | No | No | Total | 14 days | P3 |
| Yes | No | No | Partial | 60 days | P3 |
| No | No | Yes | Total | 60 days | P3 |
| No | No | No | Total | Next planned upgrade | P3 |
| No | No | Yes | Partial | 60 days | P4 |
| No | No | No | Partial | Next planned upgrade | P4 |

Read with the obvious pairing (3-day tiers = P1, 14 days = P2, 60 days = P3, next upgrade = P4),
9 of the 16 rows agree. The other 7 differ because the rules put active exploitation first:

- Higher than BOD 26-04: **exposed, exploited, not automatable, partial** (P1, BOD 14 days):
  spec #16 makes "actively exploited and reachable from the internet" always P1. **Internal, not
  exploited, not automatable, total** (P3, BOD next upgrade): a full takeover from inside is
  worth planning, not deferring.
- Lower than BOD 26-04: **internal, exploited, automatable, total** (P2, BOD 3 days + check for
  compromise): P1 is kept for what attackers can reach from the internet or are already trying
  here. **Exposed, not exploited, automatable, total** (P2, BOD 3 days). **Exposed, not
  exploited, automatable or total but not both** (P3, BOD 14 days). **Internal, not exploited,
  automatable, partial** (P4, BOD 60 days). In each, no attack is known, so the flaw ranks below
  every actively exploited one.

If the lower rows matter to you, the deadline for each finding under BOD 26-04 can still be read
off this table from its `inputs`.

## The score inside a priority

The score band of each priority comes from NIST SP 800-30 Rev. 1, Appendix I (the
semi-quantitative values for a risk level: Very High 96-100, High 80-95, Moderate 21-79, Low 5-20,
Very Low 0-4; https://csrc.nist.gov/pubs/sp/800/30/r1/final):

| Priority | Score band | NIST SP 800-30 level |
|---|---|---|
| P1 | 96-100 | Very High |
| P2 | 80-95 | High |
| P3 | 21-79 | Moderate |
| P4 | 0-20 | Low and Very Low |

The bands never overlap, so a higher score always means the same or a higher priority.

Position inside the band (0 = the bottom, 1 = the top) adds up, in `scoring.POSITION_WEIGHTS`:
targeted 0.15, actively exploited 0.20, reachable from the internet 0.20, automatable 0.10, total
control 0.10, and magnitude 0.25. For a CVE, magnitude is its severity (`scoring.severity`,
issue #23): the vendor's own rating when it publishes one (Cisco's Security Impact Rating from
openVuln, Fortinet's, Palo Alto's, HPE's, SonicWall's), else the CVSS base score with its vector.
In numbers: the CVSS base score divided by 10 (the vendor's own score where it gives one, else the
CVE record's), held inside the vendor rating's band when the vendor rates it differently (Critical
9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9, the CVSS bands Cisco's SIR policy also uses);
a vendor rating with no score takes its band's midpoint. Cisco rates an advisory Critical over a
CVSS 7.2 CVE: magnitude 0.90, not 0.72, and the finding lists the disagreement. With neither a
rating nor a score, severity is assumed worst (house rule 9). For an event finding, magnitude is
its volume.

**EPSS is the tie-breaker, never part of the score.** Findings with the same priority and score
are listed by EPSS percentile, highest first (`epss_percentile` on each finding). EPSS can't move
a finding to another priority or change its score.

## Checked against the lab

Run 2026-11-26 on the saved fixtures (recorded advisory cache fetched 2026-11-07). These results
are pinned in `tests/test_priority.py` and `tests/test_calls.py`.

**Lab v2** (sanitized output from the CML lab, IOS-XE 17.16.1a): CVE-2025-20352 (SNMP, in CISA
KEV) is P2 on hq-edge-rtr-01, hq-dist-sw-01 and hq-acc-sw-01: actively exploited, but every SNMP
community has an ACL, so not reachable from the internet. CVE-2025-20221 (SD-WAN) is not affected
on all three. The lab FortiGate (FortiOS 8.0.1, issue #34, `tests/test_fortios_calls.py`):
CVE-2026-126256 (kernel, no condition) is affected; CVE-2026-126253 (OSPF), -126254 (iBGP) and
-126255 (GCP OS Login) are unconfirmed: the saved `show` has no routing section (most likely
hidden from the snapshot account) and OS Login is not in the config (references/fortinet.md).

**Sample network** (tests/fixtures/snapshots, 12 devices). Every device call by priority; those
marked (u) are unconfirmed (a platform at depth: version, or with no depth set: PAN-OS, ASA,
ArubaOS-Switch, Junos, Dell OS10, EXOS), ranked by the priority they would have if confirmed.
Affected: 4 P1, 2 P2 and 1 P3 device calls; the summary counts 4 P1, 1 P2 (CVE-2025-20352 on
the two switches; on hq-edge-rtr-01 it is one of the P1s) and 1 P3 problem without events.

- P1: every CVE in CISA KEV on an internet-facing feature: CVE-2024-3400, -0012 and -9474 on
  pa-fw-01 (u) (GlobalProtect, management web interface), CVE-2023-20198 and -20273 on
  hq-edge-rtr-01 (web UI), CVE-2023-36844 and -36845 on srx-01 (u) (J-Web), CVE-2025-20333, -20362
  and CVE-2024-20353 on asa-01 (u) (AnyConnect), CVE-2024-21762 on fw-01, CVE-2025-20352 on
  hq-edge-rtr-01 (SNMP with no ACL). With the event exports, CVE-2023-20198 and CVE-2024-3400 are
  also targeted (score 100, top of P1), and their EV-TARGETS-VULNERABLE findings are P1.
- P2: CVE-2025-20352 on hq-core-sw-01 and hq-acc-sw-01 (KEV, SNMP behind an ACL), CVE-2024-20359
  on asa-01 (u) (KEV, local attack vector). With events, the RDP signature that was allowed
  (EV-NOT-BLOCKED: public source, critical) is P2.
- P3: internal total-control CVEs on exos-sw-01 (u), dell-sw-01 (u, two) and hq-acc-sw-01.
  CVE-2024-26010 on fw-01 is not affected since FortiOS full depth (issue #34): no interface
  allows fgfm. With events, the source spike (every event
  blocked, house rule 6) is P3.
- P4: CVE-2024-37125 on dell-sw-01 (u) and CVE-2023-39267 on hp-sw-01 (u) (internal, partial impact).

Compared with the deadline the same inputs got under BOD 26-04 Table 1 (the run before this
change): no actively exploited, internet-reachable call is below P1. Three calls rank differently
from the obvious pairing, each one of the differences above: CVE-2024-38486 on dell-sw-01 (P3, was next upgrade: internal total
control), CVE-2024-37125 on dell-sw-01 (P4, was 60 days: internal, partial) and, with events, the
allowed RDP signature (P2, was 3 days: not tied to an exploited CVE).

## Parked config checks: CISA BOD 26-04, Table 1

The parked configuration checks (seccheck.py) answer the same questions and look up a deadline:

| Exposed | Known exploited | Automatable | Impact | Deadline | Score band |
|---|---|---|---|---|---|
| Yes | Yes | Yes | Total | 3 days + check for compromise | 90-100 |
| Yes | Yes | No | Total | 3 days + check for compromise | 90-100 |
| No | Yes | Yes | Total | 3 days + check for compromise | 90-100 |
| Yes | Yes | Yes | Partial | 3 days | 80-89 |
| Yes | No | Yes | Total | 3 days | 80-89 |
| Yes | Yes | No | Partial | 14 days | 60-79 |
| Yes | No | Yes | Partial | 14 days | 60-79 |
| Yes | No | No | Total | 14 days | 60-79 |
| No | Yes | Yes | Partial | 14 days | 60-79 |
| No | Yes | No | Total | 14 days | 60-79 |
| No | Yes | No | Partial | 14 days | 60-79 |
| Yes | No | No | Partial | 60 days | 35-59 |
| No | No | Yes | Total | 60 days | 35-59 |
| No | No | Yes | Partial | 60 days | 35-59 |
| No | No | No | Total | Next planned upgrade | 0-34 |
| No | No | No | Partial | Next planned upgrade | 0-34 |

Source: CISA BOD 26-04 Appendix A, Table 1, transcribed 2026-11-07. The bands never overlap,
so a higher score always means a shorter deadline.

The lowest band is worded by finding type. A CVE says "Fix at the next planned upgrade", as in
the table. A config or event finding has no upgrade to wait for, so it says "Fix in the next
maintenance window". Same band, same score.

Position inside the band:

- **CVEs:** the EPSS percentile. It only orders findings; it never moves one into a different
  deadline.
- **Config findings:** the check's `weight` in `settings/checks.yaml`, a judgment call that
  orders checks with the same deadline (an any-any rule above a missing log setting).
- **Events:** volume.

## House rules (our judgment, not CISA's)

These are the places the method goes beyond its sources. Each is written down so you can
disagree with it. They are in the code as named constants or caps.

1. **Vendor-confirmed exploitation counts as actively exploited**, even before CISA adds the CVE
   to KEV. FIRST: "confirmed and recent exploitation evidence should take precedence".
2. **Attacks in your own IPS logs make the CVE targeted**, which is P1 in the vulnerability scan
   (spec #16, story 38). In the parked deadline model they count as known exploited.
3. **Affected feature off: not affected, not counted.** When the advisory names a feature (SD-WAN
   mode, DHCP snooping, GlobalProtect, SSL VPN...) and the config shows every feature it names is
   off, the call is "not affected" (issue #20): it leaves the findings for the report's appendix,
   with the config lines that rule it out, so the user can still check it (its priority is held
   at P4 and never counted). A feature the saved output cannot show makes the call "unconfirmed"
   instead; unconfirmed calls get the priority they would have if the condition held and are
   listed in their own section, never in the priority counts. (The parked full security check,
   seccheck.py, still keeps feature-off CVEs in the "next upgrade" band.)
4. **Config findings never get "+ check for compromise" (capped at 3 days).** A misconfiguration
   is not evidence that someone got in.
5. **Config exploitation evidence only counts when the instance is exposed.** The attacks cited
   for, say, an open web UI or SNMP community were made from the internet. The same setting on
   an internal-only switch is scored as not known exploited.
6. **Event spikes where every event was blocked are capped at P3** (60 days in the parked
   deadline model). The control worked. What remains is to look at the target and confirm
   nothing else got through.
   6a. **An event finding that targets no CVE a device here is affected by is at most P2**
   (EV-NOT-BLOCKED, EV-SPIKE-*), even when its signature is tied to a KEV CVE and the source is
   public. P1 is for vulnerabilities on this network (spec #16, story 20); an attempt at software
   you don't run, or don't run a vulnerable version of, is worth a look, not "fix now".
7. **Spike test:** modified z-score above 3.5 (NIST/SEMATECH e-Handbook 1.3.5.17). We add: at
   least 8 hours of history, at least 20 events in the hour, and when the baseline is flat
   (MAD = 0, common for rare signatures) the hour must be at least 5 times (median + 1).
8. **Stale IPS signatures:** older than 30 days on the day the snapshot was taken. FortiGuard publishes IPS updates daily, so 30
   days means updates have stopped, not that they are slow.
9. **No CISA answer and no CVSS vector: assume the worst** (automatable, total control), and say
   so in the finding. No vendor rating and no CVSS score: severity is assumed worst for the score inside the priority.
10. **End of support (LIFECYCLE-EOS) is scored as automatable with total control, not known
    exploited, and capped at 3 days like any config finding.** Past the vendor's last security
    fix date, every future CVE on the device stays open, and network OS CVEs that end up in KEV
    are mostly remote code execution or auth bypass. CISA BOD 26-02 orders edge devices off
    end-of-support software "immediately" and reports widespread campaigns against them, but
    names no single exploit, so known exploited stays no. Result: an internet-facing device gets
    3 days, which matches "immediately"; an internal device gets 60 days. Its weight is 0.1, so
    inside the 3-day band it scores about 81, below the CVE and KEV findings that share the band
    (an open, known flaw is more urgent than the lack of future fixes). No lower
    cap: a "next upgrade" deadline would contradict the directive. The security end date is the
    vendor's end of vulnerability support (Cisco), end of engineering (Juniper, Fortinet: no
    more releases means no more fixes) or end of Extended Support+ (Palo Alto). LIFECYCLE-SOON
    (end within 12 months, the BOD 26-02 planning window) is always the lowest band. These
    parked checks no longer run: the skill stores no dates (issue #62). The scan's one-line
    warning looks its date up at run time (scripts/support.py: endoflife.date, then the vendor's
    page read by the model, else a coverage gap). Only software trains are checked: when
    the vendor stops supporting a hardware model needs per-model tables and cannot be read from the
    software version.

## Passes, not applicable, not visible

Every config check reports a result per device: pass, fail, n/a (it doesn't apply: no routing,
no vty lines, no VIPs) or not-visible (the config section it needs is missing, for example the
admin list under a FortiOS read-only profile). Only fails are scored. The others are listed per
device in the JSON report so a quiet check can be told apart from one that never ran. For
PAN-OS, ASA and Junos a pass only means the search found nothing.

## Accepted risk

Basis for both: NIST SP 800-53 Rev. 5 CA-5 (plan of action and milestones) and RA-7 (risk
response). An accepted risk is written down with a reason and a date to look at it again, and it
is never dropped from the report.

- **network-vuln-scan:** an affected CVE call the owner decides to accept goes in
  `vuln-exceptions.yaml` in the snapshot repo (cve, device or "*", reason, required expiry date,
  owner). It moves to the report's "Accepted risk" section with its proof, reason and expiry, and
  leaves the priority counts, top actions and upgrade plan. Its priority and score are unchanged.
  An entry without an expiry is rejected; an expired one stops applying. Both are reported. Event
  findings are never accepted: attempts at a CVE in your own logs stay P1.
- **Parked config checks:** a config finding goes in `exceptions.yaml` (check, device or "*",
  reason, expiry date, owner) and leaves the deadline counts the same way. An expired waiver
  stops applying and the report says so. CVE and event findings are not waived there.

## Counting: distinct problems, hygiene and dependent checks

More house rules (11-13). They change how findings are counted and listed, never a score or a
deadline. Basis: NIST SP 800-53 Rev. 5 RA-3 (risk assessment) asks for findings ranked by risk so
effort goes to what matters, and a report that counts every banner on every switch hides the few
problems that do. Nothing is dropped: every per device-check finding stays in the JSON report.

11. **Hygiene checks (`tier: advisory` in `settings/checks.yaml`) are listed, not counted.** A
    check gets this tier only when it is not known exploited, not total control, and a fail
    gives an attacker no foothold on its own: login banner, second NTP or syslog server, unused
    ports, access-port authentication, trunk VLAN lists, CDP/LLDP on an external link, unused
    FortiGate VIPs. Their fails go to `hygiene` in the JSON and a short "Hygiene notes" section
    (one line per check), outside the deadline counts and top actions.
12. **A dependent check folds into the check it depends on (`suppressed_by`).** When the parent
    check fails on the same device, the dependent fail moves into the parent's `also` list and
    its detail ("Also: ..."), because one fix has to come first: Dynamic ARP Inspection reads
    the DHCP snooping table (IOS-L2-DAI under IOS-L2-DHCP-SNOOPING), and command accounting to
    a server needs central AAA (IOS-AAA-ACCOUNTING under IOS-AAA-CENTRAL). Only clear
    dependencies, one level deep (check-settings rejects chains).
13. **A check failing in one band on 3 or more devices counts as one problem.** `counts` stays
    per device-check; `counts_unique` (used in the report summary) counts that check once, and
    `findings_unique` holds the rolled-up finding with its device list, score range, one
    example and a per-device list. The roll-up groups by check and band, so a check is never
    merged across bands. CVEs are one finding per CVE and priority (the scan's `by_priority`): a
    CVE on devices at two priorities is listed, and counted, under each with its devices there.

## Reading a finding

Each finding in the JSON report carries `inputs` (the answers), `why` (where each answer came
from), and in the vulnerability scan `priority`, `rule` and `drivers`, so you can always see why
something ranked the way it did. If an answer is wrong for your network, fix the input (inventory
`exposure:` or `criticality:`, a segment name in `lib/devicefacts/naming.yaml` at the network-ops plugin root), not
the priority or the score.
