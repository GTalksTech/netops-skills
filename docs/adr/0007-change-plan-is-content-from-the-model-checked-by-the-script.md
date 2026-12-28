# A change plan is written by the model, checked by the script, and never applied

network-pqc-readiness gives a change plan for one finding the engineer picks. ADR 0004 already splits
the work for findings: the model judges, the script checks. A plan carries more risk, because someone
types it into a production device, so the same split decides more here.

The script decides what may be planned at all, from the support answers in the last report: only what every
end can do on its running release or after an upgrade the plan names first. When that is not
settled, or no end can do it, the script writes a short page that says so and asks the model for
nothing. Otherwise the model writes the steps to a file. The script rejects a plan without out-of-band
access, proof from live output, a check after the next rekey or a rollback for every action, one that
holds something like a real key, and one longer than about two pages for one device or three when there is another end. It looks for each command in the
vendor quotes given with it and marks the rest unverified in the plan. Two kinds of line are left out of that
mark, because a page full of needless warnings hides the real ones: a line that only opens or closes a part of the config, and
a check command this skill supplies, which the page names as its own.

One case can't be settled from here: a far end outside the inventory, such as a partner's firewall (2026-12-26, found on a
live VPN to a vendor the skill does not cover). Refusing a plan there sent the engineer in a circle, because the proof it asked
for exists only after the change. The script now allows a plan for the end it knows, and rejects one whose first check is
not the far end owner's yes. A far end the audit could still judge is settled first, as before.

The skill stops there. The plan never offers to make the change, and nothing in the skill can.

## Considered options

- **Plan templates per platform in the skill.** Rejected: they are saved vendor facts that go out of date,
  which this skill does not ship.
- **Reject a plan with a command no vendor page shows.** Rejected: some vendors refuse scripts, and many real
  commands are shown nowhere as a sentence. A visible mark lets the engineer test it.
- **Hand the plan to network-push.** Rejected: it covers Cisco IOS only, and a bad VPN change can cut off a
  site.

## Consequences

- A plan needs the snapshot the report was made from. A newer one means the audit runs again first.
- "Verified" means a vendor quote shows the command's keywords. It does not mean the command was run, or
  that it fits this release.
