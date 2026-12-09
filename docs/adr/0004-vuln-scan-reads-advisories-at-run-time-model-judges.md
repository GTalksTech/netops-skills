# The vulnerability scan ships no advisory data; the model judges each condition and cites its proof

network-vuln-scan had grown a hand-mapped table of 41 vendor advisories (51 CVEs) and device-facts
features invented for single advisories, because vendors publish a CVE's condition as prose. Keeping
that table current is manual work nobody will do, and it only ever covers what was mapped. We decided
the skill ships only its list of advisory sources and how to read each one. On every run a script
fetches the advisories, matches versions and gathers evidence (it runs the vendor's own check
commands against the saved snapshot output); the model running the skill reads the vendor's condition
text with that evidence and makes the call, quoting the vendor's sentence and the config lines; the
script then checks every quote exists word for word. The same rule covers end-of-support dates and
upgrade paths: looked up at run time, never stored in the skill.

## Considered options

- **Keep the hand-mapped table** (spec #16 as first written, issue #50). Rejected: a CVE database is
  not what this project maintains, and every unmapped CVE stayed unconfirmed.
- **Script only, no table.** Rejected: a script can run a vendor's check command, but whether a
  matching line means affected or not is said only in the vendor's prose, which differs per advisory.
- **Model decides with no check on its citations.** Rejected: a wrong not-affected hides a real
  vulnerability, and an unchecked quote cannot be trusted as proof.
- **A direct model-API mode inside the script**, so no harness is needed. Deferred: it means a second
  copy of the judging instructions with no tools, per provider. A harness run headless with a
  company API key already covers enterprises. Revisit if users ask.

## Consequences

- A model must be present to judge a new advisory. A scheduled run stays a plain script like the
  other network-ops skills: it reuses saved calls and lists new matches as unconfirmed (not judged
  yet) at their worst-case priority until the skill is next run in a harness.
- A call whose proof cannot be verified, or whose source could not be fetched, is never dropped and
  never counted: it stays unconfirmed with the model's reasoning shown as a lead.
- The model judges on every platform. On a platform that is not lab-tested, a not-affected call is
  held as unconfirmed with a lead; affected calls stand.
- Snapshot data comes first. When it lacks what a condition needs, the scan may ask to run named
  read-only commands through network-snapshot, which holds all device access.
- Testing changes shape: the 41 mapped advisories leave the skill and become a hidden answer key for
  an eval; a weekly rolling test has a second model from another company judge new advisories from
  the same evidence, and every disagreement is reviewed.
- Advisory sources are the part that breaks. A scheduled source test opens an issue per broken
  source and an agent proposes the fix; the maintainer merges it, never the agent, because this code
  runs next to users' device credentials.
