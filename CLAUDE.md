## Branches and sessions

Work that is not merged to main lives on its feature branch until Garrett reviews it. A new
session that continues that work must start from that branch (the repo folder, or a worktree
based on that branch), never from main or another session's `.claude/worktrees/` folder. If
setup files or expected work seem missing, check `git branch --show-current` and the open
feature branches before suggesting setup or a merge. (Learned 2026-11-26: a session started in a
stale worktree based on main and asked to re-run setup.)

## Skills are not CVE databases

A skill ships where to fetch vulnerability data, how to read each vendor's format and how to match
it to the user's gear. It never ships per-CVE data (conditions, versions, IoCs) for the scan to
use; that is fetched at run time. Recorded vendor responses live only in tests. No step may
need a person to read advisories: the scripts and the model running the skill do that work.
(Garrett, 2026-12-05: conditions.yaml had grown to 41 hand-mapped advisories.)

## Versions

Bump only the last number (0.3.1 to 0.3.2) for a fix or a small feature. A middle-number bump
(0.3 to 0.4) is Garrett's call, never Claude's. (Learned 2026-11-28: a small first-run setting
was shipped as 0.4.0.)

Every release that changes the plugin bumps its version: Claude Code caches plugins by version, so
an unchanged number never reaches installed users. (Learned 2026-12-11: the vuln scan merged as
0.3.6, the same number users already had, so `/plugin` showed no update.)

A middle-number release (0.4 to 0.5) gets release notes: a section at the top of `CHANGELOG.md`, and the same text as
a GitHub release tagged `v<version>`. Write them for a network engineer: what they can do now, what changes for them,
and what is not tested. (Garrett, 2026-12-28: "so people know what's new".)

## Tests

Run tests with `py -m pytest` from the repo root; the root `pytest.ini` keeps
`conftest.py` (per-test settings and home) loaded from any folder. (Learned 2026-11-30: a
run from `plugins/network-ops` skipped it and a test wrote the real `%APPDATA%\netops\config.yaml`.)

Tests that use dated fixtures pin the clock; never let a time window read the real date. (Learned
2026-12-05: three FortiGate log tests failed once their 2026-11-27 samples aged out of a 7-day window.)

## GitHub account

All GitHub work in this repo (push, gh issues/PRs/comments, commit author) uses the GTalksTech
account, never gmasters428. Before any gh write, check `gh api user --jq .login` says GTalksTech;
on this desktop `.claude/settings.local.json` sets `GH_CONFIG_DIR` to a GTalksTech-only gh config.
(Learned 2026-11-27: gh ran as gmasters428, which has read-only access, so ticket claims and
closes failed.)
A session in `.claude/worktrees/` does not get that setting: prefix gh with
`GH_CONFIG_DIR="$HOME/.config/gh-gtalkstech"`. (Learned 2026-12-15: issues #77 and #78 were opened as gmasters428.)

## Agent skills

### Issue tracker

Issues and specs live in this repo's GitHub Issues (gh CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

The five default triage labels, used as-is. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
