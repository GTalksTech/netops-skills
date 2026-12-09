# Where the skill runs, signing in, and optional keys

Read this when the user asks where the skill can run, how to sign in, how to make the scan fully
automatic, or which keys improve it. Give them the line that fits; never ask for a key, a token or
a password, and never store one yourself. Checked against the Claude Code docs at
code.claude.com/docs (setup, authentication, desktop, VS Code, headless pages) on 2026-12-09.

## Where it runs

The scripts run on the machine where the Claude Code session runs. That machine needs Python with
the skill's packages, a route to the devices (for network-snapshot) and the snapshot repo.

| Where | Runs the skill | Note |
|---|---|---|
| Claude Code CLI on Windows (PowerShell or CMD) | Yes | Python as `py` or `python` |
| Claude Code CLI in WSL | Yes | Install Claude Code, Python and the plugin inside WSL. If `--set-credential` fails there, use an environment variable or a vault command (plugin README, Credentials) |
| Claude Code CLI on macOS or Linux | Yes | |
| Desktop app, Local session (macOS, Windows; Linux in beta) | Yes | Add the plugin from the **+** menu |
| Desktop app, SSH session | Yes, on the remote machine | Python, the snapshot repo and the passwords live on that machine |
| Desktop app, WSL session | No | The desktop app does not load plugins in WSL sessions: use the CLI inside WSL |
| VS Code extension | Yes | `/plugins` opens Manage plugins; it shares plugins with the CLI |
| Cloud sessions (claude.ai/code, the desktop app's Cloud, mobile) | No | They run on Anthropic's servers, not on your network, and don't load plugins installed on your computer |
| Claude chat (claude.ai, the Claude app's chat) | No | This is a Claude Code plugin |

## Signing in

Claude Code needs one of:

- **A Claude subscription** (Pro, Max, Ultra, Team or Enterprise; the free plan has no Claude
  Code). Run `claude` and sign in in the browser.
- **A company Claude Console account or API key.** Sign in with the Console account, or set
  `ANTHROPIC_API_KEY` in the environment. The CLI and the VS Code extension read the variable;
  the desktop app does not (it signs in with your Claude account).
- **Amazon Bedrock, Google Cloud's Agent Platform or Microsoft Foundry**, set up the way the
  company's cloud account requires.

## Fully automatic (optional)

The scheduled scan (SKILL.md, Unattended runs) needs no AI: new matches wait as unconfirmed until
the skill judges them. To have the judging run unattended too, run Claude Code headless on the
same server, right after the scheduled scan, so the snapshot is fresh. Start it in the scan
folder, where the calls are written, with `ANTHROPIC_API_KEY` set in the job's environment (a
company key, billed per use), or `CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token` (a one-year
token on a subscription):

```
cd ~/network-security
claude -p "Use the network-vuln-scan skill on ~/network-snapshots and judge every match that waits. The snapshot was just refreshed: if the run asks about its age, my answer is no." \
  --permission-mode dontAsk \
  --allowedTools Read Glob Grep Write Skill WebFetch "Bash(python *)" "Bash(python3 *)"
```

`-p` runs one prompt and exits; `dontAsk` denies anything not listed instead of waiting for a
person. `WebFetch` lets you read the vendor pages `judging-calls.md` sends you to. On Windows,
allow `"Bash(py *)" "PowerShell(py *)"` as well. An answer the user wrote in the prompt is their
answer to the run's question (Rules). The report lands in the scan folder as usual. Don't add
`--bare`: it skips installed plugins and ignores `CLAUDE_CODE_OAUTH_TOKEN`.

## Optional keys

The scan works without any key. Each key below makes it better; the report's setup tips say when
one would help.

| Key | What it adds | Sign up | Where it goes |
|---|---|---|---|
| Cisco PSIRT openVuln API | For Cisco IOS, IOS XE, ASA, FTD and NX-OS: exact matching per release from the data behind Cisco's Software Checker, Cisco's own severity rating (SIR) and the first fixed release. Only the OS type and version string go to Cisco | At apiconsole.cisco.com, sign in with a Cisco.com account, open My Apps & Keys and register a new app: application type Service, grant type Client Credentials, API "Cisco PSIRT openVuln API", accept the terms. Note the client ID and secret | The credentials `cisco-psirt-client-id` and `cisco-psirt-client-secret`, stored like a device password: `snapshot.py --set-credential cisco-psirt-client-id` (then the secret), the environment variables `NETOPS_SECRET_CISCO_PSIRT_CLIENT_ID` and `NETOPS_SECRET_CISCO_PSIRT_CLIENT_SECRET`, or the inventory's credentials command |
| NVD API | A faster advisory fetch: NVD allows 50 requests per 30 seconds with a key, 5 without, so the first fetch for a vendor takes far less time. NVD is used for product and version matching only | At nvd.nist.gov/developers/request-an-api-key, give an organization name, an email and the organization type, and accept the terms. Open the single-use link in the email from nvd-noreply@nist.gov within seven days; the key is shown once, so save it. A new request from the same email replaces the old key once its link is opened | The environment variable `NVD_API_KEY`, set by the user in their own shell (or the scheduled job's environment). The scan reads it from nowhere else |

A scheduled run reads both from its environment or the inventory's credentials command, since an
OS keychain may be locked with no one logged in (SKILL.md, Unattended runs).

Two device API accounts also add to a scan, set up like device passwords: a FortiGate REST API key
for its IPS log (SKILL.md, FortiGate IPS log) and an FMC read-only API user for FTD versions
(SKILL.md, FMC and FTD).
