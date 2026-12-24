# Judging calls from the vendor's advisory

Read this when `run` prints `"status": "judge"`. You decide whether each waiting version match
is affected, and the script accepts your call only if every quote in it exists word for word.
Covers every platform. On a platform that is not lab-tested (all but Cisco IOS XE and Fortinet
FortiOS today) your `affected` call stands and your `not affected` call is held: see the end.

## Steps

1. Open `model_calls.to_judge_file` (`<out>/calls/to-judge.json`). `advisories` holds each
   advisory once: `condition.text` (the vendor's whole "vulnerable products" text; for Fortinet
   the advisory page's summary and notes), `check_commands` and `workaround.text`, each with its
   `source`. `to_judge` has one entry per CVE and device.
2. For each entry, read the condition text of its `advisory`, then its `evidence`: every check
   command the vendor gives, run by the script on the device's saved output.
   - `status: ran` with `lines`: what the device prints, each with its `file` and `line`.
   - `status: ran` with no lines: the command prints nothing on this device.
   - `no saved output` or `not supported`: that command gives no evidence either way. `not
     supported` also marks the advisory's ASA check on an IOS device. A note that the device
     refused the command in the last snapshot means its saved file is from an earlier one: do not
     quote that file.
   - `instead`: the vendor gives those commands as a choice; one of them with `ran` is enough.
   - A filter such as `| include 500` matches anywhere on the line. Read which column matched: a
     status value of `2001500` is not UDP port 500.
   You may also read other saved files in the entry's `folder` and quote lines from them.
3. Decide the call (table below) and add it to `model_calls.calls_file`
   (`<out>/calls/calls.json`), a JSON list. Keep the calls already in it.
4. Run the same `run` command again with `--judged` added. It checks every quote, rebuilds the
   report and does not refresh the snapshot or the advisories again.
5. If that pass prints `"status": "judge"` again with `fix_options` waiting (see Fix options and
   Upgrade path below), write them and run with `--judged` again. If it lists rejected calls,
   some calls failed the check: read each one's
   `problems` in `model_calls.rejected_calls`, correct it once in the calls file and run with
   `--judged` again. That pass ends the run. A call still rejected is not dropped: the match is
   unconfirmed (reason `proof not verified`) at its worst-case priority, with your call and
   reasoning shown as a lead with no verified source. Tell the user. An entry with
   `state: stale` was judged on older evidence: judge it again.

## Saved calls

Every call that passes the check is saved by the script (`calls/saved-calls.json`, never edit it)
with the advisory revision and the `evidence_id` it rests on. Later runs, scheduled ones with no
model too, reuse it until the advisory's revision or text, the version line or the check output
changes; then the match waits for you again (`state: stale`). Calls the script saved need no
copy in your calls file. Your end-of-support and upgrade-path reads (below) are saved the same way
(`calls/saved-support-dates.json`, `calls/saved-upgrade-paths.json`) and reused until they are 180
days old; your trade-offs (`calls/saved-trade-offs.json`) while the advisory text is unchanged.

## An advisory the script could not fetch

An entry with `fetch` (`state: source not fetched`) has no advisory text and no evidence: the
script could not read the vendor's advisory (`fetch.why`).

1. Open `fetch.url` with your web fetch and read its vulnerable products text. Read the saved
   files in the entry's `folder` for the lines that text asks about.
2. Add a call: `cve`, `device`, `evidence_id`, `status`, `reasoning` (what the advisory says and
   what the saved output shows) and `source_url` (the page you read). `vendor_quote` is welcome.
3. If you cannot open the page, add no call. The source is then a coverage gap.

The script cannot check a quote from a page it never read, so this call is never counted: the
match stays unconfirmed (reason `source not fetched`) and your status and reasoning are its
lead. Say so when you report it.

## End of security support

`to-judge.json` has an `end_of_support` section when endoflife.date gave no date for a release
train a device runs. Each `to_read` entry names the `platform`, the `train`, the devices and the
vendor's support-dates page (`vendor_page`).

1. Open `vendor_page` with your web fetch. Find the date that train stops getting security
   fixes: the vendor's end of vulnerability or security support, or its end of engineering or
   software maintenance when the page names no security date (no more releases means no more
   fixes). Never end of sale, and never a date from memory. Standard support only: never a date
   that needs an extended support contract. When the page names both an end of engineering
   support (no new releases) and a later end of support (no more security fixes), give the
   first as `end` and the second as `critical_end`.
2. Add one entry to `end_of_support.dates_file` (`<out>/calls/support-dates.json`, a JSON list;
   keep the entries already in it), for that train and for every other train the page dates:
   the upgrade target avoids trains past their end.

```json
{"platform": "Cisco ASA", "train": "9.18", "end": "2099-01-31",
 "label": "end of vulnerability/security support",
 "source_url": "https://www.example.com/the-page-you-read",
 "quote": "The page's words that give the date, copied", "read": "2099-01-01"}
```

`platform` and `train` are copied from the entry. `end` is YYYY-MM-DD, or `null` when the page
names no date for the train (then `quote` may be empty). `label` is the vendor's name for the
date. Optional, for a page with two dates: `critical_end` (YYYY-MM-DD, not before `end`), its
own `critical_quote` (required with it) and `critical_label`; the device then gets a warning
between the two dates and a critical line after the second. `read` is the day you read the page. If you cannot open the page, add nothing: the device
is then a coverage gap. The warning shows the date as read by you on that day, from that page;
an entry older than 180 days is asked for again.

## Fix options

`to-judge.json` has `fix_options.trade_offs` when CVEs wait for their fix options. Each
`to_write` entry names the `cve`, its `advisory` (its text is in `advisories`) and `text_id`.
Read the advisory's workaround and condition text, then add one entry per CVE to
`trade_offs_file` (`<out>/calls/trade-offs.json`, a JSON list; keep the entries already in it):

```json
{"cve": "CVE-2099-0001", "text_id": "copied from the entry",
 "workaround": {"exists": true, "kind": "workaround",
                "trade_off": "One line: what turning it on or off costs, and what it leaves open.",
                "quote": "The vendor's sentence the line rests on, copied whole."},
 "fixed_release": {"trade_off": "One line: what moving to the fixed release fixes and costs.",
                   "quote": "The vendor's sentence the line rests on, copied whole."}}
```

- `workaround` only when `has_workaround_text` is true. `exists: false` when the vendor says
  there is none: `quote` is that sentence from the workaround text, and the report says patching
  is the only fix. `kind: mitigation` when the vendor calls it a mitigation, not a workaround
  (it lowers the risk without removing the flaw).
- A workaround's `quote` comes from the workaround text; the fixed release's from either text.
  Each `quote` is whole sentences from the advisory's condition or workaround text, like
  `vendor_quote` in a call: the script checks it word for word. One line per `trade_off`, from
  the advisory only, never from memory.

## Upgrade path

Once the calls stand, `fix_options.upgrade_paths` lists each move to an upgrade target: the
`platform`, `from` (the running release), `to` (the target), the devices and the vendor's
upgrade-path page (`vendor_page`). Open it with your web fetch and find whether that move needs
a step upgrade (releases in between) or a hotfix first. Add one entry to `paths_file`
(`<out>/calls/upgrade-paths.json`, a JSON list; keep the entries already in it):

```json
{"platform": "Example OS", "from": "98.1.1", "to": "99.2.2", "path": "step",
 "via": ["98.1.9", "99.1.1"], "note": "One line: what the page says is needed.",
 "source_url": "https://www.example.com/the-page-you-read",
 "quote": "The page's words the path rests on, copied", "read": "2099-01-01"}
```

`path` is `direct`, `step` (with `via`, in order), `hotfix` (say which in `note`) or
`not stated` when the page does not say. If you cannot open the page, add nothing: the report
then says to check the vendor's upgrade guide. Never write an upgrade procedure. An entry older
than 180 days is asked for again.

## Which call

| The vendor's text says | The evidence shows | Call |
|---|---|---|
| No configuration is needed (every device on the release) | (nothing needed) | `affected`, `no_condition: true` |
| Affected if a feature or setting is present | Saved lines that show it present | `affected`, quote those lines |
| Affected if a feature or setting is present | A check command that prints nothing, or only lines that show it turned off | `not affected`, name the command, quote the lines |
| A condition | Nothing that settles it (no check command ran, or the condition is not something a saved line shows) | `unconfirmed`, say in `reasoning` what is missing |

- A line that starts with `no ` turns a feature off. A check command can print it (it matches
  the pattern): read the line, never count output as "enabled" without reading it.
- When the vendor asks for two things (for example "output from both commands"), both must be
  shown for `affected`; one of them shown absent is enough for `not affected`.
- Unsure, or the condition has a part the evidence does not cover: `unconfirmed`. A wrong
  `not affected` hides a real vulnerability.
- Judge only from the advisory text and the saved output. Never from memory of the CVE.

## Where the text comes from

`condition.source` names it (`settings/sources.yaml` lists every vendor's sources in order):

- Cisco: the CSAF's "Vulnerable Products" section. Fortinet: the FortiGuard advisory page.
- Palo Alto: the advisory JSON's description, then "Required Configuration for Exposure".
- HPE Aruba: the CVE's Details, then the advisory's Affected and Unaffected Products notes.
- SonicWall: the advisory's whole summary. One that covers several CVEs numbers a part per CVE
  (`2) CVE-...`): judge only from your CVE's part and the notes that apply to all.
- Juniper, Arista, Dell, Extreme, or a vendor feed that gave no text: the vendor's own CVE
  record at CVE.org (description, then "Configurations").

Most of these vendors give no check command: quote saved lines from the entry's `folder` for
`affected`; with no check command that ran, `not affected` is not possible.

## FortiOS

Fortinet names the daemon or feature in the summary and how to turn it off in the workaround; it
rarely writes "affected if". Read both fields, and the entry's `title`.

- A check command with `built: true` was made by the script from a config example in the
  advisory: `config system interface` with `set allowaccess ...` becomes
  `show system interface | grep -f allowaccess`. It prints the device's own lines for the setting
  the advisory changes. `grep -f` adds the `config` and `edit` line above each match: read which
  entry a line belongs to.
- FortiOS `show` prints only what is set. A command that prints nothing shows the setting is at
  its default, not that the feature is off: the script rejects `not affected` on it.
  `not affected` needs printed lines that show the feature off everywhere the advisory names
  (for example every `allowaccess` line, none with `fgfm`).
- `unset` lists the entries of the section (each `edit`, or the block itself) where no line
  matched: the setting is at its default there. With `unset` not empty, call `not affected` only
  when the default is plainly off for what the advisory names (an interface with no
  `allowaccess` line allows nothing); when you cannot tell the default, `unconfirmed`.
- grep matches part of a line: `status` also matches `set status down` on an interface. Read
  each line before you count it.
- `no saved output` with a note that the saved config has no such section (or not in every
  VDOM): nothing is set there or the snapshot account cannot see it. No evidence either way:
  `unconfirmed`.
- No check command (the advisory shows no config): quote lines from `show.txt` for `affected`;
  otherwise `unconfirmed` with a `lead`. `not affected` is not possible.

## The call

The IDs and the vendor sentence below are made up to show the shape.

```json
{
  "cve": "CVE-2099-0001",
  "device": "rtr-01",
  "evidence_id": "cb18b8b0e2df0693",
  "status": "affected",
  "vendor_quote": "This vulnerability affects devices that have the web UI feature enabled.",
  "evidence": [
    {"file": "show-running-config-view-full.txt", "line": 8, "text": "ip http server"}
  ],
  "commands": [],
  "no_condition": false,
  "reasoning": "ip http server is in the running config, so the web UI is enabled."
}
```

| Field | Rule |
|---|---|
| `cve`, `device`, `evidence_id` | Copied from the `to_judge` entry. A call with another `evidence_id` is not used. |
| `status` | `affected`, `not affected` or `unconfirmed`. |
| `vendor_quote` | The sentence that decides the call, copied whole (first word to its full stop; two sentences in a row are fine) from one paragraph of the advisory's `condition.text` or `workaround.text`. Part of a sentence is rejected. Required unless `unconfirmed`. |
| `evidence` | Saved lines that decide the call: `file`, `line` and `text` copied from the entry's `evidence` (or from a file in `folder`). Keep `<hidden>` as shown. |
| `commands` | Check commands from the entry whose output you rely on, copied whole. Only `status: ran` commands count. |
| `no_condition` | `true` only when the vendor names no configuration condition. |
| `reasoning` | One or two sentences. Required for `unconfirmed`: say which output is missing. |
| `lead` | Optional, `unconfirmed` only: `affected` or `not affected`, what the evidence you have suggests. Shown beside the call, never counted. |
| `source_url` | Only for an entry with `fetch`: the page you read. |

What each status must rest on:

- `affected` on a condition: at least one saved line that shows it.
- `not affected`: at least one check command in `commands`, and every check command that
  printed lines either named in `commands` or with its lines quoted in `evidence`. A command
  cut off at its line limit (`truncated`) cannot show something is absent. If no check command
  ran, the call is `unconfirmed`.

`not affected` on empty output:

```json
{
  "cve": "CVE-2099-0002",
  "device": "rtr-02",
  "evidence_id": "b9533abe210d9210",
  "status": "not affected",
  "vendor_quote": "If the example feature is not enabled, the device is not affected by this vulnerability.",
  "evidence": [],
  "commands": ["show running-config | include example-feature"],
  "reasoning": "The command prints nothing: the feature is not configured."
}
```

## A platform that is not lab-tested

Judge it exactly as on a lab-tested one. The script checks your call the same way; then a
`not affected` call is held as unconfirmed (`reason.code: not lab-tested`, `model_call.state:
held`, `lead: not affected`) with its proof, at the priority it would have if affected. Tell the
user the platform is not lab-tested yet, show the proof, and give `lab_tested.report_wrong_call`
from the report if the call looks wrong to them.

## After the last pass

An accepted call is in the report with `proof.basis` starting "model call": `proof.vendor_quote`
(the sentence and its source), `proof.evidence` and `proof.checks` (the lines, with file and
line), `proof.reasoning` and `proof.sources` (where each field came from). Quote these when you
explain the call. A match with no accepted call is unconfirmed and carries `reason` (why, and
what closes it) and `model_call.state`: `waiting`, `stale`, `rejected` (with `problems`),
`source not fetched` or `lead only`. An `unconfirmed` call of yours that passed the check has
reason `output missing`: the check commands with no saved output are in `reason.commands`, and
the report proposes adding them to the snapshot. An interactive run then asks whether to run them
now (SKILL.md, Missing output); on yes their output is saved and the run waits for your call on
it: judge those matches again from the new lines.
