# Judging calls from the vendor's advisory

Read this when `run` prints `"status": "judge"`. You decide whether each waiting version match
is affected, and the script accepts your call only if every quote in it exists word for word.
Covers Cisco IOS XE today; other platforms keep the script's own call.

## Steps

1. Open `model_calls.to_judge_file` (`<out>/calls/to-judge.json`). `advisories` holds each
   advisory once: `condition.text` (the vendor's whole "vulnerable products" text),
   `check_commands` and `workaround.text`. `to_judge` has one entry per CVE and device.
2. For each entry, read the condition text of its `advisory`, then its `evidence`: every check
   command the vendor gives, run by the script on the device's saved output.
   - `status: ran` with `lines`: what the device prints, each with its `file` and `line`.
   - `status: ran` with no lines: the command prints nothing on this device.
   - `no saved output` or `not supported`: that command gives no evidence either way.
   You may also read other saved files in the entry's `folder` and quote lines from them.
3. Decide the call (table below) and add it to `model_calls.calls_file`
   (`<out>/calls/calls.json`), a JSON list. Keep the calls already in it.
4. Run the same `run` command again with `--judged` added. It checks every quote, rebuilds the
   report and does not refresh the snapshot or the advisories again.
5. If that pass prints `"status": "judge"` again, some calls failed the check: read each one's
   `problems` in `model_calls.rejected_calls`, correct it once in the calls file and run with
   `--judged` again. That pass ends the run. Tell the user about any call still rejected: it
   could not be verified. An entry with `state: stale` was judged on older evidence: judge it
   again.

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
| `reasoning` | One or two sentences. Required for `unconfirmed`. |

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

## After the last pass

An accepted call is in the report with `proof.basis` starting "model call": `proof.vendor_quote`
(the sentence and its source), `proof.evidence` and `proof.checks` (the lines, with file and
line), `proof.reasoning` and `proof.sources` (where each field came from). Quote these when you
explain the call. A match with no accepted call keeps the script's own call and carries
`model_call.state`: `waiting`, `stale` or `rejected` (with `problems`). One exception: when the
script's own call was not affected and your rejected call said otherwise, the match is
unconfirmed, with your call as its `lead`.
