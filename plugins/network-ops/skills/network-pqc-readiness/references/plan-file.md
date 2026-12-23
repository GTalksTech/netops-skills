# The plan file

Read this when `readiness.py plan --item KEY` prints `"status": "write"`. You write the steps. The
script checks them, looks for each command on the vendor's page, marks the ones it can't find and
writes the finished plan as its own page. You never mark a command yourself.

The file is `plan_file` (`plan.json` in the readiness folder): one JSON mapping. The names, the page
and the quotes in the example are made up.

```json
{
  "item": "vpn-3fa9c1",
  "method": "post-quantum",
  "outage": "The VPN drops for about a minute when it is set up again.",
  "upgrades": {"branch-rtr": {"release": "99.4.1"}},
  "pre_check": [
    {"device": "hq-rtr", "check": "out_of_band", "do": "Log in through the console server and stay in."}],
  "action": [
    {"device": "branch-rtr", "check": "upgrade", "do": "Upgrade to 99.4.1 by your usual steps."},
    {"device": "branch-rtr", "do": "Add ML-KEM as optional, so the VPN comes up while one end has it.",
     "commands": ["configure terminal", "crypto ikev2 proposal PROP", "pqc mlkem768 optional"],
     "sources": [{"url": "https://www.example.com/ikev2", "quote": "pqc {mlkem768 | mlkem1024} [optional]"}]}],
  "post_check": [
    {"device": "hq-rtr", "check": "negotiated", "do": "Read what the new session negotiated.",
     "commands": ["show crypto ikev2 sa detail"], "expect": "PQC Key Exchange: ML-KEM-768"}],
  "rollback": [
    {"device": "branch-rtr", "check": "not_back", "undoes": [2],
     "do": "If the VPN is not up after five minutes, take the line out from the console.",
     "commands": ["configure terminal", "crypto ikev2 proposal PROP", "no pqc"]},
    {"device": "branch-rtr", "undoes": [1], "do": "Boot the old image again."}]
}
```

## The top

| Field | Rule |
|---|---|
| `item` | The `key` you asked for. |
| `method` | One of `methods` from the first pass. `post-quantum` turns on ML-KEM (or its like for this use). `stopgap` adds a post-quantum pre-shared key. |
| `outage` | One sentence: what stops working, for whom and for how long. |
| `upgrades` | One entry for each end with `upgrade_to_at_least`: the `release` to move to, that one or later. A later one needs `sources` with a quote that names it. Leave it out when no end needs one. |

## Steps

The four lists are printed in this order: `pre_check`, `action`, `post_check`, `rollback`. Put the steps
of both ends in the order to do them.

| Field | Rule |
|---|---|
| `device` | One device per step, copied from the first pass. |
| `do` | One or two short sentences. No commands in it. |
| `commands` | The exact lines to type, one per entry, with the real names from the saved config. |
| `sources` | Vendor quotes that show those commands: see below. |
| `expect` | What the engineer has to see. Required in `post_check`. |
| `check` | Marks a required step: see below. |
| `undoes` | In `rollback`: the numbers of the action steps this one undoes, counted from 1, on the same device. |

What has to be there:

- `pre_check`, `out_of_band` for every device: a way in that does not use this connection, tested first.
- `action`, `upgrade` for each device in `upgrades`, before every other action.
- `action`, a step for every end that does not have the method set up. For a VPN, both key exchanges:
  `data_tunnel_needs_its_own_line` says where the data tunnel does not follow the first one. When every end
  has it already, `action` is `[]` and the plan only proves it.
- `post_check`, `negotiated` for every device: a command that shows what a live session negotiated
  (`prove_with`). A command that shows the config is rejected.
- `post_check`, `after_rekey` for a VPN: the same proof after the next rekey.
- `rollback`, `not_back`: what to do, and after how long, when the connection does not come back.
- `rollback`, something for every action. Preparation belongs in `pre_check`, not in `action`.

Think about the order: change the far end first, from its console, while you can still reach it. Where the
platform allows an optional setting, use it until both ends have it, and say that it can fall back.

## Commands and their proof

- `sources` is a list of `{"url", "quote"}`, checked as in the findings file: one whole sentence, table
  cells or sample config, word for word, at least four words. A quote that is not on the page is a
  rejection. A page that can't be opened never is.
- A command counts as found when a quote shows its keywords in the same order. Your own names, addresses
  and placeholders may differ. One quote serves every step on the same platform, so give it once.
- With no quote, leave `sources` out. The plan then says "Unverified" beside the command. Never leave a
  step out for that, and never write a quote from memory.
- A command whose full output prints keys needs its filter. On FortiGate, only the filtered command in
  `prove_with` passes. For the stopgap its filter may also keep `PPK:`.

## Keys

Never put a real key, password or pre-shared key in the file, and never ask the user for one. Write
`<NEW-KEY>`, `<OLD-KEY>` or `<PASSWORD>`. Anything that looks real is rejected. Other values the engineer
has to fill in are capitals and dashes, such as `<BACKUP-SERVER>`. The script adds the warning about
sending a key across the VPN.

## Length

About two printed pages. The first pass gives the limit, and a rejection names the longest steps. Cut
repeated checks first, then output nobody compares. Never cut a required step or its rollback.
