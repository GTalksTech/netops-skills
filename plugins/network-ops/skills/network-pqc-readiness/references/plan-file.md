# The plan file

Read this when `readiness.py plan --item KEY` prints `"status": "write"`. You write the steps. The
script checks them, looks for each command on the vendor's page, marks the ones it can't find and
writes the finished plan as its own page. You never mark a command yourself.

The file is `plan_file` (`plan.json` in the readiness folder): one JSON mapping. The names, the page
and the quotes in the example are made up. It shows one device of each kind of step: `must_have` in the first
pass lists every step this plan needs, for each device.

```json
{
  "item": "vpn-3fa9c1",
  "method": "post-quantum",
  "outage": "The VPN drops for about a minute when it is set up again.",
  "upgrades": {"branch-rtr": {"release": "99.4.1"}},
  "pre_check": [
    {"device": "hq-rtr", "check": "out_of_band", "do": "Log in through the console server and stay in."},
    {"device": "hq-rtr", "check": "backup", "do": "Save today's config on your own computer."},
    {"device": "branch-rtr", "check": "fragmentation", "do": "Check that IKEv2 fragmentation is on.",
     "commands": ["show running-config | include ikev2 fragmentation"],
     "expect": "No line comes back: it is off, and the action turns it on."}],
  "action": [
    {"device": "branch-rtr", "check": "upgrade", "do": "Upgrade to 99.4.1 by your usual steps."},
    {"device": "branch-rtr", "do": "Add ML-KEM as optional, so the VPN comes up while one end has it.",
     "commands": ["configure terminal", "crypto ikev2 fragmentation mtu 1400", "crypto ikev2 proposal PROP",
                  "pqc mlkem768 optional"],
     "sources": [{"url": "https://www.example.com/ikev2", "quote": "pqc {mlkem768 | mlkem1024} [optional]"}]}],
  "post_check": [
    {"device": "hq-rtr", "check": "negotiated", "do": "Read what the new session negotiated.",
     "commands": ["show crypto ikev2 sa detail"], "expect": "PQC Key Exchange: ML-KEM-768"}],
  "rollback": [
    {"device": "branch-rtr", "check": "not_back", "undoes": [2],
     "do": "If the VPN is not up after five minutes, take both lines out from the console.",
     "commands": ["configure terminal", "crypto ikev2 proposal PROP", "no pqc", "exit", "no crypto ikev2 fragmentation"]},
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
| `expect` | What the engineer has to see. Required in `post_check`, and in a `far_end`, `fragmentation`, `clients` or `remote_users` step. |
| `check` | Marks a required step: see below. |
| `undoes` | In `rollback`: the numbers of the action steps this one undoes, counted from 1, on the same device. |

What has to be there:

- `pre_check`, `out_of_band` for every device: a way in that does not use this connection, tested first.
- `pre_check`, `backup` for every device, when `action` is not empty: a copy of today's config, saved off the device. `do` says how, for
  example with the backup in the web admin.
- `pre_check`, `today` for one end of a VPN, when `action` is not empty: the live proof command and a ping through the VPN.
  `expect` says what they show before the change, and to repeat a ping that fails after a quiet time.
- `pre_check`, `far_end` for the device, when `must_have` asks for it: see below.
- `pre_check`, `fragmentation` for every device, when the plan adds ML-KEM to an IPsec VPN: see below.
- `pre_check`, `clients` for the device, for SSH and web admin: see below.
- `pre_check`, `remote_users` for each device in `upgrades` whose `before_upgrade` is not empty: see below.
- `action`, `upgrade` for each device in `upgrades`, before every other action.
- `action`, a step for every end that does not have the method set up. For a VPN, both key exchanges:
  `data_tunnel_needs_its_own_line` says where the data tunnel does not follow the first one. When every end
  has it already, `action` is `[]` and the plan only proves it.
- `post_check`, `negotiated` for every device: a command that shows what a live session negotiated
  (`prove_with`). A command that shows the config is rejected. `expect` also says what to do when the connection is up and
  still uses the older method: that is the usual failure where a fallback is allowed.
- `post_check`, `after_rekey` for a VPN: the same proof after the next rekey.
- `post_check`, `fallback_off` for the device, when the plan adds ML-KEM and has a `far_end` step: see below.
- `rollback`, `not_back`: what to do, and after how long, when the connection does not come back.
- The page itself says to wait 15 seconds before a proof that follows a change. Leave that out of your sentences.
- Whatever the engineer has to do gets its own step with its commands. `expect` says what they see, and in one
  short sentence what a wrong result means. It never holds the next change.
- `rollback`, something for every action. Preparation belongs in `pre_check`, not in `action`.

### The far end, when this audit could not see it

The far end can be a partner's firewall, or a make this skill does not cover. The plan then holds only your end's
commands, and the first check is the other side's yes:

- `do` says whom to ask and what: whether their device can use ML-KEM, with which group, in both key exchanges.
- `expect` says what they have to answer before anything changes: the same group, IKEv2 fragmentation on, the time, and who
  goes first.
- Who goes first: if the far end can offer ML-KEM and still accept the older method, it changes first, so the VPN stays up
  until your end follows. If it can't do both, both ends change in the same window.
- The `fallback_off` step comes last in `post_check`, once both key exchanges are proved: the far end turns the older method off,
  if it still accepts it. Then its `commands` clear the VPN, make the data tunnel again and read the live proof.
  The page itself says to go on only when the far end confirms it. When a command looks like a repeat, `do` says why it is there.
- The `not_back` step says that the far end undoes its part too, and in which order.
- Never write commands for the far end: nothing here shows what it runs.

### IKEv2 fragmentation, for ML-KEM in a VPN

ML-KEM makes the key exchange too big for one packet. IKEv2 fragmentation splits it up, and without it the VPN can
fail to come up. Both ends need it. The first pass gives `ikev2_fragmentation` for each end:

- `state` is what the saved config shows, and `why` says how it was read: `on`, `off` or `not known`.
- The pre-check step runs `check_with` or another command that shows the setting. Its `expect` says what the
  engineer has to see and what to do when it is different.
- With `off`, the action on that device holds `turn_on`, in the same step as ML-KEM or an earlier one. The rollback
  step that undoes it holds `turn_off`. This goes for an end that has ML-KEM already too.
- A plan that adds only a post-quantum pre-shared key does not need this check.

### Clients and tools, for SSH and web admin

A device that stops offering the older methods locks out every client and tool that can't use the new one.

- The `clients` step names who and what logs in: engineers' computers, jump hosts, monitoring, backup jobs and,
  for SSH, network-snapshot with its own SSH library. Each one is tested with the new method before the change.
  `expect` says what shows that it works.
- The action puts the new method first and keeps the older ones beside it. For SSH, keep every method in
  `ssh_methods_today`: a plan that leaves one out is rejected.
- Removing the older ones is a separate later change, once every client and tool has logged in with the new method.
  Never put it in this plan.

### Remote users, before a FortiGate upgrade

Newer FortiOS releases remove SSL VPN tunnel mode and do not convert its settings, so an upgrade can cut off every remote
user. `before_upgrade` in the first pass says whether SSL VPN is in use on that device, and what the saved output can't tell.

```json
{"device": "branch-fw", "check": "remote_users", "do": "Read the release notes of 99.4.1 for SSL VPN, and list who uses it today.",
 "commands": ["show full-configuration vpn ssl settings", "show full-configuration vpn ssl web portal"],
 "expect": "No portal in use has tunnel mode on. If one has, stop: move those users to IPsec VPN first."}
```

- Read the page `must_have` names and the release notes of the release in `upgrades` yourself, and write what they say for
  this model. The command shows what is in use today, also when the saved output already says so.
- `expect` says what has to be true before the upgrade, and what to do when it is not. Moving the users to another VPN is its
  own change: never put it in this plan.
- When the notes say that nothing changes for this device, say that in `expect`. The step stays.

### Order

Think about the order: change the far end first, from its console, while you can still reach it. Where the
platform allows an optional setting, use it until both ends have it, and say that it can fall back.

## Commands and their proof

- `sources` is a list of `{"url", "quote"}`, checked as in the findings file: one whole sentence, table
  cells or sample config, word for word, at least four words. A quote that is not on the page is a
  rejection. A page that can't be opened never is.
- A command counts as found when a quote shows its keywords in the same order. Your own names, addresses
  and placeholders may differ. One quote serves every step on the same platform, so give it once.
- A line that sets nothing gets no mark: one that opens or closes a part of the config, such as `end`, or a plain ping. A
  check command this skill supplies is marked "from this skill", and a rollback line that the report quotes from today's
  config "from your saved config". None of them needs a quote.
- With no quote, leave `sources` out. The plan then says "Unverified" beside the command. Never leave a
  step out for that, and never write a quote from memory.
- A command whose full output prints keys needs its filter. On FortiGate, only the filtered command in
  `prove_with` passes.

## Keys

Never put a real key, password or pre-shared key in the file, and never ask the user for one. Write
`<NEW-KEY>`, `<OLD-KEY>` or `<PASSWORD>`. Anything that looks real is rejected. Other values the engineer
has to fill in are capitals and dashes, such as `<BACKUP-SERVER>`. The script adds the warning about
sending a key across the VPN.

## Length

About two printed pages for one device, and one page more when there is another end, yours or not. The first pass gives the limit, and a rejection names the longest steps. Cut
repeated checks first, then output nobody compares. Never cut a required step or its rollback.
