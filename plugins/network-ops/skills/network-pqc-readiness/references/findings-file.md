# The findings file

Read this when the first pass prints `"status": "judge"`. You answer; the script checks every
quote, works out each status and writes the report. You never write a status yourself.

The file is `findings_file` from the first pass (`findings.json` in the readiness folder). It is
one JSON mapping with two lists. The model, page and release in the example are made up.

```json
{
  "model_releases": [
    {"device": "branch-rtr-01", "first_release": "99.1.1",
     "sources": [{"url": "https://www.example.com/the-page-you-read",
                  "quote": "The Example 9900 is supported starting with release 99.1.1."}]}
  ],
  "findings": [
    {"device": "branch-rtr-01", "use": "ssh", "answer": "found",
     "post_quantum": "not configured",
     "evidence": [{"file": "show-ip-ssh.txt", "text": "KEX Algorithms:curve25519-sha256,ecdh-sha2-nistp256"}],
     "support": {
       "release": "99.1.2",
       "running": {"answer": "no",
                   "sources": [{"url": "https://www.example.com/ssh",
                                "quote": "ML-KEM for SSH was added to the Example 9900 in release 99.4.1."}]},
       "first_release": {"answer": "99.4.1",
                         "sources": [{"url": "https://www.example.com/ssh",
                                      "quote": "ML-KEM for SSH was added to the Example 9900 in release 99.4.1."}]},
       "planned": {"answer": "nothing found",
                   "pages_checked": ["https://www.example.com/roadmap", "https://www.example.com/blog"]}},
     "reasoning": "SSH is on and none of its key exchange algorithms is ML-KEM."}
  ]
}
```

## findings: one entry per use

Every device in `devices` needs an answer for every use in its platform's `look_in`, which lists the
commands that show it and their file names. A missing one is rejected. What the script read on each device
(`vpns`, `management`, `certificates`, `live_files`) is in the `first_pass` file, under `devices`.

**One answer for several devices:** put a list `devices` in place of `device`, and the script checks the answer on
each one's own files. Only for the same use, on the same release and the same product family, where the same line is
saved on each. Never for a VPN. On a large network, write the file with a short script.

| Field | Rule |
|---|---|
| `device` or `devices`, `use` | Copied from the first pass. |
| `name` | Only when one device has several of the same use: a short name for each, no two alike. |
| `answer` | `found`, `not in use` or `unconfirmed`. |
| `reasoning` | One or two plain sentences. Always required. It is shown in the report. |
| `evidence` | Saved lines: `file` is a file name in the device's `folder`, `text` is the whole line, word for word. Keep `<hidden>` as shown. When the same line is there for several entries, quote the line that names the entry (`edit "to-branch"`) just before it. |
| `how` | How to fix it on this device, for an engineer who never did it: the setting and its value, with the real names from the saved config ("in phase 2 `to-hq-p2`, set `addke1 ml-kem-768`"). One to three short sentences, 400 characters at most. Give what can be done today; when nothing can, what to do in the meantime. Required on a VPN end that lacks ML-KEM, and on every other `not configured` use that the running release supports. Take the setting from a vendor page, never from memory, and never write a key: `<NEW-KEY>`. |

**`found`** also needs:

- `evidence`: at least one line that shows the use.
- `post_quantum`, one of:
  - `in use`: a saved line shows a live session negotiated it. Many uses have no such output; then
    the script rejects it and the answer is `configured`.
  - `configured`: a post-quantum algorithm is on in the config or the enabled list. Where the platform
    says which lines count, quote one that names a standardized ML-KEM group. A line with only Kyber or
    another older method is rejected.
  - `not configured`: it is not. Never read this from a file that leaves out default settings: quote the
    setting itself. An ML-KEM line you saw beside it must be quoted too.
  - `not needed`: this use does not have to change, because it rests only on shared keys, ciphers
    and hashes. Never for VPN, SSH, web admin, TLS inspection or certificates. For the others, the use's `what` says
    what decides it, and `reasoning` names what you saw. When the saved output does not show it, the
    answer is `unconfirmed`. An old cipher or hash (MD5, DES) may be mentioned in `reasoning`, but it
    does not make this `not configured`.
- `support`: see below. Leave it out only for `not needed`, or when the model and release can't be right.

A VPN has no `post_quantum` of its own: see [VPNs](#vpns-one-entry-per-end).

**`not in use`** needs proof, one of:

- `evidence`: a line that turns the use off.
- `absent`: `[{"file", "text"}]`, the words you searched for that the saved file does not hold. The
  script searches again. Only the files in the use's `look_in` count, and never one that leaves out
  settings at their default (FortiGate's `show.txt`): a missing line there means nothing.
  A config that may be cut short (no closing `end`) can't show that a use is off: answer `unconfirmed`.

Each device in the first pass has two records that bind an answer. `by_script` is what the script read by itself for a use:
`state` (`on`, `off` or `unknown`), `why` and `lines`. An answer that does not agree is rejected, and `unconfirmed` is always
allowed. `controller_mode` is there when controllers hand the device its config: for the uses in `hides`, a missing line never means off
until the file it names is saved too, and the ones in `turns_on` are never `not in use`.

**`unconfirmed`** is the right answer whenever the saved output does not settle it. A file that was
never saved proves nothing. It needs `settled_by`: what would settle it, such as the exact show
command. `lead` is optional: what you think it is, shown beside the answer and never counted.

**`commands`** is optional, on an `unconfirmed` answer, or on a `found` one that only live output can
confirm: a list of the exact read-only commands whose output would settle it on this device, such as
`["show ip ssh"]`. The script asks the user once and runs nothing without a yes.

- Only `show`, `get` and `display` commands, with real values in them. Spell each word out. An output
  filter (`| include ...`) is left off, and the whole output is saved.
- Name only commands whose output is not saved yet, and only those that would change the answer.
- A command whose output can hold keys is refused, and so is anything behind `diagnose`. Put it in
  `settled_by` instead, for the user to run.
- `settled_by` is still required: it is what the report shows when the command does not run.
- After a yes, the new files are in the device's `asked_output`. Quote them as `evidence` like any
  saved file, and take the command out of `commands`. For `absent`, only the use's `look_in` counts.
- A command in `missing_output` was already run, declined, refused or not run in this audit. It is not
  asked about again.

**`crosses`** is optional on every use but `certificates`: whether its traffic crosses the internet or a
carrier. `{"answer": "yes", "no" or "unknown", "evidence"}`. A yes or no needs a saved line, such as the
description of the interface or the access list on it. It decides the ranking. Each device's `management`
in the first pass has what the script read for SSH and web admin. A `no` against its `yes` is rejected. TLS inspection, and the control
connections of a router in SD-WAN controller mode, count as crossing until you quote a line that shows they do not. Every other use counts as
inside the network until you quote a line, so give one for MACsec on a carrier line or a log server on the internet.

## VPNs: one entry per end

The script finds the VPN ends in the saved configs and joins the two ends into one finding. You answer
for each end in this run. Each device's `vpns` in the first pass has the `name` to copy, `far_ends`,
what the script read for both key exchanges, and what `live` output shows. `live_pre_shared_key` is `yes` or `no` when live output shows whether
the session uses a post-quantum pre-shared key. In this example `support` and
`stopgap` are cut short: both are full three-part answers.

```json
{"device": "hq-rtr", "use": "vpn", "name": "Tunnel10 to 203.0.113.5", "answer": "found",
 "first_exchange": {"post_quantum": "configured",
                    "evidence": [{"file": "show-running-config-view-full.txt", "text": "pqc mlkem768"}]},
 "data_tunnel": {"post_quantum": "not configured",
                 "evidence": [{"file": "show-running-config-view-full.txt", "text": "set pfs group21"}]},
 "support": {"...": "..."}, "stopgap": {"...": "..."}, "reasoning": "Only the first key exchange has ML-KEM."}
```

| Field | Rule |
|---|---|
| `name` | Copied from `vpns`. For a VPN the script did not list, such as remote access, a short name of your own. It is required, and the saved privacy answer hangs on it: when `privacy_saved` in the first pass has `device/name` with `unknown` for this VPN, use that name again. |
| `first_exchange` | The first key exchange (IKE): `post_quantum` (`in use`, `configured` or `not configured`) and at least one line of `evidence`. |
| `data_tunnel` | The same for the data tunnel (IPsec), with its rekey and perfect forward secrecy (PFS). The weaker of the two decides. |
| `support` | As for every use, for ML-KEM in a VPN. |
| `stopgap` | A second three-part support answer, for a post-quantum pre-shared key (RFC 8784). Required on every end you answer for when either end's `support.running` is `no`. It is often the only thing that helps today, so search for it as hard as for ML-KEM: it has its own page, its own first release and its own list of models. |
| `settings_match` | Required when both ends are inventory devices (`far_ends` names a `device`): `{"answer": "yes", "no" or "unknown", "why"}`. Lay the two saved configs side by side: the encryption, hash and key exchange groups of the first key exchange, then those of the data tunnel. The script compares the ML-KEM sizes itself, so leave those out. `no` when an end offers nothing the other accepts: `why` names both settings. The report then says to check that VPN before anything is changed on it. `unknown` when a side is not saved. |
| `far_end` | Optional. Only when you can tie an end the script left unpaired: `{"device", "name", "evidence"}`, where each evidence line also has its `device`. The lines must tie the two: the IKE identity one end sends and the other expects, each from its own config, or a NAT line with both addresses. Otherwise leave it unpaired. |
| `crosses` | Optional, as for every use. Whether the link crosses the internet or a carrier: `{"answer": "yes", "no" or "unknown", "evidence"}`. A yes or no needs a saved line, such as an interface description. Leave it out when no line says so. |

- `in use` needs a line of live output (`live_files`) that shows this VPN up with ML-KEM in that key
  exchange. The file names are in `live_files`. One with a `why_not` can't be quoted: it is too old, has
  no time, or may hold keys.
- **ML-KEM that a release turns on by itself:** where the platform's notes say a release may do that and the saved config has
  no line for it, the answer may be `unconfirmed`. It needs `on_by_default`: `{"release", "sources"}`, with `release` copied
  from the device and a vendor quote that says the running release has it on by default. `settled_by` names the command from
  the notes that shows it. Without such a quote, no line means `not configured`.
- One `unconfirmed` answer with no `name` covers every VPN of the device.
- `not in use` is rejected when the script finds a VPN, or when a section that could hold one is not saved.
- A far end outside the inventory or outside this run leaves the VPN unconfirmed when your end has ML-KEM, unless live
  output proves both key exchanges. When your end has none, no session can have it, so the VPN gets your end's status. Answer
  for your end as usual.

In the report's JSON each VPN finding has a `vpn` block: `id` (its two ends, `device/tunnel <->
device/tunnel`, with an address or `any peer` for an unknown end), `ends`, `paired`, `far_end`, `live`,
`crosses`, `protected` (`yes`, `no` or `unknown`), `may_fall_back`, `mismatch` (what stops the two ends from agreeing, or
null), `no_policy` (the FortiGate tunnels that no firewall policy uses, so they don't come up), `prove_with`, `stopgap` and
`privacy`: `{"answer", "from"}`, whether its data must stay private for more than 5 years (`yes`, `no`,
`not sure`, or null when nobody answered), and whether that came from the `inventory` or `this audit`.

## The ranking: worked out for you

You never rank. In the report's JSON `findings` is in order, and each has `rank` (1 is first), `rank_step`
(1 to 5) and `rank_reason` in plain words:

1. What NSA and NIST want replaced first (`settings/classical.yaml` has both sources and the dates), then unprotected links that
   cross the internet or a carrier with data that must stay private for more than 5 years. The order in this step: Diffie-Hellman
   groups 1, 2, 5, 22 to 25 and DSA keys, also inside the network; then VPNs that cross and allow an elliptic curve
   other than P-384 and P-521, such as groups 19 and 31; then the rest by the privacy answer. It holds only for
   links that neither ML-KEM nor a post-quantum pre-shared key protects.
2. Other unprotected links that cross the internet or a carrier: VPNs whose data does not have to stay private that long,
   SSH, web admin and TLS inspection. A post-quantum pre-shared key that is optional (`ppk` without `required`, `set ppk allow`) and known
   at only one end leaves a VPN unprotected, in step 1 or 2: a far end without the key can still connect.
3. Links set up for post-quantum encryption, but not completely or not proven. A VPN with ML-KEM in the first key
   exchange at both ends and not in the data tunnel is here: the data tunnel's keys are made from the first exchange. So is
   one with a post-quantum pre-shared key in place of ML-KEM that both ends have, that the known end demands, or that live
   output shows in use. What lacks only proof has `Check that it works` in `when`.
4. Everything inside the network.
5. Certificates and host keys, as their own list, those on P-256, Ed25519 or a short key first.

Within a step, what can be done today comes before what needs an upgrade or the vendor, and turning on ML-KEM comes before
a pre-shared key that only bridges the time until ML-KEM is there.

`rank` is null when there is nothing to do: confirmed in use, no change needed or not in use. For `not in use` the
script adds `unprotected` (`name`, `what`, `lines`) when a saved line shows that something runs there with no encryption or no
key, such as plain syslog. Null means it is not set up at all. The top-level
`privacy` has `not_answered` (VPNs nobody answered for) and `saved_lines` (what was added to the inventory).

Each finding also has its `next_step`, one or two sentences on what to do next, `when` it can be done, and `key`, the name `readiness.py plan
--item` takes. You write neither.
`classical` holds the older algorithm the script found, or null: `class` (`now`, `soon` or `later`), `what`, `groups` (the IKE
groups of each key exchange, null for one the saved output does not show), `say` and `fix`.

At the top level the script adds:

| Field | What it holds |
|---|---|
| `scope` | `{"site", "device"}`: what the run was limited to, null for no limit. |
| `seen_not_audited` | What the saved output shows and the inventory lacks. `what` is `VPN far end` (`address`, `why`, `seen_from`: `{"device", "vpn"}`) or `neighbor`, from CDP and LLDP (`kind`: `network device`, `phone`, `access point` or `host`; `name`, `address`, `platform`, `why`, `seen_from`: `{"device", "port"}`). |
| `neighbors` | The devices a neighbor list was `read` from and `not_read` from, and how many neighbors gave `no_name`. |

What the second pass prints also has:

| Field | What it holds |
|---|---|
| `vpns` | Each VPN: `vpn` (its two ends), `today` (`Yes`, `Set up, not proven`, `Partly`, `No` or `Not known`) and `why`. |
| `findings`, `certificates` | Not printed: they are in the `json` file of `report`. |
| `top_five`, `after_those` | What to do, in order: `what`, `when`, `next_step`, `how` (`{"device", "how"}`), `check_first`, `why`, `source_not_opened`, `status` and the `keys` of its findings. `check_first` says when no firewall policy uses a FortiGate VPN, when the two ends of a VPN do not match, and when an upgrade can take SSL VPN away from a FortiGate: in full at the first item for that device, short at the next. The same step for the same use on several devices, or for several VPNs on one platform, is one item, and all missing output is one item. `more_to_do` counts `after_those`. Certificates and host keys are in neither. |
| `plain_tunnels` | GRE and IP-in-IP tunnels with no IPsec of their own: `between`, `tunnels`, `why`, `next_step`, `crosses`, `lines`. The script reads them, so answer nothing for them. |
| `unprotected` | What runs with no encryption or no key, such as plain syslog: `name`, `what`, `devices`. No quantum risk, and in neither list of things to do. The script reads it from the saved config. |
| `to_collect` | Each device with uses that wait for output: `uses` and `settle_with`. `uses_of` names the uses each entry of `settle_with` is for. |

## support: three parts

All three are required on every `found` use, also when the first answer is yes. `release` is the
device's `release`, copied. Look up each use on its own: support for one never proves another.

| Part | `answer` |
|---|---|
| `running` | Does this exact model on this release support it: `yes`, `no` or `nothing found`. |
| `first_release` | The first release that adds it for this model, as the page writes it (`26.1`, not `IOS XE 26.1`), or `nothing found`. |
| `planned` | What the vendor has announced (a release, or a few words), or `nothing found`. Always look, so nobody replaces a device that will get an update. |

- An answer needs `sources`: one or more `{"url", "quote"}`. When two pages disagree, give both and
  add each page's own date as `page_date`.
- When two vendor pages disagree, such as a blog that plans a release and an older slide that says "never", go by the newer
  one and say so in `how` with both dates: the engineer may be about to buy a new device.
- `planned` is only for what is not out yet. When `first_release` is out already, it is `nothing found` or something later.
- `nothing found` needs `pages_checked`: the addresses you read. A site's front page (`https://www.example.com`)
  does not count as a page read. For `planned`, one of them must be on the
  site where the vendor announces what is coming (`announced_on`). The platform's notes say how to search it.
- Match the full product family name. Similar model numbers can be different products.
- Never answer from memory. If you did not read it on a vendor page, it is `nothing found`.
- A page you could not read (a web limit, a refused address) goes in `pages_not_read`, a list of addresses, in place of
  `pages_checked`. The report then sends the engineer to that page and does not say that the vendor is silent.
- **What the config shows stands on its own.** A use with no ML-KEM in the saved config is `found` and `not configured`, also
  when no vendor page could be read. Never answer `unconfirmed` because of a page.

**Look up in this order**, because web tools can run out in the middle of an audit, and a VPN matters most:

1. VPN: ML-KEM and the stopgap, for each product family that has one. 2. SSH. 3. Web admin. 4. The other uses. 5. `model_releases`.

Start with the pages under "Start here" in the platform's notes: one of them answers several uses for a whole family.
Read each page once, for every device and use it covers, and copy all the quotes you need from it.

## model_releases: can this model run this release

One entry for every device with `"check_release": true`. `first_release` is the first release the
vendor lists for that exact model, with `sources`, or `nothing found` with `pages_checked`. If the
device's release is older, the script reports the pair as wrong. Then leave `support` out for that
device. A virtual image has `check_release` false and needs no entry.

## Vendor quotes

- `url` is an https page on one of the platform's `vendor_domains`. Prefer documentation and
  release notes over blogs, and either over forum posts.
- `quote` is one whole sentence, heading, list item or table cell, copied word for word, at least
  four words long. For several table cells in a row, copy their text with a space between them. Part
  of a sentence is rejected: it could drop the "not" that matters. A quote can't start or end at an
  abbreviation either ("e.g.", "i.e.", "vs.", "v.", "etc.", "Fig.", "No."): copy the sentence around it.
- Quote a sentence about the use you answer for. When neither the quote, the page's title nor its address
  names that use, the report says so beside the link. The answer still stands, and a sentence on
  post-quantum encryption that names no use at all gets no note.
- The quote for a `first_release` must name that release.
- **A page the script can't open** is not your mistake: some networks and vendors refuse scripts. Give the
  answer, the quote and the link anyway. The script then looks for the quote on a saved page: one an
  earlier run kept, or one the user saved from a browser (`vendor_pages` in the first pass). Found
  there, it counts, and the report shows whose copy it is and its age. Not found, or no saved page: your
  answer stands, and the report says that the script could not check the quote, with the link. So copy
  the words from the page itself: nobody but the engineer catches a wrong one.
- `url` is the address of the page you read, after any redirect. A saved page is matched by it. You
  can quote a file listed in `vendor_pages`: copy its `url`.
- **An address that does not exist** is rejected: the vendor's site says so (HTTP 404 or 410) and no saved copy
  of the page exists. Find the page's new address, such as by its title, and read it there. Never guess one.
- A page the script did open and that does not hold the quote is a rejection. Read the page
  again. Never reword a quote until it passes.

## Certificates and host keys: decoded for you

The script decodes them. Each device in the first pass has `certificates`: a list of `{name, what,
type, size, expires, subject, problem, file, line}`. `size` is in bits. `expires` is a UTC date, empty
for a host key. Never read a certificate block yourself, and never copy its type or size by hand: the
workbook shows the same list. A `problem` says why one could not be read. Mention it, and carry on.

Answer the `certificates` use from that list. `evidence` is the saved line at `line`. `post_quantum` is
`configured` only when every `type` is post-quantum (a name that starts with `ML-DSA` or `SLH-DSA`).
