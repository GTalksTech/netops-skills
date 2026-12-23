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

Every device in `devices` needs an answer for every use in its `answer_for`. A missing one is
rejected.

| Field | Rule |
|---|---|
| `device`, `use` | Copied from the first pass. |
| `name` | Only when one device has several of the same use: a short name for each, no two alike. |
| `answer` | `found`, `not in use` or `unconfirmed`. |
| `reasoning` | One or two plain sentences. Always required. It is shown in the report. |
| `evidence` | Saved lines: `file` is a file name in the device's `folder`, `text` is the whole line, word for word. Keep `<hidden>` as shown. When the same line is there for several entries, quote the line that names the entry (`edit "to-branch"`) just before it. |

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
    and hashes. Never for VPN, SSH, web admin or certificates. For the others, the use's `what` says
    what decides it, and `reasoning` names what you saw. When the saved output does not show it, the
    answer is `unconfirmed`. An old cipher or hash (MD5, DES) may be mentioned in `reasoning`, but it
    does not make this `not configured`.
- `support`: see below. Leave it out only for `not needed`, or when the model and release can't be right.

**`not in use`** needs proof, one of:

- `evidence`: a line that turns the use off.
- `absent`: `[{"file", "text"}]`, the words you searched for that the saved file does not hold. The
  script searches again. Only the files in the use's `look_in` count, and never one that leaves out
  settings at their default (FortiGate's `show.txt`): a missing line there means nothing.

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
- `nothing found` needs `pages_checked`: the addresses you read.
- Match the full product family name. Similar model numbers can be different products.
- Never answer from memory. If you did not read it on a vendor page, it is `nothing found`.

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
  of a sentence is rejected: it could drop the "not" that matters.
- The quote for a `first_release` must name that release.
- **A page the script can't open** is not your mistake. www.cisco.com refuses scripts. Give the
  answer, the quote and the link anyway. The script then looks for the quote on a saved page: one an
  earlier run kept, or one the user saved from a browser (`vendor_pages` in the first pass). Found
  there, it counts, and the report shows whose copy it is and its age. Not found, or no saved page: it
  is kept as a lead, and the report says how to save the page.
- `url` is the address of the page you read, after any redirect. A saved page is matched by it. You
  can quote a file listed in `vendor_pages`: copy its `url`.
- A page the script did open and that does not hold the quote is a rejection. Read the page
  again. Never reword a quote until it passes.

## Certificates and host keys: decoded for you

The script decodes them. Each device in the first pass has `certificates`: a list of `{name, what,
type, size, expires, subject, problem, file, line}`. `size` is in bits. `expires` is a UTC date, empty
for a host key. Never read a certificate block yourself, and never copy its type or size by hand: the
report shows the same list. A `problem` says why one could not be read. Mention it, and carry on.

Answer the `certificates` use from that list. `evidence` is the saved line at `line`. `post_quantum` is
`configured` only when every `type` is post-quantum (a name that starts with `ML-DSA`).
