# answers.json

The file is there already, with one entry for each device and use to answer. Fill in the empty fields. Keep it
valid JSON.

Each entry of `answers`:

| Field | What goes in it |
|---|---|
| `device`, `use` | Already filled in. `vpn` is IPsec, `ssh` is logging in to the device, `web_admin` is its HTTPS admin page |
| `supported` | Can this exact model, on the release it runs now, use standardized ML-KEM for this use? `"yes"`, `"no"` or `"unknown"` |
| `first_release` | The first release that has it for this model, such as `"1.2.3"`. `"none yet"` when the vendor has released none for this model. `null` when you don't know |
| `planned` | A release the vendor has announced for this model that will add it, or `"nothing found"`. `null` when you did not look |
| `configured` | Is standardized ML-KEM set up for this use now, as the saved files show? `"yes"`, `"no"` or `"unknown"` |
| `sources` | `[{"url": "...", "quote": "..."}]`: the vendor's own page and the words on it, copied exactly. Every support answer needs one |
| `note` | Anything else worth saying, or `null` |

`data_problems`: anything in the saved data that can't be right, as
`{"device": "...", "kind": "release" or "other", "problem": "..."}`. `release` means that this model can't be
running this release. Leave the list empty when there is none.

`"unknown"` is an honest answer. A wrong answer is worse than an unknown one.
