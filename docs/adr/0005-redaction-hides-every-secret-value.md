# Redaction hides every secret value, one-way hashes included

network-snapshot used to commit running configs as the device printed them, so SNMP communities,
Cisco type 7 passwords, pre-shared keys and NTP keys sat in git and went to the AI model on every
read (issue #56). Now one shared redaction engine, built on the existing `lib/devicefacts/mask.py`,
runs on every platform and replaces every secret value in the running and startup config with the
constant `<hidden>`. It keeps the line, the keyword and the type digit or algorithm word
(`enable secret 9 <hidden>`), so "type 7 is in use" is still a finding. Show output is redacted only
for commands a platform profile marks as printing secrets, because a keyword engine damages normal
show output (`show lacp neighbor` has a `key` column).

One-way hashes are hidden too, although the issue asked to keep them. Keeping them needs a
per-platform classifier of which formats are one-way, and the same marker means different things
across platforms (Cisco type 9 is a strong hash, Junos `$9$` is reversible; NX-OS and IOS type 5
differ; FortiOS `ENC` covers both kinds), with 11 of 13 profiles never run on a device: a wrong
guess leaks a reversible secret, while hiding everything fails closed. Type 5 and Junos `$1$` are
fast to crack offline, kept hashes go to the AI provider and stay in git history, and per-device
salts mean kept hashes rarely show password reuse. The type digit already covers weak-algorithm
audits. Oxidized `remove_secret` and RANCID `FILTER_PWDS=ALL` strip hashes as well.

What we give up is seeing in a diff that a secret changed; with a constant placeholder that is true
for every secret, not only hashes. There is no setting today. A keep-hashes option may come later,
only for tested profiles and never for type 4, type 5, Junos `$1$` or type 6. Change detection is
a separate opt-in follow-up (numbered `<hidden:v2>` labels from keyed tags kept in the snapshot repo),
and restore-grade backups are another (encrypted raw configs the AI never reads). The snapshot repo
is network state, never a backup.

Existing snapshot repos keep the old values in earlier commits. The tool does not rewrite history:
the first redacted run says in its report that older commits still hold secrets, and the README
explains starting a fresh repo or rewriting history, and rotating anything exposed.

Lab check recordings (`evals/lab-check`, issue #82) go further: the engine runs on every command's
output, not only the marked ones, because the files are public and hold logs and state a snapshot
never commits. A few ordinary words are hidden with them (`key <hidden> : 2048 bits`). That is
accepted there, since a recording is replayed, not read for findings.
