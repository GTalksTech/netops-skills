# Lab check

One check for every platform. A platform profile moves from untested to **lab-tested** when a
virtual image of that platform passes it and the recording is committed here.

The check runs the real snapshot command three times against one device:

| Pass | What happens | Must |
|---|---|---|
| baseline | a snapshot with health output | read the device; every rejected command is fixed in the profile or listed as a limit of the image |
| repeat | the same again, nothing changed | commit nothing |
| change | again, after one deliberate change you make | commit that change and nothing else |

No secret value from the config may show up in committed output in any pass.

## Run it

You need the device in an inventory file and its read-only account's password where the snapshot
command looks for it (see [Read-only accounts, by vendor](../../plugins/network-ops/skills/network-setup/references/accounts.md)). From the repo root:

```
py evals/lab-check/lab_check.py --inventory C:\bench\inventory.yaml --device sw1 --image "Cisco IOL-L2 (CML 2.10)" --version 17.16.1a --expect LAB-CHECK --was Et0/3 --limits C:\bench\limits.yaml
```

After the second pass it asks you to make the change. Set an interface description to `LAB-CHECK`,
don't save the config, and press Enter. When it finishes, put the description back.

- `--expect`: the new text. Every line the change adds must hold it.
- `--was`: text on the lines the change replaces: the interface name as the device shortens it, or a
  piece of the old description. Every line the change removes must hold it. If the config had a
  description there before, use a piece of that.
- `--limits`: commands the virtual image can't run, one `command: reason` per line. The reason goes
  in the recording. Check first that the account isn't the cause: many platforms give the same
  message for "not allowed" and "no such command". To run a platform again, give its earlier recording.
- `--planted`: a file with the secret values you set on the bench device, one per line, kept outside
  the repo. The check finds secrets by what redaction takes out of the config, so a form redaction
  doesn't know would slip by. Use this for every new platform. If the device prints a secret scrambled or
  hashed, list that form too.
- `--hide`: more text to hide, such as the MAC address of a home device in the ARP table.
- `--wait`: seconds to wait before the second pass, so clocks move. Default 60.

A failure names the command, shows its output and saves nothing. The check only reads the device.
Its snapshots go to a temporary repo that is deleted, so your own snapshot repo and settings are
not touched.

It does not prove everything. A pass lists the commands that gave no output and the ones the profile
skipped because the config doesn't use them. It never runs commands marked `tier: full`. Set the
device up with a few VLANs, a routing neighbor and an LLDP neighbor so the tables aren't empty.

## Where the images come from

| Platform | Image | Account | How to run it |
|---|---|---|---|
| Arista EOS | cEOS-lab, from [arista.com](https://www.arista.com/en/support/software-download) | free, no personal email domains | [bench/switch](../../bench/switch/README.md) |
| Check Point Gaia | R82 All-In-One for VMware, from [sk158292](https://support.checkpoint.com/results/sk/sk158292) | none, but you accept a download agreement; runs 15 days | [bench/checkpoint](../../bench/checkpoint/README.md) |
| Extreme EXOS | [Virtual_EXOS](https://github.com/extremenetworks/Virtual_EXOS), downloaded with a browser (curl gets a 403) | none | [bench/extreme](../../bench/extreme/README.md) |

## Recordings

`recordings/<platform>-<version>.json` holds the platform, image, version, date, limits and what the
device answered in each pass. Clocks, timers and counters are kept, so a replay still proves the
profile cleans them. Secret values are hidden before anything is written. Hostnames and addresses
are kept, so use a lab, and read the file before you commit it.

`py -m pytest evals/lab-check` replays every recording through the same check with no device. If a
profile gains or renames a command, its recordings don't hold that command and the replay fails. Run
the check on a device again and commit the new recording.
