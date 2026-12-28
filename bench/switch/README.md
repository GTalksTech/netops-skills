# Switch Bench: Arista

Two Arista switches on your own Windows PC, up with one command and gone with another. Use them to
try the skills on a real EOS command line without touching a real network.

```
py bench/switch/bench.py up
py bench/switch/bench.py down
```

The lab is a text file, [arista.clab.yml](arista.clab.yml), plus one config per switch in
[configs/](configs). [containerlab](https://containerlab.dev) runs it, in a WSL distro of its own
called `netops-bench`. Your other WSL distros are never started, stopped or changed.

## What you need

- Windows 11 with WSL 2.4.4 or newer (`wsl --version`), on WSL's default (NAT) networking.
- About 7 GB of free memory when you start the lab, and about 5 GB of disk.
- Python 3.9 or newer, with the packages in
  `plugins/network-ops/skills/network-snapshot/requirements.txt`.
- The switch image, below. No admin rights.

## Setup, once

1. Get the image. Make an account at [arista.com](https://www.arista.com/en/support/software-download)
   (personal email domains such as gmail are refused) and download **cEOS64-lab-4.36.4M.tar.xz** and
   its `.sha512sum` file from the cEOS-lab folder. Arista's terms cover the image, so never commit it.
2. Check the download. This has to print the same value as the `.sha512sum` file:
   `Get-FileHash -Algorithm SHA512 cEOS64-lab-4.36.4M.tar.xz`
3. From the repo root:

   ```
   py bench/switch/bench.py setup --image C:\path\to\cEOS64-lab-4.36.4M.tar.xz
   ```

It installs Debian from Microsoft's WSL list under the name `netops-bench`, adds Docker from Debian
and containerlab from its GitHub release, and imports the image. Allow five to ten minutes. To use
another EOS version, change the `image:` line in `arista.clab.yml` first.

## Run a snapshot

`up` prints the line to run, with your own folder filled in:

```
py plugins/network-ops/skills/network-snapshot/scripts/snapshot.py --repo "C:\Users\you\netops-bench\arista"
```

Run from Windows on cEOS 4.36.4M, it finishes on both switches with no failures, in about 15 seconds.

Give the switches half a minute after `up` so OSPF and BGP have come up.

- **Inventory and snapshot repo:** `~/netops-bench/arista`, used by the bench only. `up` writes
  `inventory.yaml` there each time. `NETOPS_BENCH_HOME` moves `~/netops-bench` somewhere else. Your
  saved snapshot repo setting is not touched, because the run names its repo with `--repo`.
- **Accounts:** `up` makes new passwords every time and `down` deletes them. The skills log in as
  `bench-ro`, whose password is in the OS credential store where the skills already look. The
  `admin` password is kept apart, under the service name `netops-bench`.
- **`bench-ro` can only run `show`.** Its role is in the switch configs. EOS's built-in
  `network-operator` role is looser: at privilege 15 it also allowed `write memory`, `copy`,
  `delete` and `clear` in our test. At privilege 1 it could not run `show running-config`. The
  same role for a real switch is in network-setup's
  [accounts.md](../../plugins/network-ops/skills/network-setup/references/accounts.md).

Each `up` builds new switches, so serial numbers and MAC addresses differ from the last time. Compare
snapshots within one `up`.

## What is on the switches

| | |
|---|---|
| VLANs | 10 USERS, 20 VOICE, 30 SERVERS, on a trunk (Ethernet1 to Ethernet1) |
| Second trunk | Port-Channel1, LACP, one member (Ethernet3 to Ethernet3), so spanning tree blocks a port |
| Routed link | Ethernet2 to Ethernet2, 10.84.0.0/31 and 2001:db8:84::/64 |
| OSPF | one neighbor each, over the routed link |
| VRF | VOICE, with VLAN 20's interface in it |
| BGP | one iBGP neighbor each, AS 65084, one prefix announced; one more in VOICE |
| LLDP | neighbors on every link, and on management |

## Run the lab check

1. `py bench/switch/bench.py up`, then give it a minute.
2. Put the secrets in [lab-check-secrets.txt](lab-check-secrets.txt) on `bench-sw-01`, with made-up values,
   and keep those values in a file outside the repo, one per line. Add what the switch prints for each one
   (`show running-config`, as admin): EOS stores most of them scrambled. `admin`'s password:
   `py -m keyring get netops-bench admin`.
3. Run the check:

   ```
   py evals/lab-check/lab_check.py --inventory C:\Users\you\netops-bench\arista\inventory.yaml --device bench-sw-01 --image "Arista cEOS-lab (containerlab)" --version 4.36.4M --expect LAB-CHECK --was "Routed link to bench-sw-02" --planted C:\bench\planted.txt
   ```

The change it asks for, on `interface Ethernet2`: `description LAB-CHECK`. Put
`Routed link to bench-sw-02` back after.

**What cEOS can't prove:** it has no real fans, power supplies, temperature sensors or optics, so those
commands answer with nothing useful. This lab has no MLAG pair and no host on an access port, and its time
server never answers.

## How your PC reaches the switches

Each switch answers SSH at its own address on port 22. `up` adds two spare addresses to the network
Windows already shares with WSL, and Docker passes port 22 of each one to its switch. Windows is on
that network, so there is no route to add. The addresses can change when WSL restarts, so read them
from the inventory. This is the way we tested, from Windows, with no admin rights.

**Optional, not tested: a route to the switches' own network.** You only need it to reach other
ports, such as eAPI. After `up`, run this for the address of the distro (the `/20` one):

```
wsl -d netops-bench -u root ip -4 addr show eth0
wsl -d netops-bench -u root sysctl -w net.ipv4.ip_forward=1
```

Then, in a terminal opened as administrator, `route add 172.31.84.0 mask 255.255.255.0 <that address>`.
The switches are 172.31.84.11 and 172.31.84.12. The `sysctl` line lets Linux pass traffic between
networks for every WSL distro, until WSL stops. Undo both with `route delete 172.31.84.0` and the same
`sysctl` line ending in `=0`.

## Memory

Measured on a 32 GB desktop, cEOS 4.36.4M:

| | |
|---|---|
| Each switch | 1.4 GB |
| All of WSL while the lab starts, at its highest | 5.2 GB |
| All of WSL once it is up | 4.6 GB |
| After `down` | 0, about a minute later, if no other WSL distro is running |
| Time to start | 1 to 2 minutes |

`up` checks first, and refuses if less than 1.5 GB would be left for everything else. If you run
another lab on the same PC, it can stay up as long as that check passes: a 12-device Cisco lab in
VMware kept running next to this one. If the check fails, pause the other lab first.

## If something goes wrong

- **`setup` fails on a download:** run the same line again. It carries on from where it stopped.
- **`up` fails:** it removes what it started and prints the reason. Run it again.
- **The PC restarted while the lab was up:** run `up` or `down`. Both clear what was left.
- **Docker in another WSL distro:** all WSL distros share one network. The bench's Docker makes no
  firewall rules and no `docker0` bridge, so that it stays out of the way. Running both at once has
  not been tested.
- **Something else in WSL listens on port 22 on every address:** the switches can't use it. Stop it,
  or move it to another port.

## Remove it all

```
py bench/switch/bench.py down
wsl --unregister netops-bench
```

The second command deletes the distro, with Docker, containerlab and the image inside. Then delete
`~/netops-bench` if you don't want the snapshots.
