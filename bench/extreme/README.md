# Extreme EXOS bench

One Extreme switch in VMware Workstation, to try the skills on a real EXOS command line without
touching a real network. It needs 512 MB of memory and no Extreme account.

## Get the image

Extreme publishes it at
[github.com/extremenetworks/Virtual_EXOS](https://github.com/extremenetworks/Virtual_EXOS), for
testing on VMware or VirtualBox. We used 33.6.1.14.

1. **Download with a browser, not curl.** Click **EXOS-VM_33.6.1.14.qcow2** in Extreme's README. On
   2026-12-22 the download server answered curl with 403 "Access Denied" while a click worked.
2. Check it. This has to print the MD5 Extreme lists next to the link
   (`01ea4bea3f321f91910565bb223a2540` for this version):
   `Get-FileHash -Algorithm MD5 EXOS-VM_33.6.1.14.qcow2`
3. Keep it outside the repo and never commit it.

**Terms** (Extreme's README, read 2026-12-22): use and redistribution are allowed, with or without
changes, as long as the copyright notice and conditions go along. It comes as is. Extreme's support
does not cover it, and not every feature works.

## Make the VM

A plain VM, not a container: the image boots by itself in VMware, has a serial console, and needs no
Linux host or nested virtualization. The qcow2 is an installed disk, so there is no installer to
click through. Extreme's ISO is the other way in. We did not test it.

1. Make a folder for the VM and copy [exos-bench.vmx](exos-bench.vmx) into it.
2. Convert the disk to `EXOS-Bench.vmdk` in that folder. VMware reads VMDK, not qcow2:
   `qemu-img convert -O vmdk -o adapter_type=ide EXOS-VM_33.6.1.14.qcow2 EXOS-Bench.vmdk`
   (We converted ours with a script of our own, so this exact line is untested.)
3. Start it without a window:
   `vmrun -T ws start "C:\path\to\exos-bench.vmx" nogui`
4. Open the console, the named pipe `\\.\pipe\exos-bench`, with PuTTY (connection type Serial, speed
   115200). The login prompt takes about a minute and a half. Log in as `admin` with no password, answer
   `q` to the first questions, then type in [exos-bench.txt](exos-bench.txt).

The management port is on VMware's host-only network (VMnet1). The setup uses 192.168.87.x: change it to
your VMnet1 network. Ports 1 and 2 are joined on a private segment, and so are ports 3 and 4. Nothing
reaches your home network.

| On the switch | |
|---|---|
| VLANs | 10 USERS, 20 VOICE, 30 SERVERS |
| Neighbors | OSPF, BGP and LLDP, each with the switch's own second virtual router |
| Also | a link aggregate, spanning tree, VRRP, and a secret in each place listed in [exos-bench.txt](exos-bench.txt), to prove they get hidden |

## The read-only account

EXOS has two account levels. `user` can't run `show configuration`, and `admin` can change
everything. For an account that reads the config and changes nothing, the switch has to ask a RADIUS
server about each command. [readonly_radius.py](readonly_radius.py) is a small one for this bench. It
says yes to `show` commands, to `disable clipaging` (paging, for that session only) and to logging out.
It answers one switch only.

Store the two passwords, then leave it running while you test:

```
py plugins/network-ops/skills/network-snapshot/scripts/snapshot.py --set-credential exos-bench-ro
py -m keyring set netops-bench exos-radius
py bench/extreme/readonly_radius.py --listen 192.168.87.1 --switch 192.168.87.94
```

The first is the password of `netops-ro`, the second the RADIUS shared secret. Windows has to let
Python receive traffic on that network. If it asks, that needs an administrator.

In the inventory:

```yaml
devices:
  - {name: exos-bench-01, host: 192.168.87.94, site: bench, device_type: extreme_exos, username: netops-ro, credential: exos-bench-ro}
```

## Run the lab check

```
py evals/lab-check/lab_check.py --inventory C:\bench\inventory.yaml --device exos-bench-01 --image "Extreme EXOS-VM (VMware Workstation)" --version 33.6.1.14 --expect LAB-CHECK --was PEER-SIDE --planted C:\bench\planted.txt --limits evals/lab-check/recordings/extreme_exos-33.6.1.14.json
```

The change it asks for: `configure ports 2 display-string LAB-CHECK`. Put `PEER-SIDE` back after.

## What a virtual switch can't prove

- `show stacking` is refused: "Method is not implemented on this platform". The `admin` account gets the
  same answer.
- Power supplies and temperatures are made-up numbers, the fan tray is empty, and ports have no optics.
- This setup has no MLAG peer, and its time server is an address that never answers. So `show mlag peer`
  and `show ntp sys-info` are proven only for "none" and "not in sync".
- VXLAN and VPLS can be configured but carry no traffic (Extreme's README).

## Stop and remove

`vmrun -T ws stop "C:\path\to\exos-bench.vmx" hard` stops it. Save the config first if you changed it. To
remove it all, delete the VM's folder and the two stored passwords:

```
py -m keyring del netops-skills exos-bench-ro
py -m keyring del netops-bench exos-radius
```
