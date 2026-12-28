# Check Point bench

One Check Point R82 gateway with its management server in the same VM, plus a small neighbor, in VMware
Workstation. It is for trying the skills on a real Gaia command line, and a real Management API, without
touching a real network.

**It needs 8 GB of memory for Check Point and 512 MB for the neighbor.** On a 32 GB PC, close big programs
first: ours went under 1 GB free when video jobs started while the VM was running. It has 4 cores and a 100 GB disk
that used about 19 GB.

## Get the image

From Check Point's [sk158292](https://support.checkpoint.com/results/sk/sk158292), the R82 row "Management
and Gateway (All-In-One)" for VMware. You have to accept Check Point's download agreement. We used
`jaguar_opt_main-779-991002124_unsecured.ova`, 5.4 GB.

1. The download page calls it "Security Management". It does run as gateway and management in one: `config_system`
   takes both roles in this image ([sk179752](https://support.checkpoint.com/results/sk/sk179752)).
2. Check it against the SHA-256 on the download page. For this file:
   `e6f0d264e2c4e0095724646ae0e00efaa1bd30e51a92fafd8b63673f6ce24a2e`
3. Keep it outside the repo and never commit it.

## The trial

The full product works for **15 days from the first time wizard**, with no account and no license. Ours
started on 2026-12-23 and ends on 2027-01-07. `show license status` counts the days down.

After that, one of these:

- **Rebuild** from the image, and the 15 days start again. Going back to the `clean`
  snapshot is not a rebuild. We have not tested whether it restarts the trial.
- **A 30-day evaluation license** from [User Center](https://usercenter.checkpoint.com). Make it for the
  address 192.168.87.92, copy the `cplic put` line it gives you, and type it as `admin` in Gaia's normal shell.
  `cplic print` shows it. We have not tested this.

What still works after a trial ends is not written down yet, because ours had not ended.

## Make the VM

1. Make a folder for the VM and copy [checkpoint-bench.vmx](checkpoint-bench.vmx) into it.
2. Take the disk out of the OVA and convert it:
   ```
   tar -xf jaguar_opt_main-779-991002124_unsecured.ova "*.vmdk"
   vmware-vdiskmanager -r jaguar_opt_main-779-991002124_unsecured-disk1.vmdk -t 0 CheckPoint-Bench.vmdk
   ```
   VMware's `ovftool` stopped with "SHA digest does not match manifest". The disk's SHA-256 did match the
   manifest when we worked it out ourselves, so the image is fine.
3. Start it without a window: `vmrun -T ws start "C:\path\to\checkpoint-bench.vmx" nogui`
4. Open the console, the named pipe `\\.\pipe\checkpoint-bench`, with PuTTY (connection type Serial, speed 115200). The login
   prompt takes about 4 minutes the first time. Log in as `admin`, password `admin`.

The management port is on VMware's host-only network (VMnet1). The setup uses 192.168.87.x: change it to your
VMnet1 network. The other ports are on private segments. Nothing reaches your home network.

## Set it up

On the console, in Gaia's normal shell:

```
set user admin password
set expert-password
set interface eth2 ipv4-address 10.92.20.1 mask-length 24
set interface eth0 ipv4-address 192.168.87.92 mask-length 24
set management interface eth0
save config
```

(eth2 comes first because the image gave it an address on the same network.)

**First time wizard.** This starts the trial. It is one of three steps that need expert mode, and only for `admin` on
this VM: the skills never use it. Type `expert`, then:

1. `grub2-mkpasswd-pbkdf2` makes the maintenance password's hash.
2. Put [first-time.conf](first-time.conf) on the VM with your values: `cat > /home/admin/ftw.conf`, paste, Ctrl+D.
3. `config_system -f /home/admin/ftw.conf --dry-run` has to say the file is valid.
4. `config_system -f /home/admin/ftw.conf` takes about 9 minutes, then restarts the VM.
5. After the restart: `rm /home/admin/ftw.conf`. It holds a password.

The wizard turns off every port but one. On the console: `set interface eth0 state on`, and the same for eth1, eth3 and
eth4, then `save config`.

**Policy and API admin.** The starter policy blocks SSH and the API only answers the VM itself. On the console, in
expert mode:

```
fw unloadlocal
mgmt_cli -r true set api-settings accepted-api-calls-from "all ip addresses that can be used for gui clients" --domain "System Data"
api restart
```

Then type in [checkpoint-bench.txt](checkpoint-bench.txt), in the normal shell. Restart the VM for IPv6 and run
`fw unloadlocal` once more. Now on your PC:

```
py -m keyring set netops-bench checkpoint-mgmt-admin
py bench/checkpoint/setup_api.py
```

The first asks for the management password from `first-time.conf`. The second installs a policy that lets everything
through and makes the read-only API admin `netops-api-ro` ("Read Only All"). Its password goes to the OS credential
store: service `netops-skills`, user `checkpoint-api-ro`. In our test it could read objects and rules, and could not
add an object, change a rule, publish, install a policy, run a script or upload a file.

**The neighbor** is a second Extreme EXOS VM: get its disk as in [bench/extreme](../extreme/README.md), name it `Peer.vmdk`, and
use [checkpoint-bench-peer.vmx](checkpoint-bench-peer.vmx) and [peer.txt](peer.txt).

**Save a starting point.** Delete `/home/admin/.clish_history` in expert mode (it holds the passwords you typed), type `halt`, then
`vmrun -T ws snapshot "C:\path\to\checkpoint-bench.vmx" clean`.

| On the gateway | |
|---|---|
| Ports | 5, with VLANs 10 and 30 on eth1, a bond of eth3 and eth4, and a VPN tunnel interface |
| Neighbor | OSPF, BGP and LLDP with the EXOS VM |
| Also | static routes, VRRP, RIP, IPv6, and a secret in each form listed in [checkpoint-bench.txt](checkpoint-bench.txt), to prove they get hidden |

With VRRP on, Gaia's BGP only starts on a port that has a VRRP address. That is why eth1 has one.

## The read-only account

The setup makes the role `netops-ro` described in [accounts.md](../../plugins/network-ops/skills/network-setup/references/accounts.md). Gaia's own
`monitorRole` is not good enough: that page says why. Store the password, then use this inventory:

```
py plugins/network-ops/skills/network-snapshot/scripts/snapshot.py --set-credential checkpoint-bench-ro
```

```yaml
devices:
  - {name: cp-bench-01, host: 192.168.87.92, site: bench, device_type: checkpoint_gaia, username: netops-ro, credential: checkpoint-bench-ro}
```

## Run the lab check

```
py evals/lab-check/lab_check.py --inventory C:\bench\inventory.yaml --device cp-bench-01 --image "Check Point R82 VMware OVA, management and gateway in one (jaguar_opt_main-779-991002124)" --version R82 --expect LAB-CHECK --was SPARE --planted C:\bench\planted.txt --limits evals/lab-check/recordings/checkpoint_gaia-R82.json
```

The change it asks for: `set interface eth2 comments LAB-CHECK`. Put `SPARE` back after.

**In `--planted`, list what Gaia prints, not only what you typed.** It scrambles or hashes most secrets, so copy those
forms out of `show configuration` as well.

## What this VM can't prove

- `show syslog logs` fails for every account, `admin` too: R82 take 779 looks for a file with a `*` in its name.
- There is no cluster: every `show cluster` command says "HA module not started".
- There are no fans, power supplies, temperature sensors or optics, and the time server never answers.
- Update packages, a Jumbo Hotfix and an installed license were never seen. The VM has no internet access.

## Stop and remove

Type `halt` on the VM. Don't use `vmrun stop ... soft`: it hung here, and Gaia's kernel crashed once during it and left a
9 GB dump in `/var/log/crash` that filled the log disk. After that, no policy would install. Use `vmrun -T ws stop "C:\path\to\checkpoint-bench-peer.vmx" hard` for the
neighbor.

To remove it all, delete both VM folders and the stored passwords:

```
py -m keyring del netops-skills checkpoint-bench-ro
py -m keyring del netops-skills checkpoint-api-ro
py -m keyring del netops-bench checkpoint-mgmt-admin
```
