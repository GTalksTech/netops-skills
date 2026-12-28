# Read-only accounts, by vendor

Give the skills their own account, used by nothing else: a dedicated read-only automation
identity such as `svc-netops-ro`, never a person's account, a shared admin, or the device's
break-glass local account.

- **TACACS+, where you have it:** define the account on the TACACS+ server with command
  authorization that allows only `show`, `display` and `get` style commands, plus command
  accounting, so every command the skills run is logged centrally.
- **RADIUS otherwise:** return a read-only role for the account (Cisco privilege level, Juniper
  class, Arista role, Aruba read-only role). RADIUS can't authorize per command, so the role is the
  limit. Extreme EXOS is the exception: it can ask RADIUS about each command (below).
- **Local, with no AAA (home lab, small sites):** a local read-only user per device, as below.
  STIG-bound networks allow one local account (break-glass), so there the account has to come
  from AAA.

With TACACS+ or RADIUS the account lives on the server, so skip the recipe's local user and give
the account the recipe's level, role or command set there. On Cisco IOS the server only returns the
level (`priv-lvl`, or the RADIUS AV pair `shell:priv-lvl=5`): which commands that level may run is
still set on each device, so the recipe's `privilege exec` lines stay there
([Cisco 13860](https://www.cisco.com/c/en/us/support/docs/security-vpn/remote-authentication-dial-user-service-radius/13860-PRIV.html);
not tried in the lab). The alternative is command authorization on a TACACS+ server.

Keep its password in a vault ([Credentials](../../../README.md#credentials)) and rotate it on your usual schedule.

Lab examples. Use your own names and strong passwords, or your TACACS/RADIUS read-only role.

**Cisco IOS / IOS-XE** (lab-tested): a privilege 5 user that can still read the full config.

```
aaa new-model
aaa authentication login default local
aaa authorization exec default local
username netops-ro privilege 5 secret <password>
privilege exec level 5 show running-config view full
privilege exec level 5 show startup-config
privilege exec level 5 show spanning-tree inconsistentports
privilege exec level 5 show spanning-tree blockedports
privilege exec level 5 show logging
privilege exec level 5 show snmp user
```

For the full health check, a privilege 5 account also needs the health commands lowered to its
level (each `show ...` in the `health_commands` list of `skills/network-snapshot/platforms/cisco_ios.yaml`), or it gets
"% Invalid input" for them and the report lists them as not checked. The quickest way is
`privilege exec all level 5 show`, which lowers every `show` command.

Plain `show running-config` comes back empty at privilege 5, which is why the profile uses
`show running-config view full`. The other lines open up commands that privilege 5 can't
run by default (tested on IOS-XE 17.16; the `show snmp user` line on one router that has no SNMPv3
users, so its output was empty). Hardware commands (`show environment all`,
`show power inline`, `show platform resources`, transceivers, stacks, licenses) only answer on
physical devices. On virtual ones they're listed as unsupported, which is expected.

To prove that a VPN uses post-quantum encryption, network-pqc-readiness reads `show crypto ikev2 sa
detail` and `show crypto ipsec sa detail` from the snapshot. The account may need more rights for these
two. Which privilege level they need is not verified: the lab's privilege 5 account was refused the
same commands without `detail`. Without them the audit still finishes, and lists the VPN as not confirmed.

Before you add these lines to a device that already has `privilege` lines, save a copy of them
(`show running-config | include ^privilege`, as an admin). Taking one line back out is not a clean
undo. On IOS-XE 17.16, `no privilege exec level 5 show snmp user` left `show` at level 1, and
`privilege exec reset` for `show snmp user` and `show snmp` removed every other
`privilege exec ... show` line too. Expect to enter the original lines again, then compare with
your copy.

**Fortinet FortiGate** (lab-tested): a read-only admin profile plus an SSH admin that uses it. SSH
must be allowed on the management interface (`set allowaccess ping https ssh`). Custom profiles
start with every CLI permission off, so a read-only admin can log in but can't run `show` or
`get` until you turn on `cli-get` and `cli-show`. Leave `cli-config`, `cli-exec` and
`cli-diagnose` off. If the name is already taken by a REST API user, pick another name: FortiOS
won't let an admin and an API user share one.

```
config system accprofile
    edit "read-only"
        set cli-get enable
        set cli-show enable
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wanoptgrp read
        set wifi read
    next
end
config system admin
    edit "netops-ro"
        set accprofile "read-only"
        set vdom "root"
        set trusthost1 <your-mgmt-subnet> <mask>
        set password <password>
    next
end
```

The console must print output without paging. Most FortiGates already do; if yours pages (the
skill refuses it and says so), set it once from an admin session:

```
config system console
    set output standard
end
```

The skill never makes this change itself. The SSH library it uses (Netmiko) would quietly do it
on login and put it back on logout; the skill turns that off and refuses instead, because a
read-only tool should not write config. FortiGates with VDOMs on are refused for the same reason
(reading the setting needs `config global`); VDOM support isn't built yet.

**Extreme EXOS** (lab-tested): the built-in `user` level is not enough. It can't run
`show configuration`, so the config is reported as rejected and not saved. `admin` can change
everything. To read the config and change nothing, let the switch ask your RADIUS server about each
command:

1. On the RADIUS server, answer the login of `netops-ro` with `Service-Type = Administrative-User` and
   `Extreme-CLI-Authorization = Enabled` (vendor 1916, attribute 201). **Without the second one the account
   is a full admin.**
2. The switch then sends the first two words of every command in `Extreme-Shell-Command` (attribute
   202). Accept `show ...` and `disable clipaging` (paging, for that session only). Reject the rest.
3. On the switch, as an admin:

```
configure radius mgmt-access primary server <radius-server> 1812 client-ip <switch-address> vr VR-Mgmt
configure radius mgmt-access primary shared-secret <secret>
enable radius mgmt-access
```

Check it before you trust it: log in as `netops-ro` and try `create vlan TEST`. It has to be refused. This
was tested with the small server in `bench/extreme/` in the repo, not with FreeRADIUS or ISE.

EXOS signs its SSH host key with SHA-1 by default, and current versions of Paramiko, the SSH library under
Netmiko, refuse that ("no acceptable host key"). Fix it once on the switch, as an admin:

```
configure ssh2 key algorithm rsa-sha2-256
disable ssh2
enable ssh2
```

`disable ssh2` ends SSH access until the next line, so do this from the console.

**Arista EOS** (lab-tested on cEOS-lab 4.36.4M): make a show-only role. **None of the built-in roles is
read-only.** In our test:

- `network-operator` at privilege 15 could `write memory`, `copy`, `delete`, `clear` and stop a running
  agent, and could write files over SFTP. At privilege 1 it can't read the running config, and `enable`
  lifts it to 15 unless you set an enable password.
- `network-operator-hardened` could enter config mode, save the config and write files over SFTP.

As an admin:

```
role netops-ro
   10 deny command .*[|>].*
   20 permit mode exec command (show|terminal) .*
   30 permit mode exec command (enable|exit|logout|quit)
   40 deny command .*
!
username netops-ro privilege 15 role netops-ro secret <password>
aaa authorization exec default local
aaa authorization commands all default local
```

- **Without the last line the role does nothing, and the account is a full admin.**
- That line applies to every account. One with no role becomes a `network-operator` and can't configure
  the switch. Give your admins `role network-admin` first, and keep a console session open.
- Privilege 15 is what lets the account read the config. The role is what stops it from changing anything.
- With AAA on a server, TACACS+ can answer the command checks. With RADIUS, return the role name to the
  switch (`shell:roles=netops-ro`). Neither was tested here.

Check it before you trust it: log in as `netops-ro` and try `write memory` and `configure`. Both have to say
"Authorization denied". In our test the role also refused `copy`, `delete`, `clear`, `bash`, SCP, SFTP and
output sent to a file, over SSH, and `write memory`, `copy` and `configure` over eAPI. `reload` was not
proven: the virtual switch has none.

**Check Point Gaia** (lab-tested on R82 take 779): make a role. **The built-in `monitorRole` is not
enough: with it the saved config is not complete, and in our test it was not strictly read-only.** An account with
that role:

- got a `show configuration` with the LLDP and update settings missing. The only sign was "I/O error" text in
  the middle of the config
- could not read the cluster state or the installed packages

Run this in Gaia's normal shell as an admin, on each gateway:

```
add user netops-ro uid 0 homedir /home/netops-ro
set user netops-ro password
set user netops-ro shell /etc/cli.sh
add rba role netops-ro domain-type System readonly-features configuration,version,asset,interface,vpnt,route,lldp,vrrp,cluster_ha,arp,neighbor,ospf,bgp,sysenv,system,ntp,clock-date,syslog,installer,license,security-gateway,securexl
add rba user netops-ro roles netops-ro
add rba user netops-ro access-mechanisms CLI
save config
```

- **User ID 0 is needed.** With any other, Gaia can't open some of its own files, and the config comes back with
  lines missing. The skills reject a config with that error text instead of saving it. The role is what limits
  the account.
- Because the ID is 0, a hole in Gaia's shell would give away the whole gateway. Allow SSH to the gateway
  only from the machine that runs the skills.
- Gaia warns that `configuration` is as powerful as an admin role. That is because the config shows password hashes.
- **One gap is left:** the role can clear cluster counters, because Gaia files three reset commands under "show":
  `show cluster failover reset`, `show cluster statistics sync reset` and `... transport reset`. We saw the first one
  work. None of them is in any command list here.

Check it before you trust it: log in as `netops-ro` and try `set hostname x`, `lock database override` and
`expert`. Each has to say "Invalid command". In our test the role also refused `save config`, `reboot`,
`halt`, `backup`, `installer`, `fw`, `cpstop`, changing its own password, output sent to a file, SCP, SFTP
and SSH tunnels.

Keep the shell at `/etc/cli.sh`. With `/bin/bash` the account logs in to expert mode, which the
skills never use, and every command is reported as rejected. LLDP is off by default on Gaia, so
`show lldp peers` is empty until an admin turns it on.

**Check Point management server** (lab-tested on R82.10): a gateway's VPN settings are kept on its management
server, so the skills also read that server's web API. They log in with a read-only session and send only `show`
commands. In SmartConsole:

1. **Manage & Settings > Permissions & Administrators > Administrators**: add an administrator, such as `netops-api-ro`, with a password
   and the permission profile **Read Only All**, one of Check Point's own ([profiles](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SecurityManagement_AdminGuide/Content/Topics-SECMG/Assigning-Permission-Profiles-to-Administrators.htm)).
2. **Manage & Settings > Blades > Management API > Advanced Settings**: the API has to accept calls from the computer that runs the
   skills. Choose "All IP addresses that can be used for GUI clients" and add that computer under Trusted Clients.
3. Publish. If you changed step 2, run `api restart` on the server in expert mode, then `api status` ([Check Point's steps](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SecurityManagement_AdminGuide/Content/Topics-SECMG/Managing-Security-through-API.htm)).

**Untested vendors**, built-in read-only roles:
- Cisco NX-OS: role `network-operator`.
- Juniper Junos: login class `read-only`.
- HPE Aruba AOS-CX: group `operators`.
- Palo Alto PAN-OS: admin role "Superuser (read-only)".
- Huawei VRP: a level 1 (monitoring) user; `display` commands are available in user view.
- Dell OS10: role `netoperator`.
- HPE ArubaOS-Switch: the operator account.
- Nokia SR OS: a user profile that allows `show` only.
- Cisco ASA: a user at a privilege level that has the show commands in the profile (ASA command
  authorization).
