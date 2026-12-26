# Read-only accounts, by vendor

Give the skills their own account, used by nothing else: a dedicated read-only automation
identity such as `svc-netops-ro`, never a person's account, a shared admin, or the device's
break-glass local account.

- **TACACS+, where you have it:** define the account on the TACACS+ server with command
  authorization that allows only `show`, `display` and `get` style commands, plus command
  accounting, so every command the skills run is logged centrally.
- **RADIUS otherwise:** return a read-only role for the account (Cisco privilege level, Juniper
  class, Arista role, Aruba read-only role). RADIUS can't authorize per command, so the role is the
  limit.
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

**Untested vendors**, built-in read-only roles:
- Cisco NX-OS: role `network-operator`.
- Arista EOS: role `network-operator`.
- Juniper Junos: login class `read-only`.
- HPE Aruba AOS-CX: group `operators`.
- Palo Alto PAN-OS: admin role "Superuser (read-only)".
- Huawei VRP: a level 1 (monitoring) user; `display` commands are available in user view.
- Extreme EXOS: a user-level (non-admin) account.
- Dell OS10: role `netoperator`.
- HPE ArubaOS-Switch: the operator account.
- Nokia SR OS: a user profile that allows `show` only.
- Cisco ASA: a user at a privilege level that has the show commands in the profile (ASA command
  authorization).
