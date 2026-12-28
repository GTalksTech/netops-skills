# FortiGate (FortiOS)

Read this when a device's platform is `fortinet`. It says where each use shows in the saved output
and how to read it. It holds no support facts: which model and release can do what comes from
Fortinet's pages, every time. Fortinet's pages below were read 2026-12-23 with a web tool.

## Defaults are hidden

- `show.txt` prints only what differs from the default
  ([Fortinet, show and show full-configuration](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Explaining-the-difference-between-show-and-show/ta-p/333305)).
  A line that is missing there proves nothing: not that a use is off, and not that post-quantum is not
  configured. A default can be the post-quantum choice.
- The `show-full-configuration-...` files print the defaults too. A value read there is proof, and so
  is an empty section (only `config` and `end`).
- network-snapshot saves every section in `look_in` this way, with secret values hidden. A file with `"saved": false` means
  that the model or release does not have the section, that the account can't see it, or that an older network-snapshot
  took the snapshot. It never means that the use is off: a use you can't find in `show.txt` is then `unconfirmed`, and
  `settled_by` is that command.
- A use that several sections can hold (routing authentication, wired logins, log and login servers) is `not in use` only
  when every one of them is saved.
- A read-only account may not see every section. When a whole section you expect is missing, say so.

## What counts as post-quantum

Only the standardized ML-KEM groups. Quote the line that names one.

| Counts | Does not count |
|---|---|
| `ml-kem-512`, `ml-kem-768`, `ml-kem-1024`, printed as `35`, `36`, `37` on some releases | `kyber512` to `kyber1024`, printed as `1080` to `1082` |
| `mlkem768x25519-sha256` (SSH) | FrodoKEM (`1083` to `1085`), BIKE (`1089` to `1091`), HQC (`1092` to `1094`) |
| TLS groups with ML-KEM in the name, such as `X25519-MLKEM768` | a post-quantum pre-shared key (`ppk`) or quantum key distribution (`qkd`): see the stopgap under VPN |

Sources: Fortinet's CLI reference for
[8.0.0](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/305883427/config-vpn-ipsec-phase1-interface)
(names) and
[7.6.4](https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/305883427/config-vpn-ipsec-phase1-interface)
(numbers), and the [IANA registry](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml),
where 35 to 37 are ML-KEM and numbers from 1024 up are for private use.

## VPN

- One entry per tunnel, with the names in `vpns` (see the findings file's VPN section).
- IPsec: each `edit "<name>"` in the phase 1 files is a tunnel. `phase1-interface` holds route-based
  tunnels, `phase1` policy-based ones. The matching phase 2 entry names it in `set phase1name`.
- `set addke1` to `set addke7` hold the extra key exchanges. Those in phase 1 answer `first_exchange`,
  those in phase 2 answer `data_tunnel`. Phase 2 with `set pfs disable` is `not configured`.
- When phase 1 has ML-KEM at both ends and phase 2 does not, a recording stays protected: the phase 2 keys are made
  from phase 1. Say in `reasoning` that only the fresh exchange at each rekey is missing, not that the data is exposed.
- `set ike-version 1` can't carry these. Its shared key goes into the encryption keys, so a strong one holds against a quantum
  computer, but only when the encryption, PRF and authentication are quantum secure too
  ([RFC 8784, section 1](https://www.rfc-editor.org/rfc/rfc8784.html)). Say in `reasoning` whether phase 1 has main mode and
  AES-256 with SHA-256 or better: `set mode` *(unverified)* and `set proposal`, read in the full file. In aggressive mode the
  key can be guessed offline ([CERT/CC](https://kb.cert.org/vuls/id/857035)). IKEv1 is deprecated
  ([RFC 9395](https://www.rfc-editor.org/rfc/rfc9395.html)), but never write in `how` that IKEv2 alone is enough: it needs ML-KEM
  or a PPK with it.
- `set childless-ike` matters in two cases. The first data tunnel is made during the login (IKE_AUTH), which carries no
  key exchange of its own ([RFC 7296, 1.2](https://www.rfc-editor.org/rfc/rfc7296.html)). With `enable` it is not made
  there but afterwards, in an exchange that can carry ML-KEM
  ([RFC 9370, 2.2.5.1](https://www.rfc-editor.org/rfc/rfc9370.html), with RFC 6023):
  - Phase 1 has no ML-KEM and only phase 2 has it. Without `childless-ike` the first data tunnel "will offer no
    resistance against the quantum threats" until its first rekey. The same section also has the peers rekey IKE first.
    The better fix is ML-KEM in phase 1, and the report ranks this VPN as unprotected either way.
  - The engineer's policy asks for a separate ML-KEM exchange for every data tunnel, the first one included.
  - With ML-KEM in phase 1 it is not needed to protect a recording: the first data tunnel's keys come from SK_d, which that
    exchange has already updated (RFC 9370, 2.2.2). Don't call a VPN exposed because `childless-ike` is off.
  - *(Unverified)*: that FortiOS follows the RFC here. Fortinet's pages that were read do not explain the setting.
- Stopgap: Fortinet's name for a post-quantum pre-shared key is also PPK: `set ppk`, `set ppk-identity` and
  `set ppk-secret` in phase 1. `allow` lets a peer without it in, `require`
  does not (see Change plan). It came to FortiOS long before ML-KEM, so look up its own first release: search
  "post-quantum preshared key" with "RFC 8784".
- A tunnel that no firewall policy uses does not come up. The script finds those and says so in `check_first`. Don't repeat it in `how`.
- Agentless (SSL) VPN: `vpn ssl settings`. It is in use when `set status enable` and a
  `set source-interface` are there. `set status` is on by default, so read the full file. `set tls-groups`
  holds its key exchange groups. Some models lack this section. The script does not list it in `vpns`:
  add an entry with a name of your own, and quote `set tls-groups` for both key exchanges.
- An upgrade can take SSL VPN away: newer releases remove tunnel mode and do not convert its settings
  ([Fortinet](https://community.fortinet.com/fortigate-3/technical-tip-ssl-vpn-support-on-fortigate-models-189872)). The script
  reads whether it is in use and says so in `check_first`. Don't repeat it in `how`. Tunnel mode is `set tunnel-mode enable` in
  `vpn ssl web portal`. It is off by default, so `show.txt` can show that it is on, never that it is off.
- Not in use needs every one of these empty or off. Give an `absent` entry with the text `edit` for both
  phase 1 files, and the SSL VPN line that shows it is off.

## SSH

- `set ssh-kex-algo` in `show-full-configuration-system-ssh-config.txt` decides `post_quantum`. Older
  releases keep it in `system global`. Quote the whole line. On some releases the default list holds
  ML-KEM, so nothing about it shows in `show.txt`.
- SSH is on for each interface whose `set allowaccess` holds `ssh`. Quote that line. It is off only when
  no interface has it: `absent` with `ssh` in `show-full-configuration-system-interface.txt`.

## Web admin

- On for each interface whose `set allowaccess` holds `https`. The TLS versions are in `system global`
  (`set admin-https-ssl-versions`).
- FortiOS has no setting for the key exchange group of admin HTTPS, and a release that supports the
  post-quantum group uses it when the browser does too
  ([Fortinet](https://docs.fortinet.com/document/fortigate/7.6.0/new-features/980825/enhanced-https-management-security-with-post-quantum-tls-algorithms-7-6-5)).
  So `configured` is always rejected. When the running release supports it, answer `unconfirmed`, give
  the vendor's page in `reasoning`, and use this as `settled_by`, word for word: "Open the
  admin page in Chrome or Edge 131 or later, press F12, open the Security tab (it can be under the >> arrow) and reload the
  page. Under Connection, `X25519MLKEM768` proves it. `X25519` alone means the older method. A certificate
  warning on that page is a separate matter. This audit can't read it, so the report keeps saying unconfirmed." ([where to
  look](https://blog.cloudflare.com/post-quantum-visibility/),
  [browser versions](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)). When it does not support it, answer `not configured`, with a line of
  `show-full-configuration-system-global.txt` as proof. With only `show.txt` saved the script accepts `unconfirmed`
  alone: say in `reasoning` that the release is older than the first that supports it.

## The other uses

| Use | Where it shows |
|---|---|
| MACsec | `set wan-port-auth-macsec` in the FortiAP profiles (`wireless-controller wtp-profile`). Fortinet's reference shows no other MACsec setting on the FortiGate; the list was not read to its end |
| Wi-Fi logins | `set security` and `set auth` of each `wireless-controller vap` entry. A FortiGate can hold a network nobody uses, such as `default-mesh`. With no entry in `wireless-controller wtp-profile` no access point sends it out: answer `not in use`, with `absent` `edit` in that file |
| Wired logins | `set security-mode 802.1X` on an interface, or an entry in `switch-controller security-policy 802-1X`. The entry `802-1X-policy-default` is built in ([Fortinet](https://docs.fortinet.com/document/fortigate/6.2.0/cookbook/38580/port-based-802-1x-authentication)) and does nothing without a managed FortiSwitch. When it is the only entry and `get-switch-controller-managed-switch.txt` lists no switch, answer `not in use`, with `absent` `set security-mode 802.1X` in the interface file. No other command is needed |
| SNMPv3 | each `system snmp user` entry: `set security-level`, `set auth-proto`, `set priv-proto` |
| Routing authentication | `authentication`, `md5-keys` and `password` lines in the `router` sections |
| NTP authentication | `set authentication` and `set key-type` in `system ntp`; `get-system-ntp.txt` |
| Log and login servers | `set enc-algorithm` in `log syslogd setting` and `log fortianalyzer setting`; `set transport-protocol tls` in `user radius`; `set secure` in `user ldap`; `user tacacs+` |
| Certificates and host keys | `vpn certificate local` in `show.txt`; `set admin-server-cert` and `set ssh-hsk-algo` in the full files |

| TLS inspection | `set ssl-ssh-profile` of an enabled `firewall policy`: see below |
| Control connections | `system central-management`, `system csf` and `system ha`: see below |

- A WPA2 shared passphrase is `not needed`. Say in `reasoning` to keep it long and random, and never to go back from WPA3 to
  WPA2: WPA3 gives "increased protections from password guessing"
  ([Wi-Fi Alliance](https://www.wi-fi.org/discover-wi-fi/security)). A WPA3 passphrase (SAE) and Enhanced Open (OWE) have to
  change.
- `set pqc-policy` on a RADIUS or LDAP server only allows post-quantum and names no group, and its default
  is on. With `disable`, answer `not configured`. Everything else that uses TLS is `unconfirmed` when the
  running release supports post-quantum for it: no saved line names the group.
- `system ntp` with `set authentication disable` is proof that NTP authentication is not in use.

## TLS inspection

The device's `by_script` has what the script read: `state` (`on`, `off` or `unknown`), `why` and the `lines` that show it.
Your answer has to agree with it.

- It is in use when an enabled policy uses a profile that opens traffic, by `set ssl-ssh-profile` or by its `set profile-group`. In
  the profile, `set status deep-inspection` under `config https` and the other protocols opens it, and so does `set inspect-all
  deep-inspection` under `config ssl`
  ([Fortinet, CLI reference](https://docs.fortinet.com/document/fortigate/7.6.5/cli-reference/116695140/config-firewall-ssl-ssh-profile)).
- Every FortiGate has the built-in profiles `deep-inspection`, `certificate-inspection` and `no-inspection`
  *(unverified)*. The last two open nothing.
  A profile that no enabled policy uses is not in use, whatever it says.
- `on`: `found`, one finding for the whole device. Quote a line from `lines`. With an unsupported release: `not configured`.
- FortiOS has no setting for the key exchange here: a release that supports it offers it by itself. So `configured` is always rejected.
  When the running release supports it, answer `unconfirmed`, settled by `diagnose ips ssl status`, which the engineer runs: it counts
  sessions by group, such as `x25519mlkem768`
  ([Fortinet](https://docs.fortinet.com/document/fortigate/7.6.0/new-features/90507)). That page is about flow mode. Flow-based and
  proxy-based inspection got support in different releases
  ([Fortinet, hardening](https://community.fortinet.com/fortigate-3/hardening-the-fortigate-to-cnsa-1-0-and-2-0-for-the-post-quantum-cryptography-pqc-transition-231950)),
  so read `set inspection-mode` of the policy *(unverified)* first and quote a sentence about that mode.
- `off`: `not in use`. Quote a policy line, such as `set ssl-ssh-profile "certificate-inspection"`, or `absent` with `set
  ssl-ssh-profile` in the full policy file.
- `unknown`: `unconfirmed`, with the command that `why` names in `commands`.
- It counts as crossing the internet until you quote a line that shows it does not, such as the `set dstintf` of a policy that
  only leads to an inside network. With several such policies, every one of them has to stay inside.
- A virtual server that ends TLS itself (`set ssl-mode` in `firewall vip`, *(unverified)*) is not read by the script: when you see one in
  `show.txt`, mention it in `reasoning`.

## Control connections (SD-WAN, central management)

One finding per kind, each with a `name`. Log servers, FortiAnalyzer included, stay under "Connections to log and login servers".

| Where | On | `post_quantum` |
|---|---|---|
| `system central-management`: FortiManager | `set type fortimanager` | TLS ([Fortinet, hardening](https://community.fortinet.com/fortigate-3/hardening-the-fortigate-to-cnsa-1-0-and-2-0-for-the-post-quantum-cryptography-pqc-transition-231950)): has to change |
| The same: FortiGate Cloud | `set type fortiguard`: "Central management of this FortiGate using FortiCloud." The default is `none` ([Fortinet, CLI reference](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/67620)) | TLS *(unverified)*: has to change |
| `system csf`: the Security Fabric | `set status enable` | TLS *(unverified)*: has to change |
| `system ha`: the cluster | `set mode a-p` or `a-a` | see below |

- **High availability:** members recognize each other by `set password`, a key they share. With no `set encryption enable`, nothing
  is agreed by public keys: `not needed`, quoting `set mode` and `set password` (or `set authentication`). Say in `reasoning` that the heartbeat is not
  encrypted then. With `set encryption enable` it runs in an IPsec tunnel between the members
  ([Fortinet, HA heartbeat](https://docs.fortinet.com/document/fortigate/6.0.0/Handbook/644870/ha-heartbeat)). That page does not say how
  its keys are made, so answer `unconfirmed`, settled by Fortinet support, unless a Fortinet page you read says that they come from
  the password: then `not needed`, with the page in `reasoning`.
- No saved line names the key exchange of the TLS ones. When the running release supports post-quantum there, answer `unconfirmed`.
- `not in use` needs all three full files, with `set type none`, `set status disable` and `set mode standalone`. Quote those lines. `show.txt`
  can show that one is on, never that it is off.

## Live proof

The proof for a tunnel is `diagnose vpn ike gateway list`. network-snapshot never runs it, because the full
output prints session keys (`SK_ei`, `SK_er` and more)
([Fortinet](https://docs.fortinet.com/document/fortigate/8.0.0/new-features/316673)). The engineer can run
it filtered. Give them the `command` in the device's `supply`, word for word:

```
diagnose vpn ike gateway list | grep 'name:\|addr:\|status:\|PQC-KEM\|PPK:'
```

- The filter follows [Fortinet's grep article](https://community.fortinet.com/fortigate-3/technical-tip-the-usage-of-grep-filter-command-on-the-fortigate-cli-96797),
  and ran on one release, FortiOS 8.0.1, with no key in its output. Tell the engineer to look at the output before they
  save it: a line with `SK_` or `key` in it must not be there.
- They save the output as `save_as`, with or without the prompt line. The script refuses a file with any other line in
  it, reads nothing from it and says to delete it. Never ask for the unfiltered output. A tunnel name with a space or
  another special character is read only when the saved config has that tunnel: after adding one, take a new snapshot.
- `PQC-KEM (IKE): yes` answers `first_exchange`, `PQC-KEM (all IPsec): yes` answers `data_tunnel`. A yes
  names no group, so it counts only when the saved config names no older method for that tunnel.
- `PQC-KEM (IKE): yes` with `PQC-KEM (all IPsec): no` is partly protected, not a fallback. The first data tunnel's keys are
  made from the first key exchange (RFC 9370, 2.2.2), so only the fresh ML-KEM exchange at each rekey is missing. Answer
  `in use` for `first_exchange`, and `data_tunnel` from the config.
- `PQC-KEM (IKE): no` is unprotected, unless `PPK: yes` shows that the session uses a post-quantum pre-shared key. That key
  protects the data, not the first key exchange. `live_pre_shared_key` in `vpns` holds what the script read. `PPK: no` next
  to `PQC-KEM (IKE): yes` is fine: ML-KEM needs no such key.
- The report marks these lines as supplied by the engineer. Without the file the best answer is
  `configured`.

## Change plan

- ML-KEM goes in both phases: `set addke1` in phase 1 for the first key exchange, and in phase 2 for the data tunnel.
- Seen on FortiOS 8.0.1: for some seconds after a change and a clear, the gateway list can still show the old session, and
  pings can fail. The page adds the wait before each proof.
- After `diagnose vpn ike gateway clear`, `PQC-KEM (all IPsec)` says no until the data tunnel is made again with `diagnose vpn
  tunnel down` and `up`. A step that clears the VPN and then expects two yes lines needs both.
- After hours without traffic, the first pings through the tunnel can fail. Say in `today` to repeat the ping.
- ML-KEM needs IKEv2 fragmentation. It is on by default in each phase 1 entry, and `show` hides defaults, so only `set
  fragmentation disable` means off
  ([Fortinet, IKE fragmentation](https://community.fortinet.com/fortigate-3/technical-tip-ikev1-and-ikev2-fragmentation-101671)).
  Turn it on with `set fragmentation enable` in the same phase 1 entry. Both peers have to support it. Check it with
  `show full-configuration vpn ipsec phase1-interface | grep 'edit\|fragmentation'` *(unverified)*.
- Before an upgrade, `before_upgrade` says whether SSL VPN is in use. When it is, or when that is not known, the plan needs a
  `remote_users` pre-check (see the plan file's section). Read the release notes of the release in `upgrades`, under special
  notices, and never say from memory which release removed what. Newer releases call the web mode Agentless VPN.
- SSH: `set ssh-kex-algo` replaces the whole list *(unverified)*. Put the `mlkem` name first and keep every name that is there
  today.
- Stopgap: `set ppk require` demands the key. The proof is `PPK: yes` in the gateway list
  ([Fortinet, PPK configuration](https://community.fortinet.com/t5/FortiGate/Technical-Tip-VPN-IPsec-tunnel-with-PPK-configuration/ta-p/225370),
  read as a stored copy). The live proof command keeps that line, so give that command, with its filter, in the plan.

## Finding Fortinet's support pages

**Start here.** These pages cover the most in one read. Fortinet moves pages: when one is gone, search for its title.

| Page | Read it for |
|---|---|
| [Understand, assess, configure and verify PQC for FortiGates](https://community.fortinet.com/fortigate-3/understand-assess-configure-and-verify-post-quantum-cryptography-pqc-for-fortigates-231892) | VPN and pre-shared key (PPK): releases, settings, checks. Web admin in short |
| [Hardening the FortiGate for the PQC transition](https://community.fortinet.com/fortigate-3/hardening-the-fortigate-to-cnsa-1-0-and-2-0-for-the-post-quantum-cryptography-pqc-transition-231950) | Every other use in one list, with releases: SSH, web admin, certificates, RADIUS, SNMP, HA, logging |
| [Post-quantum for IPsec key exchange](https://docs.fortinet.com/document/fortigate/7.6.0/new-features/229631/enhancing-security-with-post-quantum-cryptography-for-ipsec-key-exchange-7-6-1) | The product documentation for VPN |

Then, for what they leave open:

- Search docs.fortinet.com for the release's "New Features" guide, release notes and CLI reference, with
  "post-quantum" and the use. VPN, SSH and web admin were added in different releases, so look up each.
- The CLI reference of the exact release shows whether the setting exists there. Fortinet may show a newer
  patch of the same version under an older address: check the release in the page's text.
- For what is planned, search community.fortinet.com and Fortinet's blog, newest first, then the newer releases' notes.

## Model and release, and virtual machines

- Every FortiGate with `check_release` true needs a `model_releases` entry. Each release's notes have an
  "Introduction and supported models" page, such as
  [8.0.1](https://docs.fortinet.com/document/fortigate/8.0.1/fortios-release-notes/760203/introduction-and-supported-models).
  It writes `FG-60F` for the model `FortiGate-60F`.
- When the running release's page lists the model, the pair is possible: give that release as
  `first_release` and quote both its "supports the following models" sentence and the table cell with the
  model. When it does not, look for the first release that does.
- A FortiGate VM is a product Fortinet lists on that page (`FG-VM64`, `FG-VM64-KVM`), so it is checked the
  same way and is not marked as a lab image. Say in `reasoning` that it is virtual.
- A VM on the permanent trial license supports
  [low encryption only](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/441460/permanent-trial-mode-for-fortigate-vm),
  except for admin access. The release can support ML-KEM and the VM still be unable to use it in a VPN.
  If the saved output does not show the license, say so.
