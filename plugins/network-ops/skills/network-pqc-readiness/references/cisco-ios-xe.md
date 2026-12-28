# Cisco IOS XE

Read this when a device's platform is `cisco_ios`. It says where each use shows in the saved
output and how to read it. It holds no support facts: which model and release can do what comes from
Cisco's pages, every time.

## How to read every use

- "Config" below is `show-running-config-view-full.txt`. Vendor pages were read on 2026-12-23 with a
  web tool, some as stored copies. A line marked *(unverified)* was not found on a Cisco page.
- For `not in use`, give `absent` with every search word listed for the use, or quote the line that turns
  it off. One word missing is not proof when the use has several forms.
- When the config is not saved, every use is `unconfirmed`, settled by `show running-config view full`.
- When a use needs output that is not saved, answer `unconfirmed` and put the exact show command from
  this file in `settled_by`.
- When one device has several of a use that differ, write one finding for each, with a `name`.
- A device with `controller_mode` in the first pass is run by SD-WAN controllers: see Control connections. A line missing
  from its config proves nothing for VPN, TLS inspection and Control connections.

## VPN

One entry per VPN end, with the names in `vpns` (see the findings file's VPN section). The script
finds `tunnel protection ipsec profile` under a tunnel interface and `crypto map` on an interface.

- It does not list `crypto gdoi` (GETVPN), `crypto ssl` or remote access profiles. Look for them yourself,
  and add an entry with a name of your own. Search words for `not in use`: `crypto map`, `crypto
  gdoi`, `crypto ssl`, `tunnel protection`. A GRE tunnel with no `tunnel protection` is not encrypted
  and is not a VPN.
- **First key exchange:** a `pqc` line in the IKEv2 proposal, such as `pqc mlkem768 mlkem1024 optional`,
  means `configured` ([Cisco, post-quantum IKEv2](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html)).
  `optional` allows a fallback: say so in `reasoning`. No `pqc` line means `not configured`, unless a Cisco page says
  that the running release has it on by default (next point). With no proposal in an IKEv2 policy the defaults apply,
  which the config does not show: `unconfirmed`, settled by `show crypto ikev2 proposal` *(unverified)*. IKEv1
  (`crypto isakmp`) is `not configured`.
- **On by default:** Cisco's guide for one router family says "The proposal enables pqc mlkem768 optional by default."
  ([Cisco, IR8100 guide](https://www.cisco.com/c/en/us/td/docs/IIOT/routers/IR8140/software/b_ir8100-config-guide/m-post-quantum-cryptography.html),
  read 2026-12-24 with a web tool). It is a note under the `pqc` command, so it may mean every proposal or only what that
  command does. The other page does not say it. So with no `pqc` line, look on the page for this family and the running
  release. When it says so, answer `unconfirmed` with that sentence in `on_by_default` (see the findings file) and
  `settled_by` `show crypto ikev2 proposal`. When no page says it for this release, the answer is `not configured`.
- **Several IKEv2 policies:** the script judges each VPN by the policy that fits its tunnel: `match fvrf` against the
  tunnel's `tunnel vrf` (or the VRF of the crypto map's interface), `match address local` against its source address.
  No `match fvrf` means the global VRF only, and no `match address local` means every address
  ([Cisco, IKEv2](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-cfg-ikev2-flex.html),
  read 2026-12-24 with a web tool). When none fits for certain, or two that differ both fit, it says so in `why` and the
  answer is `unconfirmed`. Then `show crypto ikev2 policy` *(unverified)* lists them, and live output shows what was used.
- **Data tunnel:** in the IPsec profile or crypto map, one of these lines. Quote it.
  - `set pfs` with no group takes ML-KEM over from the first key exchange. It rests on "Between two IOS-XE devices, the
    set pfs command automatically inherits ML-KEM settings from the IKEv2 SA." (the post-quantum IKEv2 page above). With
    another vendor at the far end the page says nothing: say so in `reasoning`.
  - `set pfs group19 pqc mlkem1024` names its own ML-KEM size: `configured` (the IR8100 guide above, and the table on
    the post-quantum IKEv2 page).
  - `set pfs group21` names a classic group only: `not configured`. The tables on both pages point that way, though some
    of their cells disagree on which pairs come up. No `set pfs` line is `not configured` too: a rekey then makes no key
    exchange of its own.
- **Live proof:** `show-crypto-ikev2-sa-detail.txt` and `show-crypto-ipsec-sa-detail.txt`, lines with
  `PQC Key Exchange: ML-KEM-768` (same page). network-snapshot keeps both as device state, out of git,
  with their own time. The IPsec line shows ML-KEM only after a rekey, so a new tunnel can't prove the
  data tunnel yet: `PFS (Y/N): N` proves nothing. Cisco's samples print SPIs, which are names, and
  no keys. In the lab, a privilege 5 account was refused the shorter crypto SA commands. If the files are
  missing, name the two commands in `commands`.
- **Stopgap:** Cisco's name for a post-quantum pre-shared key is PPK: `ppk manual id ... key ...` in a
  `crypto ikev2 keyring`, used by `keyring ppk` in the IKEv2 profile
  ([Cisco blog](https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9)).
  `required` at the end of the line refuses a peer without it. Look up its support on its own page: search
  "Configuring Quantum-Safe Encryption Using Postquantum Preshared Keys" with the feature history table and the
  list of supported platforms. It came to other releases and more models than ML-KEM, so a router that will wait
  for ML-KEM may be able to do this today, or after a small upgrade. IKEv2 only.
- **IKEv1:** its shared key goes into the encryption keys, so with a strong one it is "not vulnerable to quantum
  attacks" ([RFC 8784, section 1](https://www.rfc-editor.org/rfc/rfc8784.html)). That holds only when the
  encryption, PRF and authentication are quantum secure too: say in `reasoning` whether it uses main mode, AES-256 and SHA-256
  or better. In IKEv2 the shared key only proves who is there. So never write in `how` that a move to IKEv2 is enough: it needs ML-KEM or a PPK with it. The
  strength of a hidden key is not known: say so.

## SSH

- `show-ip-ssh.txt` is what the device offers now. `SSH Enabled` means the server is on. The
  `KEX Algorithms:` line decides `post_quantum`: a name that starts with `mlkem` means
  `configured`. Quote that whole line.
- Cisco's names are `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and
  `mlkem1024nistp384-sha384` ([Cisco, post-quantum SSH](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/pqc-for-ssh.html),
  read 2026-12-23 with a web tool). `Hostkey Algorithms` is about identity, not this use.
- The running config shows the list only when someone changed it: `ip ssh server algorithm kex ...`.
  No such line means the default list, not that SSH is off.
- SSH is not in use when every `line vty` block has a `transport input` that leaves ssh out, or
  `none`. Read each block. With no `transport input` line, answer `unconfirmed`.
- No saved output shows which key exchange a live session used, so the best answer here is
  `configured`.
- The device can also be an SSH client. Its list is `ip ssh client algorithm kex ...`. Mention it in
  `reasoning` when it differs.
- NETCONF (`netconf-yang`) also runs over SSH, on its own port. Answer it as a second finding with
  `name` "NETCONF". `show ip ssh` is not known to describe it, so without a Cisco page that says so
  it is `unconfirmed`.

## Web admin

- Config: `ip http secure-server` is the web interface over HTTPS. `restconf` is the API on the same
  service *(unverified)*. `no ip http secure-server` turns HTTPS off: quote it. `ip http server` alone is
  not encrypted, so it does not count; mention it in `reasoning`.
- Neither line in the config: `unconfirmed`, settled by `show ip http server secure status`
  ([Cisco, HTTPS](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/security/security-configuration-guide/secure-socket-layer-http.html)).
- `ip http secure-ciphersuite` names ciphers, not the key exchange. No saved line shows a
  post-quantum key exchange for HTTPS, so `not configured` rests on the vendor's page for this release:
  if the page says it is on by default, answer `configured`; if no page says, `support` is
  `nothing found`.
- Never use the SSH or VPN answer here. Look for a page about HTTPS or TLS on this family.

## MACsec

- Search words: `macsec`, `mka policy`, `sap pmk`. None in the config: `not in use`.
- Where the key comes from decides it, per interface
  ([Cisco, MACsec](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/26-x/configuration_guide/sec/b_26x_sec_9200_cg/macsec_encryption.html)):

| On the interface | The key | `post_quantum` |
|---|---|---|
| `mka pre-shared-key key-chain NAME`, with a `key chain NAME macsec` | typed in on both ends | `not needed` |
| `cts manual` with `sap pmk ...` | typed in on both ends | `not needed` |
| `macsec network-link` with `dot1x pae` and an EAP profile or `dot1x credentials`, and no pre-shared key | comes from the EAP-TLS login | `not configured`, or `configured` when a Cisco page shows how that TLS login uses ML-KEM and the config has it |
| `macsec` on a user port that runs 802.1X | comes from that user's login | `unconfirmed`: see Wired logins |

- An interface with both a pre-shared key and 802.1X: `unconfirmed`, settled by `show mka sessions` and
  `show macsec interface <interface>`.

## Wi-Fi logins

- Search words: `wlan`, `wireless`, `dot11`. None in the config: `not in use`. Only a wireless controller
  (Catalyst 9800, or a switch with one built in) has these lines.
- One finding per kind of login, `name` the WLAN. The `security wpa` lines under `wlan NAME` decide it
  ([Cisco, WPA3](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/17-16/config-guide/b_wl_17_16_cg/m_wpa3.html)):
  - `security wpa akm psk` with no `akm sae`: WPA2 with a shared passphrase, `not needed`.
  - `security wpa akm sae` or `akm owe`: both use a Diffie-Hellman style exchange, so they have to change:
    `not configured`.
  - `security wpa akm dot1x...`: an enterprise login. 802.1X is on by default, so a WLAN without the line
    `no security wpa akm dot1x` has it too. See Wired logins: the EAP method decides, so `unconfirmed`.
  - `no security wpa`: an open network with no encryption. It does not count.
- A controller also has one finding named "Access point tunnels". Their control channel always uses DTLS
  ([RFC 5415](https://www.rfc-editor.org/rfc/rfc5415.html)), so it is found and has to change. Quote the
  `wireless management interface` line *(unverified)*.

## Wired logins (802.1X)

- Search words: `dot1x`, `mab`, `access-session`, `authentication port-control`. None: `not in use`.
- MAB alone sends the MAC address as the identity and uses no key exchange of its own: `not needed`.
- A switch passes the login between the client and the RADIUS server
  ([Cisco, 802.1X](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/configuration_guide/sec/b_179_sec_9300_cg/configuring_ieee_802_1x_port_based_authentication.html)),
  so its config does not say which EAP method is used. Answer `unconfirmed`. `settled_by`: the EAP methods
  allowed in the RADIUS server's policy. No show command on the switch is known to settle it.
- When the engineer says the method: EAP-TLS, PEAP, EAP-TTLS and TEAP run inside TLS and have to change,
  on the clients and the login server. EAP-MD5 does not use a public key.
- The switch itself logs in to another switch when it has `dot1x pae supplicant` or `dot1x pae both`. Then
  its own `eap profile` names the method *(unverified)*: `method tls` has to change. Give that its own finding.

## SNMPv3

- A line `snmp-server group NAME v3 ...` means it is in use: `not needed`. Search words for `not in use`:
  `snmp-server group`, `snmp-server user`.
- Users never show in the running config
  ([Cisco, SNMP](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/management-configuration-guide/snmp-configuration.html)).
  The group line is enough for the answer. `show snmp user` lists each user's hash and cipher, for an old one
  (MD5, DES) worth a mention.

## Routing authentication

- Search words: `message-digest`, `authentication mode`, `authentication key-chain`, `ospf authentication`,
  `isis authentication`. Then read every `neighbor` line for `password` or `ao`, and every `area` line for
  `authentication`, and say in `reasoning` that you did: those words alone appear elsewhere too.
- All of these use a key both ends share
  ([Cisco, TCP-AO](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ip-routing/b-ip-routing/m-iri-tcp-ao.html)),
  so the answer is `not needed`. OSPFv3 with `authentication ipsec spi` has a typed-in key: also
  `not needed` *(unverified)*.
- Routing inside an IPsec tunnel is the VPN's business, not this use.

## NTP authentication

- `ntp authentication-key N md5|cmac-aes-128|hmac-sha1|hmac-sha2-256`
  ([Cisco, NTP](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/time-sync/ntp-configuration-guide/m-network-time-protocol.html))
  is a shared key: `not needed`. It is only in force with `ntp authenticate`; say so when that line is missing.
- Search word: `ntp authentication-key`. An `ntp server` line alone is not authenticated.

## Connections to log and login servers

One finding per kind of server that is in the config.

| Config | `post_quantum` |
|---|---|
| `logging host ... transport tls` ([Cisco](https://www.cisco.com/c/en/us/support/docs/routers/xe-sd-wan-routers/222665-sdwan-cisco-ios-xe-tls-syslog-configurat.html)) | has to change |
| `tls ...` or `dtls ...` under `radius server` ([Cisco, RadSec](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/configuration_guide/sec/b_1713_sec_9300_cg/configuring_radsec.html)) | has to change |
| `tls ...` under `tacacs server` ([Cisco](https://www.cisco.com/c/en/us/support/docs/security-vpn/terminal-access-controller-access-control-system-tacacs-/225097-configure-tacacs-over-tls-1-3-on-an.html)) | has to change |
| `ldap server` with `mode secure` *(unverified)* | has to change |
| `radius server` or `tacacs server` with only a `key` | `not needed`: a shared secret |
| `logging host` with no `transport tls` | not encrypted, does not count |

- "Has to change" means `not configured`, with `support` looked up for TLS on that connection.
- Search words for `not in use`: `radius server`, `radius-server`, `tacacs server`, `tacacs-server`,
  `ldap server`, `transport tls`.

## TLS inspection

A router opens TLS traffic only with the SSL/TLS proxy of its security features (UTD).

- Search words: `sslproxy`, `tls-decryption` *(both unverified)*. Neither in a complete config: `not in use`.
- One of them there: read the block. ` no enable` under `sslproxy` means it is off *(unverified)*: `unconfirmed`, settled by
  `show sslproxy status` ([Cisco, SSL/TLS proxy](https://www.cisco.com/c/en/us/td/docs/routers/sd-routing/1715x/sd-routing-cisco-ssl-proxy-1715x.pdf)).
  Otherwise it is `found` and `not configured`, with `support` looked up for the SSL/TLS proxy, not for HTTPS to the router.
- No saved line names its key exchange, so `configured` is always rejected.
- `utd` without a decryption policy looks at traffic without opening it *(unverified)* and does not count.

## Control connections (SD-WAN, central management)

One finding per kind that is in the config, each with a `name`. All of them agree keys with TLS or DTLS (for
SD-WAN and Meraki *(unverified)*), so none is `not needed`.

| Config | `name` |
|---|---|
| `tunnel mode sdwan` under a tunnel interface, `sdwan` or `vbond ...`, or `Router operating mode: Controller-Managed` in `show-version.txt` ([Cisco, controller mode](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/26x-later/onboarding/sdwan-onboarding-guide/device-install-upgrade-17-2-later/verifying-controller-autonomous-modes.html), [control connections](https://www.cisco.com/c/en/us/support/docs/routers/xe-sd-wan-routers/218137-configure-basic-parameters-to-form-contr.html)) | SD-WAN controllers and data tunnels |
| `protocol grpc-tls profile ...` under `telemetry` ([Cisco, telemetry](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/17-17/config-guide/b_wl_17_17_cg/streaming-telemetry-on-Cisco-Catalyst-9800-series-wireless-controller.html)), or `protocol tls-native`, which Catalyst Center sets up *(unverified)* | Telemetry |
| `gnxi secure-server` ([Cisco, gNMI](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/prog/configuration/26x/26x-programmability-cg/gnmi.html)), on older releases `gnmi-yang secure-server` *(unverified)* | gNMI |
| `crypto tls-tunnel ...` or `service meraki` *(unverified)* | Meraki cloud management |

- `protocol grpc-tcp` and `gnxi server` are not encrypted and do not count: mention them in `reasoning`. NETCONF belongs to SSH and
  RESTCONF to Web admin.
- Search words for `not in use`: `tunnel mode sdwan`, `vbond`, `grpc-tls`, `tls-native`, `gnxi secure-server`, `gnmi-yang
  secure-server`, `crypto tls-tunnel`, `service meraki`.
- **SD-WAN data tunnels belong here, not under VPN.** They use IPsec without IKE: each router makes its keys and the
  controllers pass them on over the control connections *(unverified)*. So there is no key exchange between two routers to
  judge, and what protects the control connections protects the tunnels' keys. Look up `support` for SD-WAN, and say which of the
  two a vendor sentence is about. A tunnel with `tunnel protection ipsec profile` on the same router is a VPN as usual.
- **Controller mode:** the controllers hand the router its config. Cisco's page above shows that `show sdwan running-config` leaves
  lines out that `show running-config` has. The other way round is likely too *(unverified)*. So Control connections is `found`, never `not in use`. VPN and TLS
  inspection are `found` when a line shows them. Otherwise they are `unconfirmed` with `show sdwan running-config` in `commands`:
  say in `reasoning` that the saved config can't show it. When `show-sdwan-running-config.txt` is saved, `not in use` can hold, and the
  script looks for your search words in both files.
- These routers count as crossing the internet until a line shows otherwise. Give `crosses` with the WAN interface's lines, such as
  `color mpls` or `color biz-internet` under `tunnel-interface`, or its description. A private MPLS line is a carrier: `yes`.
- No saved line names the key exchange, so `configured` is always rejected.

## Certificates and host keys

- The list is in `certificates` of the first pass, read from `crypto pki certificate chain` blocks and
  `show ip ssh`. One finding for the whole device is enough. Quote each `crypto pki certificate chain` line
  and each `IOS Keys in SECSH format` line. RSA and ECDSA both have to change.
- Look up `support` for ML-DSA certificates or host keys, apart from ML-KEM for SSH or VPN.
- A certificate with a `problem`: `show crypto pki certificates verbose` shows its type, size and dates. A
  host key with one: `show crypto key mypubkey rsa` shows the size of an RSA key, and `show crypto key mypubkey ec` the
  curve of an elliptic-curve one ([Cisco, IOS XE PKI](https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/220422-configure-ca-signed-certificates-with-io.html)).
- `crypto pki trustpoint` with no matching chain has no certificate yet.
- SSH on means a host key exists, even when the list is empty: then answer `unconfirmed`, settled by
  `show crypto key mypubkey rsa` and `show crypto key mypubkey ec`.
- `not in use` needs SSH and HTTPS off, and `absent` for `crypto pki certificate chain`.

## Finding Cisco's support pages

**Start here.** These pages cover the most in one read. Cisco moves pages: when one is gone, search for its title.

| Page | Read it for |
|---|---|
| [Understanding quantum risk and the role of PQC in the WAN](https://blogs.cisco.com/networking/understanding-quantum-risk-and-the-role-of-pqc-in-the-wan) | Router families, what each has and what is planned |
| [Post-quantum IKEv2](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html) | ML-KEM in a VPN: platforms, first release, commands |
| [Quantum-safe encryption using postquantum preshared keys](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-sec-cfg-quantum-encryption-ppk.html) | The stopgap: platforms, first release, commands |
| [Post-quantum SSH](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/pqc-for-ssh.html) | SSH on routers |

Then, for what they leave open:

- Search Cisco's site for the model's family name with "post-quantum" and the use, such as "SSH".
- Search again for each use: SSH, web admin and VPN each need their own page. A page about one is no
  answer for another. One sentence that names several uses (a roadmap line) may serve each it names.
- Look for: the feature's configuration guide for that family and its release notes.
- For what is planned, search blogs.cisco.com. Release notes and roadmap papers rarely name a later release. Search
  for "post-quantum" or "ML-KEM" with the family's name and "planned", not the model number. Open the newest posts
  first, and read their tables: one post often covers several families, each with its own release.
- www.cisco.com refuses scripts from some networks, so the script may mark a correct Cisco quote as not
  checked. Quote it exactly all the same: the engineer opens the link and compares. When
  blogs.cisco.com says the same thing, add it as a second source, because it is refused less often.
- Two families share model numbers and are different products: the
  [Cisco 8000 Series Secure Routers](https://www.cisco.com/c/en/us/products/collateral/networking/sdwan-routers/8000-series-secure-routers-faq.html)
  (which include C8200 and C8300) and the
  [Catalyst 8300 and 8200 Series Edge Platforms](https://www.cisco.com/c/en/us/products/collateral/routers/catalyst-8300-series-edge-platforms/cat-8300-8200-series-edge-plat-og.html).
  Match the whole product ID, and check which family the page means.

## Change plan

- `pqc ... optional` lets a peer without ML-KEM in; without `optional` the VPN fails until both ends have it
  ([Cisco, post-quantum IKEv2](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html)).
  The page does not say how to remove a `pqc` line.
- The data tunnel needs its own line where the saved one names a classic group: `set pfs`, or `set pfs group19 pqc mlkem1024`
  with the group and size that both ends have. Neither replaces the `pqc` line in the proposal. Give both ends at least one
  ML-KEM size in common.
- ML-KEM needs IKEv2 fragmentation, which is off when the saved config has no line for it. Turn it on at both ends with
  `crypto ikev2 fragmentation mtu 1400`, the size Cisco recommends (same page, and
  [the IR8100 guide](https://www.cisco.com/c/en/us/td/docs/IIOT/routers/IR8140/software/b_ir8100-config-guide/m-post-quantum-cryptography.html)).
  It is one setting for the whole router. `no crypto ikev2 fragmentation` takes it out *(unverified)*. Check it with
  `show running-config | include ikev2 fragmentation` *(unverified)*. Do not judge by the line `Fragmentation not configured.` in
  `show crypto ikev2 sa detail`: Cisco's own sample prints it beside a config that has the setting.
- SSH: `ip ssh server algorithm kex` replaces the whole list. With only `mlkem` names on it, a client without
  ML-KEM can't log in ([Cisco, post-quantum SSH](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/pqc-for-ssh.html)).
  The order on the line is the order of choice, so put the `mlkem` name first, then every name `show ip ssh`
  prints today.
- Stopgap: "`required` means the tunnel won't come up without PPK." The proof is a line `Quantum-safe Encryption using
  Manual PPK` in `show crypto ikev2 sa detail`
  ([Cisco blog](https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9)).
- Look up the hex key's rules before you name its format
  ([Cisco, PPK troubleshooting](https://www.cisco.com/c/en/us/support/docs/security-vpn/internet-security-association-key-management-protocol-isakmp/226283-troubleshoot-pqc-ppk-manual-key.html)).

## Virtual images

A virtual image (CML's IOL, Catalyst 8000V) has `virtual_image` set. Cisco's hardware lists do not
name a lab image, so judge its release, and say in `reasoning` that the model could not be matched.
