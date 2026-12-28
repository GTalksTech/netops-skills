# Check Point gateway (Gaia)

Read this when a device's platform is `checkpoint_gaia`. It says where each use shows in the saved output and how to read
it. It holds no support facts: which release can do what comes from Check Point's pages, every time. The pages below were
read 2026-12-28 with a web tool. "Lab" means one gateway on R82.10, which was its own management server.

## Two sources

| File | Holds | Comes from |
|---|---|---|
| `show-configuration.txt` | The gateway's own system: SSH, SNMP, NTP, syslog, routing, interfaces. `set` and `add` lines | The gateway, over SSH |
| `management-server-vpn-communities.txt` | The VPN communities the gateway is in, its interfaces, whether HTTPS Inspection is on | The management server's web API, read-only |

- VPN and HTTPS Inspection settings are **not on the gateway**. With the second file not saved, `vpn`, `tls_inspection` and
  `control_connections` are `unconfirmed`. `settled_by`: "Run `/network-ops:network-setup` and add the Check Point management server,
  then take a new snapshot." Never put it in `commands`: no device has such a command.
- `show configuration` prints most defaults too (SSH methods, TLS versions, NTP on or off), but it is not proven that it prints
  every one. Quote the line that turns a use off where there is one, such as `set ntp active off`.

## VPN

- One block per VPN community: `vpn community "<name>"`, its peers, then one line per setting. A community with several peers is one VPN
  for each, named `<community> (<peer>)` in `vpns`. An `exception for "<peer>"` block replaces the community's settings for that peer.
- `ike-phase-1` lines answer `first_exchange`, `ike-phase-2` lines answer `data_tunnel`.
- Quote the line that names the method, word for word: `ike-phase-1 additional-key-exchange-1-methods ml-kem-768`.
- `not configured` when one of these is there. Quote it:

| Line | Why it has no ML-KEM |
|---|---|
| `encryption-method "ikev1 for ipv4 and ikev2 for ipv6 only"` | IKEv1 has none |
| `encryption-suite` with anything but `custom` | a ready-made suite has no additional key exchange |
| `ike-phase-1 use-multiple-key-exchanges false` (or `ike-phase-2`), or no such line | the setting is off. With no line, quote `encryption-suite` |
| `additional-key-exchange-1-methods kyber-768` | Kyber came before the standard and does not count |
| `ike-phase-2 ike-p2-use-pfs false` | the data tunnel makes no key exchange of its own |

- Check Point ships two ready-made objects. In the lab `Default Multiple Key Exchanges` held `kyber-768`, and
  `New Default Multiple Key Exchanges` held `ml-kem-1024`. Tell the engineer which one to pick.
- `use-standard-proposal true` is the default: the gateway also offers the older method, so the VPN can fall back
  ([Check Point, Quantum Safe Key Exchange](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm)).
  The script sees it. So does `encryption-method "prefer ikev2 but support ikev1"`.
- `changed-since-policy-install true` or `policy-installed false`: the management server holds something the gateway does not use
  yet. Answer `unconfirmed`, settled by "install the policy, then take a new snapshot".
- `remote access vpn community` is VPN for users. The script does not list it in `vpns`: add an entry with a name of your own. Its
  encryption settings are global properties that are not saved. When Check Point's pages say that remote access has no post-quantum
  method yet, answer `not configured` for both and quote the line that names the community. Otherwise `unconfirmed`.
- Post-quantum pre-shared key (RFC 8784), the stopgap: no saved line would show one. Look up whether Check Point has it for the running release,
  and never offer it from memory.
- GRE and other tunnels without IPsec are not read on a Check Point. Say so only when you see one in `show-configuration.txt` (`add gre`,
  *(unverified)*).

## SSH

- `set ssh server kex <method> on|off`, one line per method. Quote an `on` line as proof that SSH offers the older methods, and an
  `mlkem...` line when one is there.
- The Gaia guide lists every method the release supports. Open the page of the running release first ([R82.10](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_Gaia_AdminGuide/Content/Topics-GAG/Advanced-Gaia-Configuration-SSH-MAC-KEX.htm),
  [R82.20](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_Gaia_AdminGuide/Content/Topics-GAG/Advanced-Gaia-Configuration-SSH-MAC-KEX.htm);
  another release has its own number in the address). The list is complete, so no ML-KEM on it means `running` is `no`, not `nothing found`:
  quote "These are the supported SSH Key Exchange Algorithms:", with its colon. Look at the newest release's page and for announcements before you answer
  `first_release` and `planned`.
- `sntrup761x25519-sha512@openssh.com` was there and `off` in the lab. It resists quantum computers but is not the standardized ML-KEM, so it
  never makes this `configured`. When it is there, name it in `reasoning` and say why it does not count: the engineer sees it in the config.
  Never put it in `how`: that list does not hold it.

## The other uses

| Use | Where it shows in `show-configuration.txt` unless it says otherwise |
|---|---|
| Web admin | `set web daemon-enable on`, `set web ssl-port`, `set ssl tls TLSv1.3 on` or `off`. No line names the key exchange group: when the running release supports it, answer `unconfirmed`, settled by the browser check below |
| SNMPv3 | `set snmp agent on`, `set snmp agent-version`, `add snmp usm user`. `set snmp agent off` proves it is not in use |
| Routing authentication | `authtype` in the `set ospf`, `set bgp` and `set rip` lines. `set ospf instance default area backbone on` alone is a default and runs nothing |
| NTP authentication | `set ntp active on` or `off`, and the `add ntp server` lines |
| Log and login servers | `add syslog log-remote-address`, `add aaa radius-servers`, `add aaa tacacs-servers`. Logs that go to the management server use the control connection |
| TLS inspection (HTTPS Inspection) | `https-inspection true` or `false` in the management file. With no such line: `unconfirmed`, settled by the HTTPS Inspection page of the gateway object in SmartConsole. HTTPS Inspection got post-quantum support of its own ([sk182846](https://support.checkpoint.com/results/sk/sk182846)) |
| Control connections | `gateway "<name>"` in the management file: it is managed, over Check Point's SIC (TLS with certificates). One finding, named "Management (SIC)". No saved line names its key exchange |
| MACsec, Wi-Fi and wired logins | Look for `macsec`, `wireless` and `802.1x`. With none, `not in use` with `absent` |
| Certificates | Not in the saved output. `unconfirmed`, settled by the certificates of the gateway object in SmartConsole |

Browser check for `settled_by`: "Open the Gaia Portal in Chrome or Edge 131 or later, press F12, open the Security tab and reload the page. Under
Connection, `X25519MLKEM768` proves it. `X25519` alone means the older method."

## Live proof

`vpn tu tlist` does not show ML-KEM. The VPN log does, one entry for each key exchange. network-snapshot never runs it: it needs expert mode,
on the server that holds the logs (the management or log server, which can be the gateway itself). Give the engineer the `command` in the
device's `supply`, word for word.

- It only reads the log and prints the newest entry of each kind for each VPN. It holds no key. They save the output as `save_as`. The
  script refuses a file with any other line in it. One run covers every gateway that logs to that server: save the same output under
  each gateway's `save_as`.
- `Auth exchange: Peer Authenticated (Phase 1)` answers `first_exchange`. Not every session has that entry. Then `Initial exchange` does,
  once `Auth exchange: Completed successfully` follows it. The newest entry with `Child SA` answers `data_tunnel`.
- `AKE1: ML-KEM 768` is the proof. `AKE1: NONE ID`, or no `AKE` at all, means that the session used the older method alone.
- With `prefer ikev2 but support ikev1` in the community, no entry proves ML-KEM: the command does not show IKEv1 sessions. Set it to
  `ikev2 only` when both ends can.
- An entry older than 7 days, or from before the last change of the VPN's settings (`last-changed`), counts for nothing. Nor does ML-KEM in an
  entry while the saved config of either end has it off. A VPN that made no new session since then has to be reset first.

## Change plan

- The change is made on the management server, in SmartConsole or with `mgmt_cli`, and reaches the gateway when the policy is installed. A
  community's settings hold for **every peer in it**. Before the change, name the other peers. When one can't do ML-KEM, leave
  `use-standard-proposal` on, or give the pair an exception.
- Put the SmartConsole clicks in `do` and the same change as `mgmt_cli` commands in `commands`:

```
mgmt_cli add multiple-key-exchanges name "DH20-MLKEM768" key-exchange-methods "group-20" additional-key-exchange-1-methods "ml-kem-768"
mgmt_cli set vpn-community-meshed name "<COMMUNITY>" ike-phase-1.multiple-key-exchanges "DH20-MLKEM768" ike-phase-1.use-multiple-key-exchanges true ike-phase-2.multiple-key-exchanges "DH20-MLKEM768" ike-phase-2.use-multiple-key-exchanges true ignore-warnings true
```

- Keep both phases in one command, or a refusal in between leaves the community half changed. `ignore-warnings true` is needed when a peer is not a
  Check Point: without it the server refuses with "Ensure all interoperable devices support PQC" and changes nothing (lab). Say in `do` that
  this is the warning it skips, and that the far end's own check comes first.
- `mgmt_cli` asks for the login each time, and the server refuses more than a few logins in a minute (`err_too_many_requests`, lab). Say in `do` to
  wait a minute then.
- A star community uses `set vpn-community-star`. Then `mgmt_cli install-policy`, with the policy package's name. Run on its own, each
  `mgmt_cli` command logs in and publishes by itself *(unverified)*.
- The community needs IKEv2, the `custom` encryption suite and perfect forward secrecy (`ike-phase-2.ike-p2-use-pfs true`) first.
- The far end needs the same first group and the same ML-KEM size. A FortiGate with `set dhgrp 20` and `set addke1 ml-kem-768` in both phases
  worked with the object above in the lab.
- In the lab, phase 1 with AES-GCM failed on R82.10. Keep AES-256 with SHA-384 there.
- The older method stays on by default (`use-standard-proposal`). Turn it off in a later step, after the proof: `ike-phase-1.use-standard-proposal
  false`, and the same for phase 2.
- The large ML-KEM messages: `ikev2_fragmentation` is `not known` here. Check Point's page says the extra exchange uses its existing IKE fragmentation
  and names no setting. The pre-check is a ping bigger than one frame, in expert mode: `ping -c 3 -s 3000 <PEER-ADDRESS>`. No answer to it while a
  normal ping works means that something on the path drops fragments. **When a normal ping gets no answer either, the test says nothing**: the
  gateway may try to send it through the VPN (lab). Say that in `expect`, and that the post-check then shows it, with the rollback ready.
- A policy install keeps the old session. To make a new one, the engineer runs `vpn tu` on the gateway and deletes the tunnels to that peer
  *(unverified)*. Then run the proof command.
- Backup: a revision or a management export *(unverified)* before the change. Rollback: set `use-multiple-key-exchanges false` in both phases, publish and install the policy. Where
  `use-standard-proposal` is false, set it to `true` for both phases in the same command, or the server refuses (lab).
- For `not_back` or a proof that fails: when the log still shows the old proposal after the policy install said "succeeded", install the policy once more.
  In the lab the gateway kept the old settings once for about 3 minutes, until a second install.

## Finding Check Point's support pages

| Page | Read it for |
|---|---|
| Quantum Safe Key Exchange, in the Site to Site VPN guide of the running release (R82.10 above; change the release in the address, in both places) | VPN: first release, Jumbo Hotfix, limits, settings |
| [Quantum safe: current capabilities and the road ahead](https://blog.checkpoint.com/innovation/quantum-safe-cyber-security-current-capabilities-and-the-road-ahead/) | What is planned: remote access, pre-shared key, signatures |
| [sk182846](https://support.checkpoint.com/results/sk/sk182846) | HTTPS Inspection |
| The Gaia Administration Guide of the running release, "SSH server" | SSH methods |

- A release can get ML-KEM by a **Jumbo Hotfix take**. The running take is in `show-installer-cpinfo.txt` or
  `show-installer-packages-installed.txt` in the device's folder. When the page asks for a take and the device has a lower one or none,
  `running` is `no`. Give the first release that has it without a take as `first_release`, and say in `how` that the take on today's release does it too.
- Small office models (Quantum Spark, Gaia Embedded) have releases of their own, such as R82.00.x, and other pages.
- Releases are written with an R: `R82`, `R82.10`. R82.10 is newer than R82.

## Model and release

- Every appliance with `check_release` true needs a `model_releases` entry. Look in the release notes of the running release, under supported
  appliances. A virtual machine or open server has no such pair.
