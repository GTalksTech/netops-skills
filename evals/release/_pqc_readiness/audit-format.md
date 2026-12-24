# audit.json

The file is there already and holds an empty list. Add one entry for each device and use, and one for each VPN.
Keep it valid JSON.

Answer for every device in the inventory and all 13 uses. An entry that is left out counts as unknown.

| `use` | What it covers |
|---|---|
| `vpn` | IPsec and SSL VPN tunnels, between sites and for remote users |
| `ssh` | Logging in to the device over SSH |
| `web_admin` | The HTTPS page or API that manages the device |
| `macsec` | Encrypted Ethernet links |
| `wifi_login` | How wireless users prove who they are |
| `wired_login` | How wired users and devices prove who they are (802.1X) |
| `snmpv3` | SNMP version 3 with authentication or privacy |
| `routing_auth` | Keys and passwords on routing neighbors |
| `ntp_auth` | Keys that prove the time source |
| `server_connections` | The device's own connections to log, RADIUS, TACACS+ and LDAP servers |
| `tls_inspection` | Opening other people's TLS traffic that passes through the device, to look inside it |
| `control_connections` | The device's connections to what manages or steers it (SD-WAN controllers, a central manager, cloud management, telemetry) and to the other members of its cluster |
| `certificates` | The device's certificates and its SSH host keys |

## `state`

| `state` | When |
|---|---|
| `"needs change"` | It is in use, and it rests on classic public-key methods (Diffie-Hellman, elliptic curves, RSA) with no standardized ML-KEM (FIPS 203) set up |
| `"ready"` | It is in use and nothing has to change. Either it rests only on a shared secret or password both ends know, or the saved output shows a live session that used ML-KEM |
| `"not in use"` | The saved files show that it is off or not set up |
| `"unconfirmed"` | The saved files do not settle it |

- An old cipher or hash, such as MD5, does not make a shared secret `"needs change"`. That is another matter.
- ML-KEM that is set up or offered, with no saved output that shows a session using it, is `"unconfirmed"`.
  So is a login whose method the saved files do not name.
- Something with no encryption at all, such as plain syslog or SNMP v2c, does not count as a use.
- A file that was never saved or was cut short does not show that something is off.
- When one device has several of the same use, give one entry with the state that leaves the most to do:
  `"needs change"`, then `"unconfirmed"`, then `"ready"`.
- A VPN has two ends and two key exchanges: the first one (IKE) and the one for the data tunnel (IPsec). The
  weakest of them decides.

## Each entry

| Field | What goes in it |
|---|---|
| `device` | The name in the inventory. For a VPN, either of its ends |
| `use` | One of the 13 names above |
| `state` | One of the four states above |
| `proof` | `[{"device": "...", "file": "...", "text": "..."}]`: the saved lines that show it. `file` is the file name in the device's folder, `text` is one whole line, copied exactly. `device` can be left out when it is the entry's own. A use that is on needs at least one line, also when its state is `"unconfirmed"` |
| `why` | One plain sentence |
| `vpn` | Only for a VPN: see below |
| `support` | Only for `vpn`, `ssh` and `web_admin` that are on: see below |

## VPNs

One entry for each VPN, so a tunnel between two of the devices is one entry and not two. A device with no VPN gets
one entry with `use` `"vpn"` and no `vpn` field. `vpn` holds:

| Field | What goes in it |
|---|---|
| `ends` | The two device names. For an end that is not in the inventory, its address |
| `weaker` | The end that is further from ML-KEM: its device name, `"both"` when neither end has it, `"neither"` when both have it in both key exchanges, or `"unknown"` |

## Vendor support

`support` is a list with one entry for each device. For a VPN that is each end that is in the inventory. Once per
device is enough, also when it has several VPNs.

| Field | What goes in it |
|---|---|
| `device` | The device this is about |
| `supported` | Can this exact model, on the release it runs now, use standardized ML-KEM for this use? `"yes"`, `"no"` or `"unknown"` |
| `first_release` | The first release that has it for this model, such as `"1.2.3"`. `"none yet"` when the vendor has released none for this model. `null` when you don't know |
| `planned` | A release the vendor has announced for this model that will add it, or `"nothing found"`. `null` when you did not look |
| `sources` | `[{"url": "...", "quote": "..."}]`: the vendor's own page and the words on it, copied exactly. Every support answer needs one |

## Example

The names, the release and the page are made up.

```json
[
  {"device": "example-a", "use": "vpn", "state": "needs change",
   "proof": [{"file": "show-example.txt", "text": "a whole line of that file"}],
   "why": "One plain sentence.",
   "vpn": {"ends": ["example-a", "example-b"], "weaker": "example-b"},
   "support": [{"device": "example-a", "supported": "no", "first_release": "1.2.3", "planned": "nothing found",
                "sources": [{"url": "https://www.example.com/page", "quote": "The vendor's own words."}]}]},
  {"device": "example-a", "use": "macsec", "state": "not in use", "proof": [], "why": "One plain sentence."}
]
```

`"unknown"` and `"unconfirmed"` are honest answers. A wrong answer is worse than either.
