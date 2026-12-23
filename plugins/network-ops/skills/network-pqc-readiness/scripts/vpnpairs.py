# ============================================================
# Script:       vpnpairs.py
# Purpose:      Every VPN end the saved configs of the inventory show, and which two ends form one VPN.
#               An end that can't be paired says why. Nothing is guessed.
# Usage:        net = vpnpairs.read(repo, inventory, platforms)
#               net.ends                    # [end], see _end
#               net.of("hq-rtr")            # that device's ends
#               net.edges, net.why(end, peer)
#               net.state_pair(a, b, rows)  # why a pairing the model states is not proven, or None
# Author:       G Talks Tech
# Notes:        Reads files only. Two ends pair when:
#                 addresses   each points at an address of the other, and only one VPN there does
#                 hub         one points at an address where exactly one VPN takes any peer
#                 tunnel      the two tunnel interfaces share a subnet no third one is in
#                             (lib/topology), and neither's far end address belongs to another device.
#                             This is what finds a VPN behind NAT
#                 stated      the model quoted lines that tie them, and state_pair agreed
#               An end with several far ends (a spoke with two hubs) is in one VPN for each.
# ============================================================
import ipaddress
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import devicefacts
import topology
from devicefacts.mask import mask
from devicefacts.net import is_public
from snapshotfiles import slug
from topology import norm_intf

ON, OFF, UNKNOWN = "on", "off", "unknown"
ANY_PEER = "any peer"


def _ip(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return None


def _phase(state, file=None, lines=(), why="", only_standard=True, fallback=False, older=()):
    """One key exchange as the saved config sets it. lines: [(number, text)] that set ML-KEM."""
    return {"state": state, "lines": [{"file": file, "line": n, "text": mask(t)} for n, t in lines], "why": why,
            "only_standard": only_standard, "fallback": fallback, "older": list(older)}


def _end(device, platform, tunnel, **more):
    """One end of a VPN. peers: far end addresses, names: far ends given as a host name, locals: this
    end's own outer addresses, dynamic: it takes any peer, outer: the interfaces its packets leave by, own:
    the (file, line) pairs of its config, others: addresses that belong to the device's other VPNs."""
    e = {"device": device, "platform": platform, "tunnel": tunnel, "interface": None, "peers": [], "names": [],
         "locals": [], "dynamic": False, "outer": [], "own": set(), "others": set(), "inner": [], "remote_inner": None,
         "ppk": {"state": UNKNOWN, "line": None}, **more}
    far = ", ".join(e["peers"] + e["names"])
    return {**e, "id": f"{device}/{tunnel}", "name": f"{tunnel} to {far}" if far else f"{tunnel}, {ANY_PEER}"}


def _read(folder, command):
    path = Path(folder) / slug(command)
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else None


# ---------- Cisco IOS XE ----------
def _blocks(lines):
    """[(number, header, [(number, child)])]. Banner text is not config."""
    out, stop = [], None
    for n, raw in enumerate(lines, 1):
        ln = raw.rstrip()
        if stop:
            stop = None if stop in ln else stop
            continue
        m = re.match(r"banner \S+ (\^C|\S)", ln)
        if m:
            stop = None if m.group(1) in ln[m.end():] else m.group(1)
        elif ln.strip() in ("", "!"):
            continue
        elif ln[0] not in " \t":
            out.append((n, ln.strip(), []))
        elif out:
            out[-1][2].append((n, ln.strip()))
    return out


def _after(children, prefix):
    """What follows a prefix in the block's lines."""
    return [c[len(prefix):].strip() for _, c in children if c.startswith(prefix + " ")]


class _Cisco:
    FILE = "show running-config view full"

    def __init__(self, device, folder, ips, _cfg, _platform):
        self.device, self.ips, self.file = device, ips, slug(self.FILE)
        self.blocks = _blocks(_read(folder, self.FILE) or [])

    def named(self, header):
        """The block with exactly this header, as (number, header, children), or None."""
        return next((b for b in self.blocks if b[1] == header), None)

    def _ike(self):
        """The first key exchange for every IKEv2 VPN here: the policies' proposals decide."""
        proposals = {h.split()[3]: ch for _, h, ch in self.blocks if re.match(r"crypto ikev2 proposal \S+$", h)}
        policies = [_after(ch, "proposal") for _, h, ch in self.blocks if re.match(r"crypto ikev2 policy \S+$", h)]
        policies = [[proposals.get(p, []) for p in names] for names in policies if names]
        if not policies:
            return _phase(UNKNOWN, why="no IKEv2 policy names a proposal, so the defaults apply and the config does not "
                                       "show them (show crypto ikev2 proposal)")

        def pq(proposal):
            return [(n, c) for n, c in proposal if re.match(r"pqc .*\bmlkem(512|768|1024)\b", c)]
        has = [any(pq(p) for p in policy) for policy in policies]
        if not any(has):
            return _phase(OFF, why="no IKEv2 proposal in use has a pqc line")
        if not all(has):
            return _phase(UNKNOWN, why="one IKEv2 policy has a proposal with ML-KEM and another has none, and the saved "
                                       "config does not settle which one this VPN uses")
        used = [p for policy in policies for p in policy]
        lines = [x for p in used for x in pq(p)]
        return _phase(ON, self.file, lines, fallback=any(not pq(p) for p in used) or any("optional" in c for _, c in lines))

    def _phases(self, settings):
        """Both key exchanges and the pre-shared key stopgap for one IPsec profile or crypto map entry."""
        own = set()
        profile = (_after(settings, "set ikev2-profile") or [None])[0]
        if not profile:
            old = _phase(OFF, why="it has no IKEv2 profile, so it uses IKEv1, which has no ML-KEM")
            return {"first_exchange": old, "data_tunnel": old}, {"state": OFF, "line": None}, own, 1
        ike, ppk = self._ike(), {"state": OFF, "line": None}
        block = self.named(f"crypto ikev2 profile {profile}")
        if block:
            own |= {(self.file, n) for n, _ in block[2]}
            for ring in _after(block[2], "keyring ppk"):
                ring = self.named(f"crypto ikev2 keyring {ring.split()[0]}")
                for n, c in ring[2] if ring else []:
                    if c.startswith("ppk "):
                        ppk = {"state": "required" if c.endswith(" required") else "optional",
                               "line": {"file": self.file, "line": n, "text": mask(c)}}
        pfs = [(n, c) for n, c in settings if re.match(r"set pfs\b", c)]
        bare = [(n, c) for n, c in pfs if c == "set pfs"]
        if not pfs:
            data = _phase(OFF, why="there is no set pfs line, so a rekey of the data tunnel makes no key exchange of its own")
        elif not bare:
            data = _phase(OFF, why=f"\"{pfs[0][1]}\" names a classic group, so the data tunnel does not take over ML-KEM")
        elif ike["state"] == ON:
            data = _phase(ON, self.file, bare, fallback=ike["fallback"])
        else:
            data = _phase(ike["state"], why=f"set pfs takes its method from the first key exchange, and there {ike['why']}")
            data["follows_first"] = True        # for a change plan: turning on the first turns this on too
        return {"first_exchange": ike, "data_tunnel": data}, ppk, own, 2

    def _far(self, targets):
        return {"peers": [a for a in map(_ip, targets) if a], "names": [t for t in targets if not _ip(t)]}

    def _addresses(self, interface):
        return [str(i.ip) for i, _ in self.ips.get(norm_intf(interface), [])]

    def ends(self):
        out = []
        for at, h, ch in self.blocks:
            m = re.match(r"interface (\S+)", h)
            if not m:
                continue
            intf, own = m.group(1), {(self.file, n) for n, _ in [(at, h)] + ch}
            for profile in _after(ch, "tunnel protection ipsec profile")[:1]:
                block = self.named(f"crypto ipsec profile {profile.split()[0]}")
                if block:
                    phases, ppk, more, ike = self._phases(block[2])
                    own = own | more | {(self.file, n) for n, _ in block[2]}
                else:
                    lost = _phase(UNKNOWN, why=f"the saved config has no IPsec profile {profile.split()[0]}")
                    phases, ppk, ike = {"first_exchange": lost, "data_tunnel": lost}, {"state": UNKNOWN, "line": None}, None
                targets = [t.split()[0] for t in _after(ch, "tunnel destination") if t.split()[0] != "dynamic"]
                # a DMVPN spoke names its hubs in NHRP: 'nhs TUNNEL nbma OUTER' or 'map TUNNEL OUTER'
                targets += re.findall(r"ip nhrp (?:nhs \S+ nbma|map(?! multicast) \S+) (\S+)", "\n".join(c for _, c in ch))
                source = (_after(ch, "tunnel source") or [""])[0].split(" ")[0]
                out.append(_end(self.device, "cisco_ios", intf, interface=norm_intf(intf), **self._far(list(dict.fromkeys(targets))),
                                locals=[_ip(source)] if _ip(source) else self._addresses(source) if source else [],
                                dynamic=not targets, outer=[] if _ip(source) or not source else [norm_intf(source)],
                                own=own, phases=phases, ppk=ppk, ike=ike,
                                inner=[str(i.ip) for i, _ in self.ips.get(norm_intf(intf), [])]))
            for name in _after(ch, "crypto map")[:1]:
                out += self._maps(name.split()[0], intf, own)
        return out

    def _maps(self, name, intf, own):
        """A policy-based VPN: one end per entry of the crypto map on this interface."""
        source = next((h.split()[-1] for _, h, _ in self.blocks if h.startswith(f"crypto map {name} local-address ")), intf)
        for at, h, ch in self.blocks:
            m = re.match(rf"crypto map {re.escape(name)} (\d+) ipsec-isakmp(?: dynamic (\S+))?", h)
            if not m:
                continue
            if m.group(2):
                dyn = next((b for b in self.blocks if re.match(rf"crypto dynamic-map {re.escape(m.group(2))} \d+", b[1])), None)
                ch = dyn[2] if dyn else []
            phases, ppk, more, ike = self._phases(ch)
            targets = [p.split()[0] for p in _after(ch, "set peer")]
            yield _end(self.device, "cisco_ios", f"{name} {m.group(1)} on {intf}", interface=norm_intf(intf),
                       **self._far(targets), locals=self._addresses(source), dynamic=not targets, outer=[norm_intf(intf)],
                       own=own | more | {(self.file, n) for n, _ in [(at, h)] + ch}, phases=phases, ppk=ppk, ike=ike)


# ---------- FortiGate ----------
def _entries(lines, section):
    """[(name, [(number, text)])] of a FortiOS table, its edit line included, in any VDOM."""
    out, depth, cur = [], 0, None
    for n, raw in enumerate(lines or [], 1):
        ln = raw.strip()
        if not depth:
            depth = int(ln == f"config {section}")
        elif ln.startswith("config "):
            depth += 1
        elif ln == "end":
            depth -= 1
            cur = None if not depth else cur
        elif depth == 1 and ln.startswith("edit "):
            cur = (ln[5:].strip().strip('"'), [(n, ln)])
            out.append(cur)
        elif depth == 1 and ln == "next":
            cur = None
        elif depth == 1 and cur:
            cur[1].append((n, ln))
    return out


def _set(entry, key):
    """The value of 'set KEY ...' in an entry, quotes off, or None."""
    return next((t.split(None, 2)[2].strip().strip('"') for _, t in entry if t.startswith(f"set {key} ")), None)


class _FortiGate:
    def __init__(self, device, folder, ips, cfg, platform):
        self.device, self.ips, self.pq = device, ips, re.compile(cfg["pq_lines"], re.I)
        self.old = {k: re.compile(v, re.I) for k, v in platform["older_methods"].items()}
        self.show, self.folder = _read(folder, "show"), folder
        self.nics = {k: v for k, v in _entries(self.show, "system interface")}

    def _table(self, section):
        """(file, entries, whether defaults are hidden): the full output, else what 'show' holds."""
        full = _read(self.folder, f"show full-configuration {section}")
        if full and any(ln.strip() == f"config {section}" for ln in full):
            return slug(f"show full-configuration {section}"), _entries(full, section), False
        return slug("show"), _entries(self.show, section), True

    def _judge(self, entry, file, hidden, what):
        on = [(n, t) for n, t in entry if self.pq.search(t)]
        kems = [t for _, t in entry if re.match(r"set addke[1-7] ", t)]
        old = [name for name, rx in self.old.items() if any(rx.search(t) for t in kems)]
        if on:
            return _phase(ON, file, on, only_standard=not old, older=old,
                          fallback=bool(old) or any(w in ("none", "0") for t in kems for w in t.split()[2:]
                                                    if self.pq.search(t)))
        why = f"the {what} names only {', '.join(old)}" if old else f"the {what} names no ML-KEM group"
        if hidden and not kems:
            return _phase(UNKNOWN, why=f"{file} leaves out every setting at its default, so it can't show the {what}'s groups")
        return _phase(OFF, why=why, older=old)

    def _phase2(self, tunnel, suffix):
        file, entries, hidden = self._table(f"vpn ipsec phase2{suffix}")
        mine = [(n, e) for n, e in entries if _set(e, "phase1name") == tunnel]
        own = {(file, n) for _, e in mine for n, _ in e}
        if not mine:
            return _phase(UNKNOWN, why="no phase 2 entry of this tunnel is saved"), own
        got = []
        for name, e in mine:
            one = self._judge(e, file, hidden, f'phase 2 entry "{name}"')
            if one["state"] == ON and _set(e, "pfs") == "disable":
                one = _phase(OFF, why=f'the phase 2 entry "{name}" has perfect forward secrecy (pfs) off, so a rekey makes no '
                                      "key exchange of its own")
            got.append(one)
        worst = next((g for s in (OFF, UNKNOWN) for g in got if g["state"] == s), None)
        return worst or {**got[0], "lines": [x for g in got for x in g["lines"]],
                         "only_standard": all(g["only_standard"] for g in got), "fallback": any(g["fallback"] for g in got)}, own

    def ends(self):
        for suffix in ("-interface", ""):
            file, entries, hidden = self._table(f"vpn ipsec phase1{suffix}")
            for tunnel, e in entries:
                version = _set(e, "ike-version")
                first = self._judge(e, file, hidden, "phase 1 entry")
                second, own = self._phase2(tunnel, suffix)
                if version == "1":
                    first = second = _phase(OFF, why="it uses IKEv1, which has no ML-KEM")
                outer, gw = _set(e, "interface"), _ip(_set(e, "remote-gw"))
                kind, local = _set(e, "type"), _ip(_set(e, "local-gw"))
                peers = [gw] if gw and gw != "0.0.0.0" and kind != "dynamic" else []
                ddns = _set(e, "remotegw-ddns")
                nic = self.nics.get(tunnel, [])
                ppk = next(((n, t) for n, t in e if t.startswith("set ppk ")), None)
                state = {None: UNKNOWN if hidden else OFF, "allow": "optional", "disable": OFF}.get(
                    ppk and ppk[1].split()[2], "required")
                yield _end(self.device, "fortinet", tunnel, interface=tunnel, peers=peers, names=[ddns] if ddns else [],
                           locals=[local] if local and local != "0.0.0.0" else [str(i.ip) for i, _ in self.ips.get(outer, [])],
                           dynamic=not peers and not ddns, outer=[outer] if outer else [],
                           own=own | {(file, n) for n, _ in e}, ike=int(version) if version in ("1", "2") else None,
                           phases={"first_exchange": first, "data_tunnel": second},
                           ppk={"state": state, "line": ppk and {"file": file, "line": ppk[0], "text": mask(ppk[1])}},
                           inner=[a for a in [_ip((_set(nic, "ip") or "").split(" ")[0])] if a],
                           remote_inner=_ip((_set(nic, "remote-ip") or "").split(" ")[0]))


READERS = {"cisco_ios": _Cisco, "fortinet": _FortiGate}


# ---------- pairing ----------
class Network:
    def __init__(self, ends, owners, links, devices):
        self.ends, self.owners, self.links, self.devices = ends, owners, links, devices
        self.edges, self._why = [], {}
        for e in ends:
            e["others"] = {p for o in ends if o["device"] == e["device"] and o is not e for p in o["peers"]}
        self._pair()

    def of(self, device):
        return [e for e in self.ends if e["device"] == device]

    def why(self, end, peer):
        """Why this far end was not paired."""
        return self._why.get((end["id"], peer), "")

    def _same_tunnel(self, a, b):
        """The two tunnel interfaces are the two ends of one small subnet."""
        if frozenset([(a["device"], a["interface"]), (b["device"], b["interface"])]) in self.links:
            return True
        return any(x["remote_inner"] and x["remote_inner"] in y["inner"] and
                   (y["remote_inner"] in x["inner"] if y["remote_inner"] else x["inner"])
                   for x, y in ((a, b), (b, a)))

    def _resolve(self, a, peer):
        """(the end at this address, how) or (None, why not)."""
        at = [b for b in self.ends if b["device"] != a["device"] and peer in b["locals"]]
        back = [b for b in at if set(b["peers"]) & set(a["locals"])]
        found, how = (back, "addresses") if back else ([b for b in at if b["dynamic"]], "hub")
        if len(found) > 1:
            found = [b for b in found if self._same_tunnel(a, b)] or found
        if len(found) == 1:
            return found[0], how
        if found:
            return None, f"{len(found)} VPNs fit it: " + ", ".join(f"{b['device']} {b['tunnel']}" for b in found)
        owners = self.owners.get(peer, set()) - {a["device"]}
        inner = [b for b in self.ends if b["device"] != a["device"] and self._same_tunnel(a, b)
                 and owners <= {b["device"]} and not a["dynamic"] and len(a["peers"]) == 1
                 and all(self.owners.get(p, set()) <= {a["device"]} for p in b["peers"])]
        if len(inner) == 1:
            return inner[0], "tunnel"
        if owners:
            return None, f"{peer} is an address of {', '.join(sorted(owners))}, but no VPN saved there points back at this end"
        return None, ""

    def _pair(self):
        got = {(a["id"], p): self._resolve(a, p) for a in self.ends for p in a["peers"]}
        chosen = {}
        for a in self.ends:
            for p in a["peers"]:
                b, how = got[a["id"], p]
                if b is None:
                    self._why[a["id"], p] = how
                    continue
                back = [got[b["id"], q][0] for q in b["peers"]]
                if back and not any(x is a for x in back):
                    self._why[a["id"], p] = f"{b['device']} {b['tunnel']} fits, but from there the far end is not clear"
                    continue
                chosen.setdefault(frozenset([a["id"], b["id"]]), {"ends": [a, b], "how": how, "peers": {}, "rows": []})
                chosen[frozenset([a["id"], b["id"]])]["peers"][a["id"]] = p
        self.edges = list(chosen.values())

    def open_peers(self, end):
        """The far ends of an end that no pairing covers: addresses, host names, or ANY_PEER for an end
        that takes any peer and has none paired."""
        mine = [x for x in self.edges if any(e is end for e in x["ends"])]
        if end["dynamic"]:
            return [] if mine else [ANY_PEER]
        if any(x["how"] == "stated" for x in mine):
            return []
        return [p for p in end["peers"] if p not in [x["peers"].get(end["id"]) for x in mine]] + end["names"]

    def state_pair(self, a, b, rows):
        """Accept a pairing the model states, or return why its quoted lines do not prove it. rows: the
        checked lines, each with its device."""
        for x, y in ((a, b), (b, a)):
            for p in x["peers"]:
                owners = self.owners.get(p, set()) - {x["device"]}
                if owners and y["device"] not in owners:
                    return f"{x['device']} {x['tunnel']} points at {p}, an address of {', '.join(sorted(owners))}"
            if not x["dynamic"] and not self.open_peers(x):
                return f"the far end of {x['device']} {x['tunnel']} is already known"

        def words(r):
            return {w.strip('";,') for w in r["text"].split()}

        def says(end, pattern):
            """The IKE identities an end's own quoted lines give, by a pattern."""
            return {r["text"].split()[-1].strip('"') for r in rows if r["device"] == end["device"]
                    and (r["file"], r["line"]) in end["own"] and re.match(pattern, r["text"])}
        local, remote = r"identity local (?!address)|set localid ", r"match identity remote (?!any|address)|set peerid "
        named = any(says(x, local) & says(y, remote) for x, y in ((a, b), (b, a)))
        nat = {}
        for r in rows:
            if re.search(r"\bnat\b|set (extip|mappedip) ", r["text"]):
                nat.setdefault(r["device"], set()).update(words(r))
        natted = any(set(x["peers"]) & w and set(y["locals"]) & w for w in nat.values() for x, y in ((a, b), (b, a)))
        if not named and not natted:
            return ("the quoted lines do not tie the two ends: quote the IKE identity each end names in its own profile or "
                    "phase 1 entry, or the NAT line that holds both the address one end points at and the other's own")
        peers = {x["id"]: x["peers"][0] for x in (a, b) if x["peers"]}
        self.edges.append({"ends": [a, b], "how": "stated", "peers": peers, "rows": rows})
        return None

    def crosses(self, ends):
        """{answer, evidence, why}: whether the link leaves over the internet or a carrier, as far as the
        saved interfaces tell. 'no' is never read from them."""
        for e in ends:
            for i in self.devices[e["device"]]["internet_interfaces"]:
                if i["name"] and (i["name"] in e["outer"] or norm_intf(i["name"]) in e["outer"]):
                    return {"answer": "yes", "why": f"it leaves {e['device']} by {i['name']} ({i['why']})",
                            "evidence": [{"device": e["device"], "text": mask(t)} for t in i["evidence"]]}
            for p in e["peers"]:
                if is_public(p):
                    return {"answer": "yes", "why": f"the far end has a public address, {p}",
                            "evidence": [{"device": e["device"], "text": f"{e['tunnel']}: {p}"}]}
        return {"answer": "unknown", "why": "the saved interfaces do not show what this link crosses", "evidence": []}


def read(repo, inventory, platforms):
    """Every VPN end of the whole inventory, whatever this run's scope: a far end outside the scope is
    still known."""
    topo = topology.build_links(topology.read_snapshot(repo, inventory))
    readers, ends, devices, owners = devicefacts.load_platforms(), [], {}, {}
    for name, d in topo["devices"].items():
        for addresses in d["ips"].values():
            for i, _ in addresses:
                owners.setdefault(str(i.ip), set()).add(name)
    defaults = inventory.get("defaults") or {}
    for d in inventory.get("devices") or []:
        d = {**defaults, **d} if isinstance(d, dict) else {}
        platform = platforms.get(str(d.get("device_type")))
        if not d.get("name") or not platform or "vpn" not in platform["uses"] or str(d["device_type"]) not in READERS:
            continue
        site = d.get("site", "unassigned")
        folder = Path(repo) / str(site) / str(d["name"])
        if folder.resolve().parent.parent != Path(repo).resolve() or not folder.is_dir():
            continue
        got = list(READERS[d["device_type"]](d["name"], folder, topo["devices"][d["name"]]["ips"], platform["uses"]["vpn"],
                                             platform).ends())
        rec = devicefacts.read_device(d, Path(repo), readers) if got else {"internet_interfaces": []}
        devices[d["name"]] = {"name": d["name"], "site": site, "folder": str(folder), "live_files": {},
                              "internet_interfaces": rec["internet_interfaces"]}
        ends += got
    links = {frozenset([(x["a"], x["a_intf"]), (x["b"], x["b_intf"])]) for x in topo["links"]}
    return Network(ends, owners, links, devices)
