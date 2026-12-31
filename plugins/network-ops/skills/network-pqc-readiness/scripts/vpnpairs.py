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
#               net.plain is a Network of the GRE and IP-in-IP tunnels with no IPsec of their own, paired the same way. "GRE
#               doesn't provide any type of protection for the transmitted payload":
#               https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-18/configuration_guide/sec/b_1718_sec_9300_cg/configuring_gre_over_ipsec.html
#               FortiOS: https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/414405667/config-system-gre-tunnel
#               (both read 2026-12-26 with a web tool)
#               An end with several far ends (a spoke with two hubs) is in one VPN for each.
#               How IOS XE picks the IKEv2 policy of a tunnel (_fits): by the outside VRF and the own address. No match
#               fvrf means the global VRF, no match address local means every address, and of several addresses one is
#               enough. Policies that overlap are "a misconfiguration":
#               https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-cfg-ikev2-flex.html
#               tunnel vrf is that outside VRF: https://www.cisco.com/c/en/us/support/docs/security-vpn/
#               ipsec-architecture-implementation/214938-configuring-ikev2-vrf-aware-svti.html
#               (both read 2026-12-24 with a web tool).
# ============================================================
import ipaddress
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import devicefacts
import topology
import vpnpolicy
from devicefacts.mask import mask
from devicefacts.net import is_public
from snapshotfiles import CHECKPOINT_VPN, is_current, slug
from topology import norm_intf

ON, OFF, UNKNOWN = "on", "off", "unknown"
ANY_PEER = "any peer"
SIZES = {"35": "512", "36": "768", "37": "1024"}        # FortiOS prints the numbers IANA gave ML-KEM on some releases


def _ip(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return None


def _sizes(lines):
    """The ML-KEM sizes config lines name: {"768"}. A line that takes them over from elsewhere names none."""
    words = [w for _, t in lines for w in t.split()[2 if t.startswith("set ") else 1:]]
    named = [re.fullmatch(r"ml-?kem-?(512|768|1024)", w) for w in words]
    return {m.group(1) for m in named if m} | {SIZES[w] for w in words if w in SIZES}


def _phase(state, file=None, lines=(), why="", only_standard=True, fallback=False, older=(), default_shown_by=None, groups=(None,)):
    """One key exchange as the saved config sets it. lines: [(number, text)] that set ML-KEM. default_shown_by: the command
    that shows a default, where the config has no line and a release could turn ML-KEM on by itself. groups: the classical
    Diffie-Hellman groups it allows by their IKE number, None for one the saved lines do not show, none at all when it makes no
    exchange of its own (classic.py)."""
    return {"state": state, "lines": [{"file": file, "line": n, "text": mask(t)} for n, t in lines], "why": why,
            "sizes": sorted(_sizes(lines), key=int), "only_standard": only_standard, "fallback": fallback, "older": list(older),
            "default_shown_by": default_shown_by, "groups": list(groups)}


def _groups(values):
    """The group numbers in the values of settings such as "19 20" or "group-20". None for a setting that is not there."""
    return list(dict.fromkeys(int(n) if n else None for v in values for n in (re.findall(r"\d+", v or "") or [None])))


def _end(device, platform, tunnel, **more):
    """One end of a VPN. peers: far end addresses, names: far ends given as a host name, locals: this
    end's own outer addresses, dynamic: it takes any peer, outer: the interfaces its packets leave by, own:
    the (file, line) pairs of its config, others: addresses that belong to the device's other VPNs, no_policy: no firewall
    policy uses it (vpnpolicy.py), far_off: the key exchanges for which its far end's config has no ML-KEM, changed_at: when
    its settings were last changed, in the time of its log."""
    e = {"device": device, "platform": platform, "tunnel": tunnel, "interface": None, "peers": [], "names": [],
         "locals": [], "dynamic": False, "outer": [], "own": set(), "others": set(), "inner": [], "remote_inner": None,
         "ppk": {"state": UNKNOWN, "line": None}, "no_policy": False, "far_off": set(), "changed_at": None, **more}
    far = ", ".join(e["peers"] + e["names"])
    return {**e, "id": f"{device}/{tunnel}", "name": f"{tunnel} to {far}" if far else f"{tunnel}, {ANY_PEER}"}


def _read(folder, command):
    path = Path(folder) / slug(command)
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if is_current(path) else None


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


def _all(*answers):
    """Several conditions that all have to hold: True, False, or None when the saved lines do not settle one."""
    return False if False in answers else None if None in answers else True


def _fits(policy, vrf, address):
    """Whether an IKEv2 policy is for a tunnel with this outside VRF ("" = global) and own outer address: True, False, or
    None when that is not certain. vrf, address: None = not known."""
    vrfs = _after(policy, "match fvrf") or [""]
    own = [_ip(a) for a in _after(policy, "match address local")]
    new = any(re.match(r"match (?!fvrf |address local )", c) for _, c in policy)
    return _all(None if new else True, True if "any" in vrfs else None if vrf is None else vrf in vrfs,
                True if not own or address and address in own else None if address is None or None in own else False)


def _vrf(interface):
    """The VRF an interface is in, from its lines. "" = global."""
    return (_after(interface, "vrf forwarding") + _after(interface, "ip vrf forwarding") + [""])[0]


class _Cisco:
    FILE = "show running-config view full"
    DEFAULTS = "show crypto ikev2 proposal"

    def __init__(self, device, folder, ips, _cfg, _platform):
        self.device, self.ips, self.file = device, ips, slug(self.FILE)
        self.blocks = _blocks(_read(folder, self.FILE) or [])

    def named(self, header):
        """The block with exactly this header, as (number, header, children), or None."""
        return next((b for b in self.blocks if b[1] == header), None)

    def _interfaces(self):
        return [(norm_intf(h.split()[1]), ch) for _, h, ch in self.blocks if re.match(r"interface \S+", h)]

    def _outside(self, source, vrf, ipv6=False):
        """(outside VRF, own outer address) of a VPN end, by which the router picks its IKEv2 policy. None for one the
        saved lines do not settle. source: the address or interface its packets leave from. vrf: the VRF its lines name."""
        if _ip(source):
            nics = [ch for _, ch in self._interfaces() if any(a.split()[0] == source for a in _after(ch, "ip address"))]
            return vrf if not nics or vrf in map(_vrf, nics) else None, _ip(source)
        nic = next((ch for name, ch in self._interfaces() if name == norm_intf(source)), None)
        if nic is None:         # no source, or one that is not saved: in the global VRF when no VPN line names another
            named = any(re.match(r"(match fvrf|tunnel vrf) ", c) for _, _, ch in self.blocks for _, c in ch)
            return vrf or (None if named else ""), None
        first = [a.split()[0] for a in _after(nic, "ip address") if not a.endswith(" secondary")]
        return vrf if _vrf(nic) == vrf else None, _ip(first[0]) if first and not ipv6 else None

    def _ike(self, outside):
        """The first key exchange of a VPN: the proposals of the IKEv2 policy that fits it decide. outside: see _outside."""
        proposals = {h.split()[3]: ch for _, h, ch in self.blocks if re.match(r"crypto ikev2 proposal \S+$", h)}
        policies = [(ch, _after(ch, "proposal")) for _, h, ch in self.blocks if re.match(r"crypto ikev2 policy \S+$", h)]
        policies = [(_fits(ch, *outside), [proposals.get(p, []) for p in names]) for ch, names in policies if names]
        if not policies:
            return _phase(UNKNOWN, why="no IKEv2 policy names a proposal, so the defaults apply and the config does not "
                                       f"show them ({self.DEFAULTS})", default_shown_by=self.DEFAULTS)
        fits, policies = [f for f, _ in policies], [used for f, used in policies if f is not False]
        if not policies:
            return _phase(UNKNOWN, why="no IKEv2 policy matches this VPN's outside VRF and own address, so the config does not "
                                       "show which proposal it uses")
        if True not in fits:
            return _phase(UNKNOWN, why="the IKEv2 policies match by outside VRF or own address, and the saved config does not "
                                       "settle which one this VPN uses")

        used = [p for policy in policies for p in policy]
        groups = _groups(x for p in used for x in _after(p, "group") or [None])

        def pq(proposal):
            return [(n, c) for n, c in proposal if re.match(r"pqc .*\bmlkem(512|768|1024)\b", c)]
        has = [any(pq(p) for p in policy) for policy in policies]
        if not any(has):
            said = any(re.match(r"(no )?pqc\b", c) for policy in policies for p in policy for _, c in p)
            return _phase(OFF, why="no IKEv2 proposal in use has a pqc line", default_shown_by=None if said else self.DEFAULTS,
                          groups=groups)
        if not all(has):
            return _phase(UNKNOWN, why="one IKEv2 policy has a proposal with ML-KEM and another has none, and the saved "
                                       "config does not settle which one this VPN uses", groups=groups)
        lines = [x for p in used for x in pq(p)]
        return _phase(ON, self.file, lines, fallback=any(not pq(p) for p in used) or any("optional" in c for _, c in lines),
                      groups=groups)

    def _phases(self, settings, outside):
        """Both key exchanges and the pre-shared key stopgap for one IPsec profile or crypto map entry. outside: see _outside."""
        own = set()
        profile = (_after(settings, "set ikev2-profile") or [None])[0]
        if not profile:
            why = "it has no IKEv2 profile, so it uses IKEv1, which has no ML-KEM"
            first = [x for _, h, ch in self.blocks if re.match(r"crypto isakmp policy \d+$", h) for x in _after(ch, "group") or [None]]
            pfs = [c[len("set pfs"):] for _, c in settings if re.match(r"set pfs\b", c)]
            return {"first_exchange": _phase(OFF, why=why, groups=_groups(first or [None])),
                    "data_tunnel": _phase(OFF, why=why, groups=_groups(pfs))}, {"state": OFF, "line": None}, own, 1
        ike, ppk = self._ike(outside), {"state": OFF, "line": None}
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
        # https://www.cisco.com/c/en/us/td/docs/IIOT/routers/IR8140/software/b_ir8100-config-guide/m-post-quantum-cryptography.html
        named = [(n, c) for n, c in pfs if re.match(r"set pfs group\d+ pqc mlkem(512|768|1024)\b", c)]
        if not pfs:
            data = _phase(OFF, why="there is no set pfs line, so a rekey of the data tunnel makes no key exchange of its own")
        elif named:
            data = _phase(ON, self.file, named)
        elif not bare:
            data = _phase(OFF, why=f"\"{pfs[0][1]}\" names a classic group, so the data tunnel does not take over ML-KEM")
        elif ike["state"] == ON:
            data = _phase(ON, self.file, bare, fallback=ike["fallback"])
        else:
            data = _phase(ike["state"], why=f"set pfs takes its method from the first key exchange, and there {ike['why']}")
            data["follows_first"] = True        # for a change plan: turning on the first turns this on too
        data["groups"] = ike["groups"] if bare else _groups(re.match(r"set pfs (group\d+)?", c).group(1) for _, c in pfs)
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
            source = (_after(ch, "tunnel source") or [""])[0].split(" ")[0]
            outside = self._outside(source, (_after(ch, "tunnel vrf") or [""])[0],
                                    any(re.search(r"\b(ipv6|dual-overlay)\b", x) for x in _after(ch, "tunnel mode")))
            for profile in _after(ch, "tunnel protection ipsec profile")[:1]:
                block = self.named(f"crypto ipsec profile {profile.split()[0]}")
                if block:
                    phases, ppk, more, ike = self._phases(block[2], outside)
                    own = own | more | {(self.file, n) for n, _ in block[2]}
                else:
                    lost = _phase(UNKNOWN, why=f"the saved config has no IPsec profile {profile.split()[0]}")
                    phases, ppk, ike = {"first_exchange": lost, "data_tunnel": lost}, {"state": UNKNOWN, "line": None}, None
                targets = [t.split()[0] for t in _after(ch, "tunnel destination") if t.split()[0] != "dynamic"]
                # a DMVPN spoke names its hubs in NHRP: 'nhs TUNNEL nbma OUTER' or 'map TUNNEL OUTER'
                targets += re.findall(r"ip nhrp (?:nhs \S+ nbma|map(?! multicast) \S+) (\S+)", "\n".join(c for _, c in ch))
                out.append(_end(self.device, "cisco_ios", intf, interface=norm_intf(intf), **self._far(list(dict.fromkeys(targets))),
                                locals=[_ip(source)] if _ip(source) else self._addresses(source) if source else [],
                                dynamic=not targets, outer=[] if _ip(source) or not source else [norm_intf(source)],
                                own=own, phases=phases, ppk=ppk, ike=ike,
                                inner=[str(i.ip) for i, _ in self.ips.get(norm_intf(intf), [])]))
            for name in _after(ch, "crypto map")[:1]:
                out += self._maps(name.split()[0], intf, own, _vrf(ch), " redundancy " in name)
        return out

    def plain(self):
        """The tunnels with no IPsec on them. mapped: a crypto map is in use somewhere, which can encrypt a tunnel from outside."""
        mapped = any(c.startswith("crypto map ") for _, ch in self._interfaces() for _, c in ch)
        for at, h, ch in self.blocks:
            m, lines = re.match(r"interface (Tunnel\S+)", h), [c for _, c in ch]
            mode = (_after(ch, "tunnel mode") or ["gre"])[0]
            to = [t.split()[0] for t in _after(ch, "tunnel destination")]
            if not m or "shutdown" in lines or not re.match(r"(gre|ipip|ipv6ip)\b", mode) or not (to or "multipoint" in mode) \
                    or any(c.startswith(("tunnel protection ", "crypto map ")) for c in lines):
                continue
            to += re.findall(r"ip nhrp (?:nhs \S+ nbma|map(?! multicast) \S+) (\S+)", "\n".join(lines))
            source = (_after(ch, "tunnel source") or [""])[0].split(" ")[0]
            yield _end(self.device, "cisco_ios", m.group(1), interface=norm_intf(m.group(1)), **self._far(list(dict.fromkeys(to))),
                       locals=[_ip(source)] if _ip(source) else self._addresses(source) if source else [], dynamic=not to,
                       outer=[] if _ip(source) or not source else [norm_intf(source)], mapped=mapped,
                       inner=[str(i.ip) for i, _ in self.ips.get(norm_intf(m.group(1)), [])],
                       lines=[{"file": self.file, "line": n, "text": mask(t)} for n, t in [(at, h)] + ch
                              if re.match(r"interface |description |tunnel ", t)])

    def _maps(self, name, intf, own, vrf, shared):
        """A policy-based VPN: one end per entry of the crypto map on this interface. vrf: the interface's. shared: a pair of
        routers shares the address the VPN uses, which is not the interface's own."""
        source = next((h.split()[-1] for _, h, _ in self.blocks if h.startswith(f"crypto map {name} local-address ")), intf)
        vrf, address = self._outside(source, vrf)
        outside = vrf, None if shared else address
        for at, h, ch in self.blocks:
            m = re.match(rf"crypto map {re.escape(name)} (\d+) ipsec-isakmp(?: dynamic (\S+))?", h)
            if not m:
                continue
            if m.group(2):
                dyn = next((b for b in self.blocks if re.match(rf"crypto dynamic-map {re.escape(m.group(2))} \d+", b[1])), None)
                ch = dyn[2] if dyn else []
            phases, ppk, more, ike = self._phases(ch, outside)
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
        self.policies = vpnpolicy.Policies(self.show)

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
        groups = _groups(_set(e, "dhgrp") for _, e in mine if _set(e, "pfs") != "disable")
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
        return {**worst, "groups": groups} if worst else {**got[0], "groups": groups, "lines": [x for g in got for x in g["lines"]],
                         "only_standard": all(g["only_standard"] for g in got), "fallback": any(g["fallback"] for g in got)}, own

    def ends(self):
        for suffix in ("-interface", ""):
            file, entries, hidden = self._table(f"vpn ipsec phase1{suffix}")
            for tunnel, e in entries:
                version = _set(e, "ike-version")
                first = {**self._judge(e, file, hidden, "phase 1 entry"), "groups": _groups([_set(e, "dhgrp")])}
                second, own = self._phase2(tunnel, suffix)
                if version == "1":
                    first, second = (_phase(OFF, why="it uses IKEv1, which has no ML-KEM", groups=x["groups"]) for x in (first, second))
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
                           remote_inner=_ip((_set(nic, "remote-ip") or "").split(" ")[0]),
                           no_policy=self.policies.none_for(tunnel))

    def plain(self):
        """The GRE tunnels that do not leave by an IPsec tunnel of this FortiGate."""
        encrypted = {n for s in ("-interface", "") for n, _ in self._table(f"vpn ipsec phase1{s}")[1]}
        for name, e in _entries(self.show, "system gre-tunnel"):
            outer, far, own = _set(e, "interface"), _ip(_set(e, "remote-gw")), _ip(_set(e, "local-gw"))
            if outer in encrypted or not far or far == "0.0.0.0":
                continue
            nic = self.nics.get(name, [])
            yield _end(self.device, "fortinet", name, interface=name, peers=[far], outer=[outer] if outer else [], mapped=False,
                       locals=[own] if own and own != "0.0.0.0" else [str(i.ip) for i, _ in self.ips.get(outer, [])],
                       inner=[a for a in [_ip((_set(nic, "ip") or "").split(" ")[0])] if a],
                       remote_inner=_ip((_set(nic, "remote-ip") or "").split(" ")[0]),
                       lines=[{"file": slug("show"), "line": n, "text": mask(t)} for n, t in e])


# ---------- Check Point ----------
class _CheckPoint:
    """A Check Point gateway. Its VPNs are not on the gateway: network-snapshot reads them from the management server and saves
    them in the gateway's folder (CHECKPOINT_VPN), one block per VPN community, with one line per setting. A community with
    several peers is one VPN for each. What the settings mean:
    https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SitetoSiteVPN_AdminGuide/Content/Topics-VPNSG/Quantum-Safe-Key-Exchange.htm
    (read 2026-12-28 with a web tool): the additional key exchanges need IKEv2, the custom encryption suite and, for the data
    tunnel, perfect forward secrecy, and by default the gateway also offers a proposal without them."""
    IKEV1, FALLS_BACK = "ikev1 for ipv4 and ikev2 for ipv6 only", "prefer ikev2 but support ikev1"

    def __init__(self, device, folder, ips, cfg, platform):
        self.device, self.ips, self.pq = device, ips, re.compile(cfg["pq_lines"], re.I)
        self.old = {k: re.compile(v, re.I) for k, v in platform["older_methods"].items()}
        self.file, self.blocks = slug(CHECKPOINT_VPN), []
        for n, raw in enumerate(_read(folder, CHECKPOINT_VPN) or [], 1):
            if raw.strip() and not raw.startswith((" ", "#")):
                self.blocks.append([(n, raw.rstrip())])
            elif raw.strip() and self.blocks:
                self.blocks[-1].append((n, raw.rstrip()))
        self.gateway = next((b for b in self.blocks if b[0][1].startswith("gateway ")), [])

    @staticmethod
    def _value(lines, key):
        """The value of a setting in these lines, quotes off, or None."""
        return next((t.strip()[len(key) + 1:].strip('"') for _, t in lines if t.strip().startswith(key + " ")), None)

    def internet_interfaces(self):
        """The interfaces the management server's topology marks as leading to the internet."""
        return [{"name": m.group(1), "why": "the management server's topology says it leads to the internet", "evidence": [t.strip()]}
                for _, t in self.gateway if (m := re.match(r" interface (\S+) .*leads-to-internet true$", t))]

    def _settings(self, block, peer):
        """(the lines that set the encryption toward this peer, whether it has several exceptions that differ): the community's
        own lines, or its exception for the peer."""
        own, exceptions, at = [], {}, None
        for n, t in block[1:]:
            m = re.match(r' exception for "(.*)"$', t)
            at = m.group(1) if m else at if t.startswith("  ") else None
            if m:
                exceptions.setdefault(at, []).append([])
            elif at is not None:
                exceptions[at][-1].append((n, t))
            else:
                own.append((n, t))
        special = exceptions.get(peer) or next((v for k, v in exceptions.items() if k.lower() == "any"), None)
        if not special:
            return own, False
        return special[-1], len({tuple(t for _, t in x) for x in special}) > 1

    def _waits(self, block, differ):
        """(why the gateway may use other settings than the saved ones, or None; whether that is known to be so)."""
        changed, installed = self._value(block, "changed-since-policy-install"), self._value(self.gateway, "policy-installed")
        if changed == "true" or installed == "false":
            return ("the management server holds a change that is not installed on the gateway yet: install the policy, then take a "
                    "new snapshot"), True
        if self._value(self.gateway, "site-to-site-vpn") == "false":
            return "the IPsec VPN blade is off on this gateway, so its VPN communities do nothing", True
        if differ:
            return "the community has more than one exception for this far end, and they differ", True
        if changed != "false" or installed != "true":
            return ("the management server did not say whether these settings are installed on the gateway: install the policy, then "
                    "take a new snapshot"), False
        return None, False

    def _plan_needs(self, lines):
        """What a plan that turns ML-KEM on has to change besides the switch itself: [{say, pattern}], a pattern for a command."""
        def value(key):
            return self._value(lines, key)
        out = []
        if value("encryption-method") == self.IKEV1:
            out.append(("IKEv2 (encryption-method)", r'\bencryption-method "?(ikev2 only|prefer ikev2)'))
        if value("encryption-suite") != "custom":
            out.append(("the custom encryption suite (encryption-suite custom)", r'\bencryption-suite "?custom\b'))
        if value("ike-phase-2 ike-p2-use-pfs") != "true":
            out.append(("perfect forward secrecy (ike-phase-2.ike-p2-use-pfs true)", r'\bike-p2-use-pfs "?true\b'))
        without = [n for n in (1, 2) if not any(re.match(rf"\s*ike-phase-{n} additional-key-exchange-", t) and self.pq.search(t.strip())
                                               for _, t in lines)]
        if without:
            out.append(("an object whose additional key exchange is ML-KEM: the saved one has none",
                        r'\badditional-key-exchange-[1-7]-methods "?ml-kem-(512|768|1024)\b'))
            out += [(f"that object in phase {n} (ike-phase-{n}.multiple-key-exchanges)",
                     rf'\bike-phase-{n}\.multiple-key-exchanges |\bset multiple-key-exchanges ') for n in without]
        return [{"say": say, "pattern": rx} for say, rx in out]

    def _classical(self, lines, number, waits):
        """The Diffie-Hellman groups of one key exchange. A ready-made suite does not name its own."""
        if waits[0] or self._value(lines, "encryption-suite") != "custom":
            return [None]
        phase, pfs = f"ike-phase-{number}", self._value(lines, "ike-phase-2 ike-p2-use-pfs")
        if number == 2 and pfs != "true":
            return [] if pfs == "false" else [None]
        several = self._value(lines, f"{phase} use-multiple-key-exchanges") == "true"
        used = [f"{phase} key-exchange-methods"] if several else []
        if not several or self._value(lines, f"{phase} use-standard-proposal") != "false":
            used.append(f"{phase} " + ("diffie-hellman-group" if number == 1 else "ike-p2-pfs-dh-grp"))
        return _groups(self._value(lines, k) for k in used)

    def _phase(self, lines, number, waits):
        """One key exchange. waits: _waits()."""
        phase, version = f"ike-phase-{number}", self._value(lines, "encryption-method")
        mine = [(n, t.strip()) for n, t in lines if t.strip().startswith(phase + " ")]

        def value(key):
            return self._value(mine, f"{phase} {key}")
        kems = [(n, t) for n, t in mine if re.search(r" additional-key-exchange-[1-7]-methods ", t)]
        on = [(n, t) for n, t in kems if self.pq.search(t)]
        old = [name for name, rx in self.old.items() if any(rx.search(t) for _, t in kems)]
        suite, multiple = self._value(lines, "encryption-suite"), value("use-multiple-key-exchanges")
        if not version or not suite:
            return _phase(UNKNOWN, why="the management server's answer does not hold this community's encryption settings")
        if version == self.IKEV1:
            return _phase(OFF, why="it uses IKEv1, which has no ML-KEM")
        if waits[1]:
            return _phase(UNKNOWN, why=waits[0])
        if suite != "custom":
            return _phase(OFF, why=f"the community uses the ready-made encryption suite {suite}, which has no additional key exchange")
        if multiple != "true":
            return _phase(OFF, why=f"{phase} does not use multiple key exchanges, the setting that adds ML-KEM")
        if number == 2 and value("ike-p2-use-pfs") != "true":
            state = OFF if value("ike-p2-use-pfs") == "false" else UNKNOWN
            return _phase(state, why="perfect forward secrecy is off for the data tunnel, so a rekey makes no key exchange of its own"
                          if state == OFF else "the saved settings do not show whether the data tunnel uses perfect forward secrecy")
        if not kems:
            return _phase(UNKNOWN, why=f"the saved settings name {value('multiple-key-exchanges')} for {phase} and not the methods in it")
        if not on:
            return _phase(OFF, why=f"{phase} names only {', '.join(old) or 'methods that are not ML-KEM'}", older=old)

        def pure(text):
            return all(re.fullmatch(r"ml-kem-(512|768|1024)", w) for w in text.split()[2:])
        if waits[0]:
            return _phase(UNKNOWN, why=waits[0])
        weaker = not any(pure(t) for _, t in on)
        return _phase(ON, self.file, on, only_standard=not weaker, older=old if weaker else (),
                      fallback=weaker or value("use-standard-proposal") != "false" or version == self.FALLS_BACK)

    def ends(self):
        own = [str(i.ip) for pairs in self.ips.values() for i, _ in pairs]
        main, kind = _ip(self._value(self.gateway[1:], "ipv4-address")), self._value(self.gateway, "type") or ""
        cluster = self.gateway[0][1] if "cluster" in kind.lower() else None
        internet = [i["name"] for i in self.internet_interfaces()]
        for b in self.blocks:
            m = re.match(r'vpn community "(.*)"$', b[0][1])
            if not m:
                continue
            peers = [(n, x.group(1), _ip(x.group(2))) for n, t in b
                     if (x := re.match(r' peer "(.*?)" type \S+(?: ipv4-address (\S+))?$', t))]
            unknown = sum(not address for _, _, address in peers)       # peers whose log entries can't be told apart
            for at, name, address in peers:
                lines, differ = self._settings(b, name)
                waits, version = self._waits(b, differ), self._value(lines, "encryption-method")
                phases = {p: {**self._phase(lines, n, waits), "groups": self._classical(lines, n, waits)}
                          for p, n in (("first_exchange", 1), ("data_tunnel", 2))}
                near = [n for n, pairs in self.ips.items() if address and any(ipaddress.ip_address(address) in i.network for i, _ in pairs)]
                yield _end(self.device, "checkpoint_gaia", m.group(1) if len(peers) == 1 else f"{m.group(1)} ({name})",
                           community=m.group(1) if address or unknown == 1 else None, ikev1_too=version == self.FALLS_BACK,
                           plan_needs=self._plan_needs(lines), changed_at=self._value(b, "last-changed"), cluster=cluster, peers=[address] if address else [], names=[] if address else [name],
                           locals=list(dict.fromkeys(([main] if main else []) + own)), outer=near or internet,
                           own={(self.file, n) for n, t in b if n == at or not t.startswith(" peer ")}, phases=phases,
                           ike=1 if version == self.IKEV1 else 2)

    def plain(self):
        """GRE and unnumbered tunnels outside IPsec are not read on a Check Point."""
        return []


READERS = {"cisco_ios": _Cisco, "fortinet": _FortiGate, "checkpoint_gaia": _CheckPoint}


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

    @staticmethod
    def _one_cluster(a, b):
        """The two are the same VPN on two members of one Check Point cluster: each member pairs with the far end."""
        return bool(a.get("cluster")) and (a["cluster"], a["tunnel"]) == (b.get("cluster"), b["tunnel"])

    def _resolve(self, a, peer):
        """(the end at this address, how) or (None, why not)."""
        at = [b for b in self.ends if b["device"] != a["device"] and peer in b["locals"]]
        back = [b for b in at if set(b["peers"]) & set(a["locals"])]
        found, how = (back, "addresses") if back else ([b for b in at if b["dynamic"]], "hub")
        if len(found) > 1:
            found = [b for b in found if self._same_tunnel(a, b)] or found
        if len(found) == 1 or found and all(self._one_cluster(found[0], b) for b in found):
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
                if back and not any(x is a or x and self._one_cluster(x, a) for x in back):
                    self._why[a["id"], p] = f"{b['device']} {b['tunnel']} fits, but from there the far end is not clear"
                    continue
                chosen.setdefault(frozenset([a["id"], b["id"]]), {"ends": [a, b], "how": how, "peers": {}, "rows": []})
                chosen[frozenset([a["id"], b["id"]])]["peers"][a["id"]] = p
        self.edges = list(chosen.values())
        for x in self.edges:
            if all("phases" in e for e in x["ends"]):       # a tunnel without IPsec has none
                self._learn(*x["ends"])

    @staticmethod
    def _learn(a, b):
        """Tell each end for which key exchanges the saved config of its far end has no ML-KEM."""
        for x, y in ((a, b), (b, a)):
            x["far_off"] = x["far_off"] | {p for p, said in y["phases"].items() if said["state"] == OFF}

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
        self._learn(a, b)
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
    readers, ends, plain, devices, owners = devicefacts.load_platforms(), [], [], {}, {}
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
        reader = READERS[d["device_type"]](d["name"], folder, topo["devices"][d["name"]]["ips"], platform["uses"]["vpn"], platform)
        got, bare = list(reader.ends()), list(reader.plain())
        rec = devicefacts.read_device(d, Path(repo), readers) if got or bare else {"internet_interfaces": []}
        devices[d["name"]] = {"name": d["name"], "site": site, "folder": str(folder), "live_files": {},
                              "internet_interfaces": rec["internet_interfaces"]
                              or getattr(reader, "internet_interfaces", list)()}
        ends += got
        plain += bare
    links = {frozenset([(x["a"], x["a_intf"]), (x["b"], x["b_intf"])]) for x in topo["links"]}
    net = Network(ends, owners, links, devices)
    net.plain = Network(plain, owners, links, devices)
    return net
