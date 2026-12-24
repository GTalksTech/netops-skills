# ============================================================
# Script:       vpnjudge.py
# Purpose:      Judge a VPN as one item with two ends. The model answers for each end it can read; this
#               module checks both key exchanges of each end against the saved config and live output,
#               joins the ends, and gives the VPN its weaker end's status.
# Usage:        vpns = vpnjudge.Vpns(network, covered_devices)      # network: vpnpairs.read
#               result = findings.check(..., vpns=vpns)             # calls vpns.judge
#               vpns.seen                                           # far ends seen but not audited
# Author:       G Talks Tech
# Notes:        Format: references/findings-file.md, "VPNs". A far end this run could not judge leaves the
#               VPN unconfirmed, unless live output proves both key exchanges.
#               STOPGAP is from RFC 8784, https://www.rfc-editor.org/rfc/rfc8784.html, section 6, read
#               2026-12-23 with a web tool.
# ============================================================
import re

import findings as fd
import nextstep
import releases
from devicefacts.mask import mask
from vpnpairs import ANY_PEER, OFF, ON, UNKNOWN
from vpnproof import ML_KEM, OLDER, PHASES, first_only, hide_keys, negotiated, pre_shared_key, sessions

ORDER = [fd.CONFIRMED, fd.CONFIGURED, fd.SUPPORTED, fd.UNCONFIRMED, fd.NOT_SUPPORTED]     # strongest first
WEAKEST = [fd.IN_USE, fd.SET, fd.NOT_SET]
RFC = "https://www.rfc-editor.org/rfc/rfc8784.html"
STOPGAP = ("A post-quantum pre-shared key (RFC 8784) is a stopgap for IKEv2, not ML-KEM. It protects the keys of the data "
           "tunnel. It does not protect the first key exchange: someone who records it can later read the identities of "
           "both ends, the settings they exchange and which traffic the tunnel carries. A rekey of IKE right after the "
           "tunnel comes up protects what IKE sends from then on, but the identities stay readable. When both ends treat "
           "the key as optional, the VPN can come up without it. Use a random key of at least 256 bits.")
HOW = {"addresses": "each end points at the other's address", "hub": "one end points at the other, which takes any peer",
       "tunnel": "both tunnel interfaces share one small subnet", "stated": "the quoted lines tie the two ends"}


def _no_common_size(ends, live):
    """Where both ends name ML-KEM sizes for the same key exchange and share none, in words, or None. Live output that
    shows ML-KEM there is proof that they do agree. live: {phase: {method}}."""
    out = []
    for p, title in PHASES.items():
        one, two = (e["phases"][p]["sizes"] for e in ends)
        if one and two and not set(one) & set(two) and live.get(p, {}).get("method", OLDER) == OLDER:
            has = [f"{e['device']} has only {' and '.join(f'ML-KEM-{s}' for s in x)}" for e, x in zip(ends, (one, two))]
            out.append(f"{title}: {' and '.join(has)}. The two ends have no ML-KEM size in common, so they can't agree on one.")
    return " ".join(out) or None


def _rejection(end, phase, reason):
    return f"{PHASES[phase][0].lower() + PHASES[phase][1:]} of {end}: {reason}"


class Vpns:
    def __init__(self, network, devices):
        self.net, self.devices, self.seen = network, {d["name"]: d for d in devices}, []

    # ---------- one end ----------
    def _find(self, device, name):
        """The saved VPN end a finding names: its name from the first pass, or just the tunnel. With one
        VPN on the device and no name, that one."""
        mine = self.net.of(device)
        if not name:
            return mine[0] if len(mine) == 1 else None
        return next((e for e in mine if name in (e["name"], e["tunnel"])), None)

    def _phase(self, device, end, label, phase, said, cfg, platform, problems):
        """One key exchange of one end: {post_quantum, evidence, method, fallback}."""
        mine = []
        said = said if isinstance(said, dict) else {}
        pq, rows = said.get("post_quantum"), fd._evidence(device, said.get("evidence"), mine)
        out = {"post_quantum": pq, "evidence": rows, "fallback": False}
        saved = end["phases"][phase] if end else None
        first = cfg.get("first_exchange_on") if phase == "first_exchange" else None
        old = (f"only standardized ML-KEM groups count, and the quoted lines name only {', '.join(saved['older'])}. "
               if saved and saved["older"] and saved["state"] != ON else "")
        if pq == fd.NOT_NEEDED:
            mine.append(f"a VPN agrees keys in a way that has to change, so it can't be \"{fd.NOT_NEEDED}\"")
        elif pq not in WEAKEST:
            mine.append(f"post_quantum {fd._short(pq)} is not one of: {', '.join(WEAKEST)}. Answer each key exchange on its own")
        elif not rows and not mine:
            mine.append("it needs at least one saved line of its own (evidence)")
        elif saved is None:
            if pq == fd.IN_USE:
                mine.append(f"the script can't tie live output to a VPN it did not find in the saved config: answer \"{fd.SET}\"")
            elif pq == fd.SET and not any(re.search(first or cfg["pq_lines"], r["text"], re.I) for r in rows):
                mine.append(f"\"{fd.SET}\" needs a quoted line that names a standardized ML-KEM group")
        elif pq == fd.IN_USE and old:
            mine.append(f"{old}Answer \"{fd.NOT_SET}\"")
        elif pq == fd.IN_USE:
            self._live(device, end, phase, rows, mine)
        elif pq == fd.SET:
            if saved["state"] != ON:
                mine.append(f"{old}{saved['why']}, so it is not \"{fd.SET}\""
                            + (": answer unconfirmed" if saved["state"] == UNKNOWN else ""))
            else:
                self._snap(rows, saved["lines"])
                if not any((r["file"], r["line"]) == (x["file"], x["line"]) for r in rows for x in saved["lines"]):
                    x = saved["lines"][0]
                    mine.append(f"quote the line that sets a standardized ML-KEM group here: {x['file']}: \"{x['text']}\"")
        elif saved["state"] == ON:
            x = saved["lines"][0]
            mine.append(f"{x['file']} sets ML-KEM for this, and the answer leaves it out: \"{x['text']}\"")
        elif saved["state"] == UNKNOWN:
            mine.append(f"{saved['why']}, so \"{fd.NOT_SET}\" is not proven: answer unconfirmed for this VPN")
        if saved:
            out["fallback"] = saved["fallback"]
        problems += [_rejection(label, phase, p) for p in mine]
        return out

    @staticmethod
    def _snap(rows, lines):
        """The same words can be there for several VPNs: a quote means this VPN's line."""
        for r in rows:
            at = [x["line"] for x in lines if (x["file"], x["text"]) == (r["file"], r["text"])]
            if at and r["line"] not in at:
                r["line"] = at[0]

    def _live(self, device, end, phase, rows, problems):
        files = device["live_files"]
        got = negotiated(end, set(end["peers"]) if end["peers"] else None, files).get(phase)
        if not got:
            stale = [f"{n}: {f['why_not']}" for n, f in files.items() if f["why_not"]]
            problems.append("\"in use\" needs live output that shows this VPN is up and what it negotiated, and none does"
                            + (f" ({'; '.join(stale)})" if stale else "") + ": answer from the config instead")
        elif got["method"] == OLDER:
            problems.append(f"live output shows it up without ML-KEM ({got['rows'][0][0]} line {got['rows'][0][1]}): answer "
                            "from the config instead, and say so in reasoning")
        else:
            same = {(f, n): fd._saved_lines(device, f)[n - 1].strip() for f, n in got["rows"]}
            for r in rows:                      # one line stands for several sessions: mean this VPN's
                at = [k for k, text in same.items() if k[0] == r["file"] and mask(text, prose=True) == r["text"]]
                if at and (r["file"], r["line"]) not in at:
                    r["line"] = at[0][1]
            if not any((r["file"], r["line"]) in same for r in rows):
                f, n = got["rows"][0]
                problems.append(f"quote the line that shows it: {f} line {n}: \"{hide_keys(same[f, n])}\"")

    def _one(self, device, f, platform, uses, vendor, wrong, problems):
        """The checked answer for one end, as findings._finding gives it, plus phases, end and stopgap."""
        cfg = platform["uses"]["vpn"]
        name = fd._text(f.get("name")) or None
        end = self._find(device["name"], name)
        said = f.get("answer")
        if said == fd.NOT_IN_USE:
            self._off(device, cfg, problems)
        default = None
        if said == fd.NOT_SETTLED and end and f.get("on_by_default") is not None:
            default = self._by_default(device, f, end, vendor, problems)
        elif said == fd.NOT_SETTLED and name and end and all(p["state"] != UNKNOWN for p in end["phases"].values()):
            problems.append(f"{end['name']}: the saved config shows how both key exchanges are set up, so answer \"{fd.FOUND}\" with "
                            "first_exchange and data_tunnel. When you could not read a vendor page, that goes in support "
                            f"(\"{fd.NOTHING}\" with pages_not_read), and never hides what the config shows")
        if said != fd.FOUND:
            out = {**fd._finding(f, device, "vpn", platform, True, vendor, wrong, problems), "end": end, "phases": None,
                   "stopgap": None}
            return {**out, "lead": " ".join(x for x in (default, out["lead"]) if x) or None}
        if f.get("post_quantum") is not None:
            problems.append("a VPN has no post_quantum of its own: answer first_exchange and data_tunnel instead")
        label = f"{name or (end and end['name']) or 'this VPN'}"
        phases = {p: self._phase(device, end, label, p, f.get(p), cfg, platform, problems) for p in PHASES}
        out = {"device": device["name"], "use": "vpn", "name": name, "answer": said, "status": None, "post_quantum": None,
               "settled_by": None, "lead": None, "evidence": fd._evidence(device, f.get("evidence"), problems), "absent": [],
               "support": None, "reasoning": fd._clean(f.get("reasoning")) or None, "end": end, "phases": phases, "stopgap": None,
               "how": fd._how(f, problems, not wrong and any(p["post_quantum"] == fd.NOT_SET for p in phases.values())),
               "mismatch": self._settings(f, end, problems)}
        if not out["reasoning"]:
            problems.append("no reasoning")
        out["evidence"] += [r for p in phases.values() for r in p["evidence"] if r not in out["evidence"]]
        if not wrong:
            out["support"] = fd._support(device, f.get("support"), vendor, problems)
            if f.get("stopgap") is not None:
                mine = []
                out["stopgap"] = fd._support(device, f["stopgap"], vendor, mine)
                problems += [f"stopgap (post-quantum pre-shared key): {p}" for p in mine]
        if not problems:
            out["post_quantum"] = max((p["post_quantum"] for p in phases.values()), key=WEAKEST.index)
            out.update(fd._status(out["post_quantum"], out["support"], device["release"], wrong))
        return out

    @staticmethod
    def _by_default(device, f, end, vendor, problems):
        """The vendor's words that the running release turns ML-KEM on by itself, for an end whose config has no line for it.
        They leave the answer unconfirmed: the command that shows the defaults settles it."""
        first, said, mine = end["phases"]["first_exchange"], f["on_by_default"], []
        said = said if isinstance(said, dict) else {}
        shown_by = first["default_shown_by"]
        if not shown_by and first["state"] != UNKNOWN:
            why = first["why"] or f"the saved config sets it: \"{first['lines'][0]['text']}\""
            problems.append(f"on_by_default: {why}, and a default does not change that")
            return None
        if device["release"] and not releases.same(said.get("release"), device["release"]):
            mine.append(f"it is for release {fd._short(said.get('release'))}, but this device runs {device['release']}")
        got = vendor.answer({"answer": "yes", "sources": said.get("sources")}, "on_by_default", problems)["sources"]
        if got and not any(re.search(r"\b(default|automatic)", s["quote"], re.I) for s in got):
            mine.append("no quote says that it is on by default")
        if shown_by and shown_by not in fd._text(f.get("settled_by")):
            mine.append(f"settled_by has to name {shown_by}, which shows it")
        problems += [f"on_by_default: {p}" for p in mine]
        return " ".join(f"The vendor writes: \"{s['quote']}\" ({s['url']}{'' if s['checked'] else ', not checked by the script'})."
                        for s in got)

    def _settings(self, f, end, problems):
        """What stops the two ends from agreeing, in the model's words, or None. Asked for every VPN whose two ends
        are saved: a post-quantum change on top of settings that do not match can't work."""
        if not end or not any(end in x["ends"] for x in self.net.edges):
            return None
        said = f.get("settings_match")
        answer, why = (said.get("answer"), fd._clean(said.get("why"))) if isinstance(said, dict) else (None, "")
        if answer not in ("yes", "no", "unknown"):
            problems.append("compare the saved settings of both ends (settings_match): answer is not one of: yes, no, unknown")
        elif answer != "yes" and not why:
            problems.append("settings_match needs why: the two settings that differ, or what is not saved")
        return why if answer == "no" else None

    def _off(self, device, cfg, problems):
        """'not in use' holds only when no saved section turns a VPN on, and every one of them is saved."""
        mine = self.net.of(device["name"])
        if mine:
            problems.append("the saved config has a VPN, so it is in use: " + "; ".join(e["name"] for e in mine))
        for command, wanted in (cfg.get("proves_on") or {}).items():
            name = fd.slug(command)
            lines = fd._saved_lines(device, name)
            if not lines or not any(ln.strip() for ln in lines) or fd._text(lines[0]) == fd.NO_OUTPUT:
                problems.append(f"{name} is not saved for this device, so it can't show that this use is off: a VPN can also be "
                                "set up there. Answer unconfirmed")
            elif not mine:
                hits = [next((ln for ln in lines if re.search(rx, ln)), None) for rx in wanted]
                if all(hits):
                    problems.append(f"{name} turns a VPN on: \"{fd._short(hits[-1], prose=False)}\"")

    # ---------- the far end ----------
    def _state_pair(self, device, f, got, reject):
        """A pairing the model states, checked against the lines it quotes."""
        far = f.get("far_end")
        if far is None:
            return
        far, problems = far if isinstance(far, dict) else {}, []
        other = self._find(far["device"], fd._text(far.get("name")) or None) if isinstance(far.get("device"), str) else None
        if not got["end"] or not other or other["device"] == device["name"]:
            problems.append("give the device and name of a VPN the first pass lists on another inventory device")
        else:
            rows = []
            for e in fd._dicts(far.get("evidence")):
                where = self.net.devices.get(e.get("device")) if isinstance(e.get("device"), str) else None
                if not where:
                    problems.append("each line of its evidence needs the device it is from")
                    continue
                rows += [{**r, "device": e["device"]} for r in fd._evidence(where, [e], problems)]
            already = any({e["id"] for e in x["ends"]} == {got["end"]["id"], other["id"]} for x in self.net.edges)
            why = None if problems or already else self.net.state_pair(got["end"], other, rows)
            problems += [why] if why else []
        for p in problems:
            reject(device["name"], "vpn", f"far_end: {p}")

    def _crosses(self, ends, docs, reject):
        """Whether the link crosses the internet or a carrier: what the interfaces show, else what the
        model said with a quoted line."""
        out, said = self.net.crosses(ends) if ends else {"answer": "unknown", "why": "", "evidence": []}, {}
        for device, f in docs:
            if f.get("crosses") is None:
                continue
            problems = []
            answer, rows = fd.said_crosses(device, f["crosses"], out, problems)
            if answer in ("yes", "no"):
                said[answer] = rows
                if len(said) > 1:
                    problems.append("crosses: the two ends of this VPN give different answers")
            for p in problems:
                reject(device["name"], "vpn", p)
        if out["answer"] == "unknown" and said:
            answer, rows = next(iter(said.items()))
            return {"answer": answer, "why": "read from the quoted lines", "evidence": rows}
        return out

    # ---------- the VPN ----------
    def judge(self, entries, uses, platforms, vendors, wrong, reject):
        """entries: [(device, the model's finding)] for this use. Returns one finding per VPN, and one per
        device whose answer is about no single VPN."""
        plain, by_end, docs, done = [], {}, {}, {}
        for device, f in entries:
            problems = []
            got = self._one(device, f, platforms[device["platform"]], uses, vendors(device, "vpn"), wrong.get(device["name"]),
                            problems)
            end, before = got["end"], done.setdefault(device["name"], [])
            key = end["id"] if end else got["name"]
            if got["answer"] == fd.FOUND and not end and not got["name"]:
                problems.append("the first pass does not list this VPN: give it a short name of your own (name)")
            if key in [k for k, _ in before]:
                problems.append("answered twice: give one finding for each VPN")
            elif before and fd.NOT_IN_USE in [got["answer"]] + [a for _, a in before]:
                problems.append("answered both \"not in use\" and something else")
            before.append((key, got["answer"]))
            for p in problems:
                reject(device["name"], "vpn", p)
            self._state_pair(device, f, got, reject)
            if end:
                by_end[end["id"]], docs[end["id"]] = got, (device, f)
            elif got["answer"] == fd.NOT_SETTLED and not got["name"] and self.net.of(device["name"]):
                for e in self.net.of(device["name"]):               # one unconfirmed answer for all of them
                    by_end.setdefault(e["id"], {**got, "end": e})
            else:
                plain.append((device, f, got))
        for name in done:
            missing = [e["name"] for e in self.net.of(name) if e["id"] not in by_end]
            if missing and fd.NOT_IN_USE not in [a for _, a in done[name]]:
                reject(name, "vpn", "no answer for a VPN the saved config has (name): " + "; ".join(missing))
        out = []
        for edge in self.net.edges:
            if any(e["id"] in by_end for e in edge["ends"]):
                out.append(self._item(edge["ends"], edge, None, by_end, docs, reject))
        for end in self.net.ends:
            if end["id"] in by_end:
                out += [self._item([end], None, p, by_end, docs, reject) for p in self.net.open_peers(end)]
        for device, f, got in plain:
            if got["answer"] == fd.FOUND:
                out.append(self._unlisted(device, f, got, reject))
            else:
                out.append({k: v for k, v in got.items() if k not in ("end", "phases", "stopgap", "mismatch")})
        return out

    def _seen(self, address, device, name, why):
        row = next((s for s in self.seen if s["address"] == address), None)
        if not row:
            row = {"what": "VPN far end", "address": address, "why": why, "seen_from": []}
            self.seen.append(row)
        if {"device": device, "vpn": name} not in row["seen_from"]:
            row["seen_from"].append({"device": device, "vpn": name})

    def _far(self, end, peer):
        """What is known of a far end that no saved VPN matches: {address, state, why}."""
        if peer == ANY_PEER:
            for r in {r["remote"] for rows in sessions(end, None, self._files(end)).values() for r in rows} - {None}:
                if r not in self.net.owners:
                    self._seen(r, end["device"], end["name"], "a live session has it")
            return {"address": peer, "state": "any", "why": "This end takes any peer, so the saved config does not say who the "
                                                             "far end is."}
        why = self.net.why(end, peer)
        if why:
            return {"address": peer, "state": "not paired", "why": f"The far end could not be paired: {why}."}
        self._seen(peer, end["device"], end["name"], "no saved output of an inventory device shows this address")
        return {"address": peer, "state": "outside", "why": f"The far end, {peer}, is no address of an inventory device. It may "
                                                             "be someone else's device, or one of yours behind NAT."}

    def _files(self, end):
        return (self.devices.get(end["device"]) or {}).get("live_files") or {}

    def _known_as(self, ends, edge):
        """The other pairs of ends an answer about this VPN can be saved under: those a run gave it that did
        not know its far end yet. Only a pair that can mean no other VPN is listed."""
        out = []
        for e in ends if edge else []:
            far = e["peers"] + e["names"]
            # a pairing the model stated does not say which of several addresses it is about
            address = edge["peers"].get(e["id"]) if edge["how"] != "stated" else far[0] if len(far) == 1 else None
            if address:
                out.append([e["id"], address])
            elif e["dynamic"] and sum(any(x is e for x in g["ends"]) for g in self.net.edges) == 1:
                out.append([e["id"], ANY_PEER])
        return out

    def _live_proof(self, ends, edge):
        """({phase: {method, device, rows}}, whether it uses a pre-shared key) from every end's live output, for this
        VPN's sessions only."""
        out, keys = {}, set()
        for e in ends:
            other = next((x for x in ends if x is not e), None)
            peer = edge["peers"].get(e["id"]) if edge else None
            remotes = {peer} if peer else set(e["peers"]) or (set(other["locals"]) if other else None)
            keys.add(pre_shared_key(e, remotes, self._files(e)))
            for phase, got in negotiated(e, remotes, self._files(e)).items():
                if phase not in out or got["method"] == OLDER:
                    out[phase] = {**got, "device": e["device"]}
        return out, "no" if "no" in keys else "yes" if "yes" in keys else None

    @staticmethod
    def _live_note(live, key, got):
        """What live output shows that is short of proof, in words, or None."""
        against = [r["device"] for r in got if r["phases"] and r["phases"]["first_exchange"]["post_quantum"] == fd.NOT_SET]
        words = {p: title[0].lower() + title[1:] for p, title in PHASES.items()}
        if first_only(live) and against:
            return (f"Live output shows ML-KEM in the {words['first_exchange']}, but the saved config of {against[0]} has none. "
                    "Take a new snapshot of both ends, then run again.")
        if first_only(live):
            return (f"Live output shows ML-KEM in the {words['first_exchange']} and not in the {words['data_tunnel']}. The data "
                    "tunnel's first keys are made from the first exchange, so a recording stays protected, and only the fresh "
                    "exchange at each rekey is missing.")
        old = [p for p, v in live.items() if v["method"] == OLDER]
        if not old:
            return None
        return f"Live output shows this VPN up without ML-KEM in the {' and the '.join(words[p] for p in old)}." + (
            " It uses a post-quantum pre-shared key (PPK) instead, which protects the data." if key == "yes" else "")

    def _item(self, ends, edge, peer, by_end, docs, reject):
        """One VPN: its two ends, or one end and what is known of the other."""
        ends = sorted(ends, key=lambda e: (e["id"] not in by_end, e["id"]))
        results = [by_end.get(e["id"]) for e in ends]
        got = [r for r in results if r]
        (live, key), far = self._live_proof(ends, edge), None
        if len(ends) == 1:
            far = self._far(ends[0], peer)
        elif len(got) == 1:
            far = {"address": ends[1]["device"], "state": "not judged", "why": (
                f"The far end, {ends[1]['device']}, is in the inventory but not in this run.")}
        claimed = {p: any(r["phases"] and r["phases"][p]["post_quantum"] == fd.IN_USE for r in got) for p in PHASES}
        proven = all(claimed[p] and p in live and live[p]["method"] != OLDER for p in PHASES)
        status = self._status(got, far, self._live_note(live, key, got), proven)
        paired = {"how": edge["how"], "why": HOW[edge["how"]], "evidence": edge["rows"]} if edge else None
        first = ends[0]
        name = f"{first['tunnel']} to {ends[1]['device']} {ends[1]['tunnel']}" if edge else first["name"]
        if not edge and len(first["peers"] + first["names"]) > 1:
            name = f"{first['tunnel']} to {peer}"
        vid = " <-> ".join(sorted(e["id"] for e in ends) + ([peer] if peer else []))
        return self._row(got, status, name, reject, vpn={
            "id": vid, "pair": sorted(e["id"] for e in ends) + ([peer] if peer else []),
            "mismatch": _no_common_size(ends, live) if edge else None,
            "known_as": self._known_as(ends, edge), "paired": paired, "far_end": far,
            "live": {p: {k: v[k] for k in ("method", "device")} for p, v in live.items()}, "live_pre_shared_key": key,
            "ends": [self._end_row(e, r) for e, r in zip(ends, results)],
            "crosses": self._crosses(ends, [docs[e["id"]] for e in ends if e["id"] in docs], reject),
            "prove_with": self._prove_with(ends, proven),
            "takes_any_peer": [e["device"] for e in ends if e["dynamic"]]})

    def _unlisted(self, device, f, got, reject):
        """A VPN the model found and the script did not, such as remote access."""
        far = {"address": None, "state": "not read", "why": "The script could not read the far end of this VPN from the saved "
                                                            "config."}
        end = {"device": device["name"], "tunnel": got["name"] or "VPN", "name": got["name"] or "VPN", "locals": [], "ike": None,
               "ppk": {"state": UNKNOWN, "line": None}, "peers": [], "names": []}
        row = self._row([got], self._status([got], far, None, False), got["name"], reject, vpn={
            "id": f"{device['name']}/{end['tunnel']} <-> unknown", "pair": [f"{device['name']}/{end['tunnel']}", "unknown"],
            "known_as": [], "paired": None, "far_end": far, "live": {}, "live_pre_shared_key": None,
            "ends": [self._end_row(end, got)], "crosses": self._crosses([], [(device, f)], reject), "prove_with": [],
            "takes_any_peer": []})
        return row

    def _status(self, got, far, note, proven):
        against = [r for r in got if r["post_quantum"] == fd.NOT_SET]
        if proven and not against:
            return {"status": fd.CONFIRMED, "settled_by": None, "lead": None}
        if proven:
            return {"status": fd.UNCONFIRMED, "lead": None, "settled_by": (
                f"Live output shows ML-KEM, but the saved config of {against[0]['device']} has none. Take a new snapshot of both "
                "ends, then run again.")}
        # an end's own "in use" that does not hold for this VPN's two exchanges is only its config
        rows = [{**r, "status": fd.CONFIGURED} if r["status"] == fd.CONFIRMED else r for r in got]
        worst = max(rows, key=lambda r: ORDER.index(r["status"] or fd.UNCONFIRMED))
        if far:
            lead = worst["lead"] if worst["status"] == fd.UNCONFIRMED else f"this end alone is \"{worst['status']}\""
            own = f" This end: {worst['settled_by']}" if worst["status"] == fd.UNCONFIRMED and worst["settled_by"] else ""
            return {"status": fd.UNCONFIRMED, "lead": lead, "settled_by": " ".join(x for x in (
                note, far["why"], "Settled by checking the far end, or by live output that shows ML-KEM in both key exchanges."
                + own) if x)}
        return {"status": worst["status"], "lead": worst["lead"],
                "settled_by": " ".join(x for x in (note, worst["settled_by"]) if x) or None}

    def _end_row(self, end, r):
        """One end in the report. judged False: this run has no answer for it."""
        row = {"device": end["device"], "tunnel": end["tunnel"], "name": end["name"], "addresses": end["locals"],
               "platform": (self.devices.get(end["device"]) or {}).get("platform"),
               "points_at": end["peers"] + end["names"], "ike_version": end["ike"], "pre_shared_key": end["ppk"], "judged": bool(r)}
        keys = ("answer", "status", "post_quantum", "phases", "support", "stopgap", "settled_by", "lead", "evidence", "absent",
                "reasoning", "how")
        return {**row, **{k: r.get(k) if r else None for k in keys}}

    def _prove_with(self, ends, proven):
        """What shows the negotiation at each end of this run: the commands, and who runs them."""
        out = []
        for d in [self.devices[e["device"]] for e in ends if e["device"] in self.devices and not proven]:
            if d["supply"]:
                out.append({"device": d["name"], "run_by": "engineer", "commands": [d["supply"]["command"]],
                            "save_as": d["supply"]["save_as"]})
            elif d["live_commands"]:
                out.append({"device": d["name"], "run_by": "network-snapshot", "commands": d["live_commands"], "save_as": None})
        return out

    def _stopgap(self, got, far, reject):
        """The pre-shared key answer when an end can't do ML-KEM, for every end that was judged."""
        ends = [r for r in got if r["support"]]
        if not any((r["support"].get("running") or {}).get("answer") == "no" for r in ends):
            return None
        for r in ends:
            if not r["stopgap"]:
                reject(r["device"], "vpn", f"{r['name'] or r['end'] and r['end']['name'] or 'this VPN'}: an end can't do ML-KEM, so "
                                           "both ends need the post-quantum pre-shared key looked up (stopgap)")
        parts = [(r["device"], (r["stopgap"] or {}).get("running") or {}) for r in ends]
        said = [p.get("answer") or fd.NOTHING for _, p in parts]
        both = "no" if "no" in said else "yes" if not far and len(ends) == 2 and said == ["yes", "yes"] else "unknown"
        return {"both_ends": both, "ends": {d: p.get("answer") for d, p in parts}, "limits": STOPGAP, "source": RFC}

    def _row(self, got, status, name, reject, vpn):
        """The finding: the shape every other use has, filled from the weaker end, plus vpn."""
        worst = max(got, key=lambda r: ORDER.index(r["status"] or fd.UNCONFIRMED))
        phases = [r["phases"] for r in got if r["phases"]]
        # the data tunnel's keys are made from the first key exchange, so ML-KEM there covers a data tunnel without its own
        off = any(p["first_exchange"]["post_quantum"] == fd.NOT_SET for p in phases)
        old = OLDER in [v["method"] for v in vpn["live"].values()] and not first_only(vpn["live"])
        # no ML-KEM, but a pre-shared key that protects it: one a session uses, or one that is set and nothing says it is not used
        key = vpn["live_pre_shared_key"]
        covered = key == "yes" or off and key is None and nextstep.keyed(vpn)
        vpn["protected"] = "yes" if status["status"] == fd.CONFIRMED else "no" if (off or old) and not covered else "unknown"
        vpn["may_fall_back"] = any(p["fallback"] for r in got if r["phases"] for p in r["phases"].values())
        vpn["stopgap"] = self._stopgap(got, vpn["far_end"], reject)
        said = next((r["mismatch"] for r in got if r.get("mismatch")), None)
        vpn["mismatch"] = " ".join(x for x in (vpn.get("mismatch"), said) if x) or None
        return {"device": got[0]["device"], "use": "vpn", "name": name, "answer": worst["answer"], **status,
                "post_quantum": worst["post_quantum"], "evidence": worst["evidence"], "absent": worst["absent"],
                "support": worst["support"], "reasoning": worst["reasoning"], "how": worst.get("how"), "vpn": vpn}


def first_pass(network, device):
    """The VPN ends of one device for the model: what to name, both key exchanges as the config sets them, and
    the far end as far as the script could pair it."""
    out = []
    for e in network.of(device["name"]):
        far = [{"device": b["device"], "name": b["name"], "how": HOW[x["how"]]} for x in network.edges if e in x["ends"]
               for b in x["ends"] if b is not e]
        far += [{"address": p, "not_paired": network.why(e, p) or (
            "this end takes any peer" if p == ANY_PEER else "no address of an inventory device")} for p in network.open_peers(e)]
        out.append({"name": e["name"], "tunnel": e["tunnel"], "far_ends": far, "pre_shared_key": e["ppk"], "live": {
            p: g["method"] for p, g in negotiated(e, set(e["peers"]) or None, device["live_files"]).items()},
            "live_pre_shared_key": pre_shared_key(e, set(e["peers"]) or None, device["live_files"]), **{
                p: {k: e["phases"][p][k] for k in ("state", "why", "lines")} for p in PHASES}})
    return out
