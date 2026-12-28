# ============================================================
# Script:       plancheck.py
# Purpose:      Check the plan file the model wrote (format: references/plan-file.md). It has to cover
#               every end, check first what the change can break (IKEv2 fragmentation for a VPN, the
#               clients and tools that log in for SSH and web admin, SSL VPN before a FortiGate
#               upgrade), prove the negotiation from live output, undo every action, hold no key and
#               stay short. Each command is looked for in the vendor quotes given with it; one that is
#               not there is marked unverified here, never by the model.
# Usage:        plan, problems = plancheck.check(doc, head, methods, ends, devices, platforms, vendor)
# Author:       G Talks Tech
# Notes:        vendor(device) gives a findings._Vendor, so a quote is checked as a finding's quote is:
#               on the page itself, a copy an earlier run kept or a page saved from a browser.
#               A problem never repeats text that looks like a secret.
# ============================================================
import math
import re

import beforeupgrade
import findings as fd
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import releases
from devicefacts.mask import mask
from vpnproof import hide_keys

SECTIONS = {"pre_check": "Pre-check", "action": "Action", "post_check": "Post-check", "rollback": "Rollback"}
OOB, BACKUP, UPGRADE, NEGOTIATED, REKEY, NOT_BACK = ("out_of_band", "backup", "upgrade", "negotiated", "after_rekey", "not_back")
FRAGMENTATION, CLIENTS, REMOTE_USERS, FAR_END = "fragmentation", "clients", "remote_users", "far_end"
TODAY, FALLBACK_OFF = "today", "fallback_off"
BELONGS = {OOB: "pre_check", BACKUP: "pre_check", FRAGMENTATION: "pre_check", CLIENTS: "pre_check", REMOTE_USERS: "pre_check",
           FAR_END: "pre_check", TODAY: "pre_check", UPGRADE: "action", FALLBACK_OFF: "post_check",
           NEGOTIATED: "post_check", REKEY: "post_check", NOT_BACK: "rollback"}
MAX_TEXT, MAX_COMMAND = 220, 250            # characters. A list of every SSH method fills more than 200
MAX_LINES, MORE_LINES = 86, 43             # printed lines: two A4 or Letter pages in Chromium, header included, and one more
SECRETS = ("<NEW-KEY>", "<OLD-KEY>", "<PASSWORD>")
# A FortiGate read 1 second after the change still showed the old session (lab, 2026-12-26), and made the new one 4 seconds later
WAIT = "Wait 15 seconds before the next command. Sooner, it can still show the old session."
_PLACEHOLDER = re.compile(r"<[A-Z]+(?:-[A-Z]+)*>")
_PQ_WORD = re.compile(r"kem|kyber|pqc|ppk|addke|ml-?dsa", re.I)
_GROUP = re.compile(r"(?:ml-?kem|mlkem|kyber)-?\d+", re.I)
_BLOB = re.compile(r"(?<![\w+/=])(?=[A-Za-z0-9+/=]*[a-z])(?=[A-Za-z0-9+/=]*[A-Z])(?=[A-Za-z0-9+/=]*\d)[A-Za-z0-9+/=]{24,}")
_INTERFACE = re.compile(r"[A-Za-z-]+\d+(?:/\d+)*")
_SAID = re.compile(r"\b(?:key|password|passphrase|secret|psk|ppk)\s*(?:is|to|:|=)\s*[\"']?([^\s\"',;]+)", re.I)
_APPLIES = re.compile(r"network-push|\bclaude\b|\bAI (?:agent|assistant|model)\b|\b(?:I|we) (?:can|will|could) (?:apply|push|run|do)\b"
                      r"|\bI'll\b|\blet me\b", re.I)

# uses where a change can lock out whoever logs in, and what logs in there besides an engineer's own computer
TOOLS = {"ssh": "jump hosts, monitoring, backup jobs and network-snapshot", "web_admin": "jump hosts, monitoring and scripts"}
ON, OFF, NOT_KNOWN = "on", "off", "not known"
_NEW_SSH = re.compile(r"mlkem|sntrup|kyber", re.I)


def limit(ends, far_end=None):
    """How many lines a plan may print: two pages for one device, and a page more when there is another end to work with."""
    return MAX_LINES + MORE_LINES * (len(ends) > 1 or bool(far_end))


def limit_text(ends, far_end=None):
    n = limit(ends, far_end)
    return (f"about {2 + (n - MAX_LINES) // MORE_LINES} printed pages: {n} lines, counting every command, sentence and source. A sentence "
            f"has at most {MAX_TEXT} characters")


def change_facts(platform):
    """What a plan has to check first on this platform: {fragmentation, ssh_list}. Empty: nothing is known."""
    return platform.get("change_plan") or {}


def _shown_commands(platform):
    """The filtered command only an engineer may run, split: (the command, the words its filter keeps)."""
    cmd = platform["uses"].get("vpn", {}).get("supplied") or ""
    base, _, rest = cmd.partition(" | ")
    base = base.removesuffix(" 2>/dev/null")
    m = re.fullmatch(r"grep '(.+)'", rest)
    return base, set(m.group(1).split("\\|")) if m else set()


def proof_commands(platform, use):
    """What shows the negotiation on this platform, for the first pass. Empty: no command is known."""
    cfg = platform["uses"].get(use) or {}
    return [cfg["supplied"]] if cfg.get("supplied") else list(cfg.get("live_commands") or [])


def _first_steps(use, ends, ml_kem):
    """The parts of a plan that check, before the change, what it can break."""
    if use in TOOLS:
        return [f"pre_check: a step with check \"{CLIENTS}\" for {' and '.join(e['device'] for e in ends)}: name every client and "
                f"tool that logs in ({TOOLS[use]}), test each one with the new method, and say in expect what shows that it "
                "works"] + ([
                    "action: put the new method first and keep every method in ssh_methods_today. Removing the older ones is a "
                    "separate later change"] if use == "ssh" else [])
    if use != "vpn" or not ml_kem or all(e["set"]["post-quantum"] for e in ends):
        return []
    both = " and ".join(e["device"] for e in ends)
    rows = [f"pre_check: when the plan adds ML-KEM, a step with check \"{FRAGMENTATION}\" for {both}, with a command that "
            "shows the IKEv2 fragmentation setting (check_with) and what to expect"]
    return rows + [f"action: turn IKEv2 fragmentation on at {e['device']} before or with ML-KEM: {f['turn_on']}. {f['why']} Its "
                   f"rollback step needs: {f['turn_off']}" for e in ends for f in [e["ikev2_fragmentation"]] if f["state"] == OFF] + [
        f"action: {e['device']} has no working ML-KEM without {x['say']}, so a command for it too" for e in ends
        if not e["set"]["post-quantum"] for x in e["needs_too"]]


def _upgrade_steps(ends):
    """The check an upgrade needs where it can take something away (beforeupgrade.py)."""
    return [f"pre_check: when upgrades holds {e['device']}, a step with check \"{REMOTE_USERS}\" for it, before the upgrade: see "
            f"before_upgrade. Read {f['page']} and the release notes of the release in upgrades for {f['what']}. Give a command that "
            f"shows {f['what']} today ({' or '.join(f['check_with'])}), and say in expect what has to be true before the upgrade"
            for e in ends if e["before_upgrade"] and any(first for _, _, first in e["can"].values())
            for f in [e["before_upgrade"]["facts"]]]


def must_have(use, ends, ml_kem, far_end=None):
    """What the plan has to hold, for the first pass. ml_kem: whether ML-KEM is one of the methods to pick from.
    far_end: the address of a far end outside the inventory."""
    both = " and ".join(sorted(e["device"] for e in ends))
    rows = [f"pre_check: a step with check \"{OOB}\" for {both}", *_first_steps(use, ends, ml_kem), *_upgrade_steps(ends),
            f"pre_check: when the action is not empty, a step with check \"{BACKUP}\" for {both}: save today's config off the device",
            f"post_check: a step with check \"{NEGOTIATED}\" for {both}, with a command that shows live output. Say in expect what to "
            "do when the connection is up and still uses the older method"]
    if use == "vpn":
        rows.insert(1, f"pre_check: when the action is not empty, a step with check \"{TODAY}\" for one end: the live proof command "
                       "and a ping through the VPN, so nobody blames the change for what was there before")
        rows.append(f"post_check: a step with check \"{REKEY}\"")
    if far_end:
        rows.insert(0, f"pre_check: a step with check \"{FAR_END}\" for {both}: whoever runs the far end, {far_end}, confirms that it "
                       "can use the same method, with the same group or key name in both key exchanges, and agrees when to change "
                       "and who goes first. Say in expect what they have to answer before anything changes")
        if ml_kem:
            rows.append(f"post_check: when the plan adds ML-KEM, a last step with check \"{FALLBACK_OFF}\" for {both}: the far end "
                        "turns the older method off, if it still accepts it, then the VPN is cleared and proved again")
        rows.append(f"rollback: say in the \"{NOT_BACK}\" step that the far end undoes its part too")
    return rows + [f"rollback: a step with check \"{NOT_BACK}\", and for each action a step whose undoes names it"]


# ---------- which SSH methods are left ----------
def _ssh_after(commands, rx, offered):
    """The SSH methods offered after these commands, or None when that is not known (the default list)."""
    now = offered
    for c in commands:
        m = re.search(rx, " ".join(c.split()), re.I)
        if not m:
            continue
        verb, names = (m["verb"] or "set").strip().lower(), m["names"].split()
        if not names:
            now = None
        elif verb in ("set", "select"):
            now = names
        elif now is not None:
            now = now + names if verb == "append" else [x for x in now if x not in names]
    return now


# ---------- secrets ----------
def _looks_random(word):
    w = word.strip(".:,;()\"'")
    return len(w) >= 6 and w != "<hidden>" and bool(
        re.search(r"\d", w) and re.search(r"[A-Za-z]", w) or re.search(r"[a-z][A-Z]", w) or re.search(r"[!@#$%^&*+=]", w))


def holds_secret(text, command, names=()):
    """Whether text holds what looks like a real key or password. The fixed placeholders are fine."""
    t = text
    for p in SECRETS:
        t = re.sub(rf"([\"']?){re.escape(p)}\1", "<hidden>", t)
    if hide_keys(t) != t or any(not _INTERFACE.fullmatch(m.group(0)) for m in _BLOB.finditer(t)):
        return True
    reads = re.match(r"\s*(?:do\s+)?(show|get|diagnose|clear|ping|crypto key)\b", t)
    if command and not reads:
        return mask(t) != t
    hidden = [a for a, b in zip(t.split(), mask(t, prose=True).split()) if a != b] + _SAID.findall(t)
    return any(_looks_random(w) and w.strip(".:,;()\"'") not in names for w in hidden)


# ---------- is the command on the vendor's page ----------
def _tokens(text):
    return [t for t in (x.strip(".:").lower() for x in re.findall(r"[^\s\[\]{}|,;()<>\"'#]+", text)) if t]


def shown_by(command, quote, names=()):
    """Whether a vendor quote shows this command: its keywords, in order. Words that are the engineer's own
    (an address, a quoted or capitalized name, a placeholder, a name from the report) may differ. A
    post-quantum word never may."""
    words, own = [], {n.lower() for n in names}
    for raw in re.findall(r"\"[^\"]*\"|<[^>]*>|[^\s\"<>]+", command):
        if raw[0] in "\"<" and (not _PQ_WORD.search(raw) or raw.strip('"').lower() in own) or raw in ("|", "<", ">"):
            continue
        value = raw.strip('"').lower() in own or re.search(r"[A-Z]", raw) or re.fullmatch(r"\d+(\.\d+){3}(/\d+)?", raw)
        if value and (not _PQ_WORD.search(raw) or raw.strip('"').lower() in own):
            if not words:
                return False
            continue
        words += _tokens(raw)
    have = _tokens(quote)
    if not words:
        return False
    if len(words) == 1:
        return have[:1] == words or bool(re.search(rf"#\s*{re.escape(words[0])}\b", quote, re.I))
    loose = re.search(r"[\[{|]", quote)
    for at in [i for i, w in enumerate(have) if w == words[0]]:
        if not loose and have[at + 1:at + 2] != words[1:2]:
            continue
        rest = iter(have[at:])
        if all(w in rest for w in words):
            return True
    return False


# ---------- one plan ----------
class _Check:
    def __init__(self, head, method, ends, devices, platforms, vendor):
        self.use, self.method, self.ends = head["use"], method, {e["device"]: e for e in ends}
        self.far_end = head.get("far_end")
        self.platform = {n: platforms[devices[n]["platform"]] for n in self.ends}
        self.facts = {n: change_facts(p) for n, p in self.platform.items()}
        self.names = set(self.ends) | {e["tunnel"] for e in ends if e["tunnel"]}
        self.vendor, self.problems, self.sources = vendor, [], {}
        self.on_first = {}                  # {device: its saved IKEv2 fragmentation}, for each one ML-KEM needs it on

    def bad(self, where, why):
        self.problems.append(f"{where}: {why}")

    def text(self, v, where, required=True):
        """The model's words, or None when they can't be used."""
        t = fd._text(v)
        if not t:
            if required or v is not None and v != "":
                self.bad(where, "it needs a short sentence")
        elif holds_secret(t, False, self.names):
            self.bad(where, "it holds what looks like a real key or password. Leave it out")
        elif not t.isprintable():
            self.bad(where, "it holds characters that do not print")
        elif len(t) > MAX_TEXT:
            self.bad(where, f"it has {len(t)} characters, and the limit is {MAX_TEXT}. Say it in one or two short sentences")
        elif "`" in t:
            self.bad(where, "put a command in commands, not in a sentence, so it can be checked and copied")
        elif _APPLIES.search(t):
            self.bad(where, "the plan is for the engineer to carry out. Leave out who or what else could make the change")
        else:
            return t
        return None

    def command(self, v, device, where):
        if not isinstance(v, str) or not v.strip():
            return self.bad(where, "a command is one line of text")
        if not v.isascii() or not v.isprintable():
            return self.bad(where, "a command is one line of plain keyboard characters")
        line = v.strip()
        if "<hidden>" in line:
            return self.bad(where, f"\"<hidden>\" is not a value anyone can type. Use one of {', '.join(SECRETS)}")
        if holds_secret(line, True, self.names):
            return self.bad(where, f"it holds what looks like a real key or password. Use one of {', '.join(SECRETS)}")
        if re.match(r"mgmt_cli\b", line) and re.search(r"\s(-p|--password|-s|--session-id|--session-file)\b", line):
            return self.bad(where, "leave the login out of it: mgmt_cli asks for the password by itself")
        if any(not _PLACEHOLDER.fullmatch(p) for p in re.findall(r"<[^>]*>?", line)):
            return self.bad(where, "write a placeholder in capitals and dashes, such as <NEW-KEY>")
        whole = self.platform[device]["uses"].get("vpn", {}).get("supplied")
        if len(line) > MAX_COMMAND and line != whole:
            return self.bad(where, f"it has {len(line)} characters, and the limit is {MAX_COMMAND}")
        if _APPLIES.search(line):
            return self.bad(where, "the plan is for the engineer to carry out by hand")
        base, keeps = _shown_commands(self.platform[device])
        if base and not keeps and line.startswith(base):
            if line != whole:
                return self.bad(where, f"without its filter this command prints whole log entries. Use it word for word: {whole}")
        elif base and re.match(re.escape(base).replace(r"\ ", r"\s+"), line):
            m = re.search(r"\| grep '([^']+)'$", line)
            if not m or not set(m.group(1).split("\\|")) <= keeps:
                return self.bad(where, f"without its filter this command prints session keys. Keep only {', '.join(sorted(keeps))}")
        return line

    def step(self, v, section, n):
        where = f"{section} step {n}"
        v = v if isinstance(v, dict) else {}
        device, check = v.get("device"), v.get("check")
        out = {"device": device, "check": check, "do": self.text(v.get("do"), where), "commands": [],
               "expect": self.text(v.get("expect"), f"{where}, expect", required=section == "post_check" or check in (
                   FRAGMENTATION, CLIENTS, REMOTE_USERS, FAR_END)), "undoes": []}
        if device not in self.ends:
            self.bad(where, f"device is not one of: {', '.join(self.ends)}")
            return out
        if check is not None and BELONGS.get(check if isinstance(check, str) else None) != section:
            self.bad(where, f"check {fd._short(check)} does not belong in {section}")
        commands = v.get("commands", [])
        if not isinstance(commands, list):
            self.bad(where, "commands is a list, one line of text each")
            commands = []
        lines = [self.command(c, device, f"{where}, command {i}") for i, c in enumerate(commands, 1)]
        out["commands"] = [ln for ln in lines if ln]
        self._quotes(v.get("sources"), device, where)
        if section == "rollback":
            undoes = v.get("undoes", [])
            if isinstance(undoes, list) and all(type(i) is int for i in undoes):
                out["undoes"] = undoes
            else:
                self.bad(where, "undoes is a list of action step numbers")
        return out

    def _quotes(self, given, device, where):
        """Check a step's vendor quotes. A checked one serves every command of the same platform."""
        if not given:
            return
        problems = []
        got = self.vendor(device).answer({"answer": "command", "sources": given}, where, problems)
        self.problems += problems
        rows = self.sources.setdefault(id(self.platform[device]), {})
        for s in got["sources"]:
            rows.setdefault((s["url"], s["quote"]), s)

    # ---------- the whole ----------
    def _need(self, steps, check, names, why):
        there = {s["device"] for s in steps[BELONGS[check]] if s["check"] == check}
        for n in names:
            if n not in there:
                self.bad(BELONGS[check], f"no step for {n} with check \"{check}\": {why}")

    def covers(self, steps):
        names, vpn = list(self.ends), self.use == "vpn"
        self._need(steps, OOB, names, "a way in that does not use this connection, tested before anything changes")
        if steps["action"]:
            self._need(steps, BACKUP, names, "a copy of today's config, saved off the device before anything changes")
        self._need(steps, NEGOTIATED, names, "the command that proves post-quantum was negotiated")
        for check, why in ((REKEY, "the same proof after the next rekey"),
                           (NOT_BACK, "what to do when the connection does not come back")):
            if (vpn or check != REKEY) and not any(s["check"] == check for s in steps[BELONGS[check]]):
                self.bad(BELONGS[check], f"no step with check \"{check}\": {why}")
        changed = {s["device"] for s in steps["action"]}
        for n, e in self.ends.items():
            if not e["set"][self.method] and n not in changed:
                self.bad("action", f"no step for {n}, which does not have this set up yet")
        if self.far_end:
            self._need(steps, FAR_END, names, f"this audit could not check the far end, {self.far_end}, so whoever runs it has to "
                                              "confirm that it can use the same method, and agree when to change")
            if self.method != "stopgap" and steps["action"]:
                self._need(steps, FALLBACK_OFF, names, "the far end turns the older method off, and the VPN is proved again without it")
        if vpn and steps["action"]:
            self._today(steps)
        if self.use in TOOLS:
            self._need(steps, CLIENTS, names, "the engineer's clients and tools can use the new method")
        self._ssh_methods(steps)
        self._fragmentation(steps)
        self._proof(steps)
        self._undone(steps)

    def _today(self, steps):
        """What the VPN does before the change: its live state, and a ping, which can fail for reasons of its own."""
        rows = [s for s in steps["pre_check"] if s["check"] == TODAY]
        if not any(self._sets(s, r"\bping\b") and any(self._proves(c, s["device"]) for c in s["commands"]) for s in rows):
            self.bad("pre_check", f"no step with check \"{TODAY}\" that holds the live proof command and a ping through the VPN")

    def _proves(self, command, device):
        """Whether a command reads the live session."""
        return command.split(" | ")[0].lower() in [c.split(" | ")[0] for c in proof_commands(self.platform[device], self.use)]

    def _sets(self, step, rx):
        """Whether a step has a command that reads like rx."""
        return any(re.search(rx, " ".join(c.split()), re.I) for c in step["commands"])

    def _fragmentation(self, steps):
        """ML-KEM makes IKEv2 messages too big for one packet: each end is checked first, and turned on where it is off."""
        for n, e in self.ends.items() if self.use == "vpn" else ():
            pq, saved = self.platform[n]["uses"][self.use].get("pq_lines"), e["ikev2_fragmentation"]
            mine = [(i, s) for i, s in enumerate(steps["action"], 1) if s["device"] == n]
            adds = [i for i, s in mine if pq and self._sets(s, pq)]
            if not adds and (self.method == "stopgap" or not steps["action"]):
                continue
            self.on_first[n] = saved["state"]
            self._need(steps, FRAGMENTATION, [n], "ML-KEM needs IKEv2 fragmentation, so look at it before the change")
            for i, s in enumerate(steps["pre_check"], 1):
                if s["device"] == n and s["check"] == FRAGMENTATION and not self._sets(
                        s, (self.facts[n].get("fragmentation") or {}).get("shows", "fragment")):
                    self.bad(f"pre_check step {i}", f"it needs a command that shows the setting: {saved['check_with']}")
            if not (rx := self.facts[n].get("fragmentation")) or rx.get("no_setting"):
                continue
            for i, s in mine:
                if self._sets(s, rx["is_off"]):
                    self.bad(f"action step {i}", "it turns IKEv2 fragmentation off, and ML-KEM needs it")
            on = next((i for i, s in mine if self._sets(s, rx["is_on"])), None)
            if saved["state"] != OFF:
                continue
            if on is None:
                self.bad("action", f"IKEv2 fragmentation is off in the saved config of {n}, and ML-KEM needs it. "
                                   f"Add: {rx['turn_on']}")
            elif adds and on > adds[0]:
                self.bad(f"action step {on}", f"turn IKEv2 fragmentation on at {n} before or with ML-KEM (action step {adds[0]})")
            if on and not any(on in s["undoes"] and self._sets(s, rx["is_off"]) for s in steps["rollback"]):
                self.bad("rollback", f"nothing takes back the IKEv2 fragmentation of action step {on}. Add: {rx['turn_off']}")

    def _ssh_methods(self, steps):
        """The new SSH method goes beside the older ones, so nobody who logs in today is locked out."""
        for n, e in self.ends.items():
            rx = self.facts[n].get("ssh_list")
            if self.use != "ssh" or not rx:
                continue
            today = now = e["ssh_methods_today"]
            for i, s in enumerate(steps["action"], 1):
                if s["device"] != n or not self._sets(s, rx["command"]):
                    continue
                now = _ssh_after(s["commands"], rx["command"], now)
                if now is None:
                    continue
                if all(_NEW_SSH.search(x) for x in now):
                    self.bad(f"action step {i}", "it removes every older SSH method, so a client or tool that can't use the "
                                                 "new one is locked out. Put the new one first and keep the older ones. "
                                                 "Removing them is a separate later change")
                elif gone := [x for x in today or [] if x not in now]:
                    self.bad(f"action step {i}", f"it leaves out {', '.join(gone)}, which the device offers today. Keep it in "
                                                 "this change, after the new method. Removing it is a separate later change")

    def _proof(self, steps):
        for n, platform in self.platform.items():
            cfg = platform["uses"][self.use]
            live = [c.split(" | ")[0] for c in proof_commands(platform, self.use)]
            mine = [(i, s) for i, s in enumerate(steps["post_check"], 1) if s["device"] == n and s["check"] in (NEGOTIATED, REKEY, FALLBACK_OFF)]
            for i, s in mine:
                self._renewed(s, f"post_check step {i}")
                said = [c.lower() for c in s["commands"]]
                if live and not any(c.startswith(x) for c in said for x in live):
                    self.bad(f"post_check step {i}", f"the proof has to come from live output: {' or '.join(live)}")
                elif not live and (not said or all(_reads_config(c, cfg, platform) for c in said)):
                    self.bad(f"post_check step {i}", "the proof has to show what a live session negotiated, not what is configured")
            if live and mine and self.method != "stopgap":
                for x in live:
                    if not any(c.lower().startswith(x) for _, s in mine for c in s["commands"]):
                        self.bad("post_check", f"{n} also needs {x}: each command shows one of the two key exchanges")

    def _renewed(self, step, where):
        """The first data tunnel of a new session never shows its own ML-KEM, so it is made again before both lines are read."""
        rx = self.facts[step["device"]].get("new_session")
        if not rx or step["check"] == NEGOTIATED or self.method == "stopgap":
            return
        at = [i for i, c in enumerate(step["commands"]) if re.search(rx["clears"], c, re.I)]
        if at and not any(re.search(rx["renews"], c, re.I) for c in step["commands"][at[-1]:]):
            self.bad(where, f"after the VPN is cleared, the first data tunnel still says no. Add {rx['add']} before the proof")

    def _undone(self, steps):
        done, undone = steps["action"], set()
        for i, s in enumerate(steps["rollback"], 1):
            for k in s["undoes"]:
                if not 1 <= k <= len(done):
                    self.bad(f"rollback step {i}", f"there is no action step {k}")
                elif done[k - 1]["device"] != s["device"]:
                    self.bad(f"rollback step {i}", f"action step {k} is on {done[k - 1]['device']}, not on {s['device']}")
                else:
                    undone.add(k)
        for k in range(1, len(done) + 1):
            if k not in undone:
                self.bad("rollback", f"nothing undoes action step {k}")

    def supported(self, steps, methods):
        """The action holds only what this method and these ends allow, and it does turn the method on."""
        for n, e in self.ends.items():
            platform, mine = self.platform[n], [(i, c) for i, s in enumerate(steps["action"], 1) if s["device"] == n
                                                for c in s["commands"]]
            pq = platform["uses"][self.use].get("pq_lines")
            first = platform["uses"][self.use].get("first_exchange_on") or pq
            for i, c in mine:
                old = [k for k, rx in (platform.get("older_methods") or {}).items() if re.search(rx, c, re.I)]
                if old:
                    self.bad(f"action step {i}", f"{', '.join(old)} is not standardized ML-KEM")
                if self.use == "vpn" and self.method == "stopgap" and pq and re.search(pq, c, re.I) and e["can"]["post-quantum"][0] != "yes":
                    self.bad(f"action step {i}", f"{n} can't do ML-KEM, so the stopgap can't turn it on")
                if self.method != "stopgap" and "stopgap" not in methods and re.search(r"\bppk\b", c, re.I):
                    self.bad(f"action step {i}", "the report does not show that both ends support a post-quantum pre-shared key")
            if e["set"][self.method] or self.use != "vpn":
                continue
            if self.method == "stopgap" and not any("<NEW-KEY>" in c for _, c in mine):
                self.bad("action", f"no command on {n} sets the new key (<NEW-KEY>)")
            if self.method != "stopgap" and pq and not e["first_exchange_set"] and not any(re.search(first, c, re.I) for _, c in mine):
                self.bad("action", f"no command on {n} turns on a standardized ML-KEM group")
            for x in e["needs_too"] if self.method != "stopgap" else ():
                if not any(re.search(x["pattern"], c, re.I) for _, c in mine):
                    self.bad("action", f"{n}: ML-KEM does not work there without {x['say']}. Add its command")
            data = platform["uses"][self.use].get("data_tunnel_on")
            if self.method != "stopgap" and data and not e["data_tunnel_set"] and not re.search(data, "\n".join(c for _, c in mine), re.I):
                self.bad("action", f"{n}: only the first key exchange would get ML-KEM. The data tunnel needs its own line")

    def upgrades(self, given, steps):
        """[{device, from, to, checked, source}]: each upgrade that has to come first, and its release."""
        given, out = given if isinstance(given, dict) else {}, []
        for n in given:
            if n not in self.ends:
                self.bad("upgrades", f"{fd._short(n)} is not one of: {', '.join(self.ends)}")
        for n, e in self.ends.items():
            state, _, first = e["can"][self.method]
            row = given.get(n)
            if first is None and row is None:
                continue
            row = row if isinstance(row, dict) else {}
            to = row.get("release")
            if not releases.is_release(to):
                self.bad("upgrades", f"{n} needs an upgrade first. Name its release: {first} or later" if first else
                         f"{n} needs a release number")
            elif first and releases.older(to, first):
                self.bad("upgrades", f"{n}: release {to} does not have it. {first} is the first one that does")
            elif releases.older(e["release"], to) is not True:
                self.bad("upgrades", f"{n}: release {to} is not newer than {e['release']}")
            else:
                checked = True
                if not (first and releases.same(to, first)):
                    problems = []
                    checked = self.vendor(n).answer({"answer": to, "sources": row.get("sources")}, f"upgrades, {n}", problems,
                                                    release=True)["checked"]
                    self.problems += problems
                out.append({"device": n, "from": e["release"], "to": to.strip(), "checked": checked})
        ups = {u["device"] for u in out}
        self._need(steps, UPGRADE, ups, "the upgrade that has to come first")
        self._remote_users(ups, steps)
        first_change = next((i for i, s in enumerate(steps["action"]) if s["check"] != UPGRADE), len(steps["action"]))
        for i, s in enumerate(steps["action"]):
            if s["check"] == UPGRADE and i > first_change:
                self.bad(f"action step {i + 1}", "an upgrade comes before every other action")
            if s["check"] == UPGRADE and s["device"] not in ups and s["device"] in self.ends:
                self.bad(f"action step {i + 1}", f"name the release for {s['device']} in upgrades")
        return out

    def _remote_users(self, upgraded, steps):
        """An upgrade that can take a remote access VPN away is checked first, on each device where it is in use or not known."""
        for n in [n for n in self.ends if n in upgraded and self.ends[n]["before_upgrade"]]:
            facts = self.platform[n]["before_upgrade"]
            self._need(steps, REMOTE_USERS, [n], f"the upgrade can take {facts['what']} away, so look at who uses it first")
            for i, s in enumerate(steps["pre_check"], 1):
                if s["device"] == n and s["check"] == REMOTE_USERS and not self._sets(s, facts["command"]):
                    self.bad(f"pre_check step {i}", f"it needs a command that shows {facts['what']}: "
                                                    f"{' or '.join(facts['check_with'])}")

    def _own(self, command, device):
        """Whether this skill supplies the command itself, to look at a session or at fragmentation. Its filter may differ."""
        supplied = proof_commands(self.platform[device], self.use) + [(self.facts[device].get("fragmentation") or {}).get("check_with")]
        return command.split(" | ")[0] in [c.split(" | ")[0] for c in supplied if c]

    def mark(self, steps):
        """Give each command its source, or mark it unverified. A check this skill supplies is marked as its own, and a line that
        only moves around in the config gets no mark: it sets nothing. Returns (sources shown, unverified)."""
        shown, unverified = [], []
        named = {m.group(1) for rows in steps.values() for s in rows for c in s["commands"]
                 if (m := re.match(r"edit \"?([^\"]+)\"?$", c)) and not _GROUP.match(m.group(1))}
        names = self.names | named          # the entries it edits, such as a phase 2 name the report does not hold
        for section, rows in steps.items():
            late = section == "rollback" or section == "post_check" and bool(steps["action"])   # its first proof follows a change
            for n, s in enumerate(rows, 1):
                last, saved = None, {r["text"] for r in self.ends[s["device"]]["evidence"]} if section == "rollback" else set()
                known = list(self.sources.get(id(self.platform[s["device"]]), {}).values())
                marked = []
                for c in s["commands"]:
                    fits = sorted((x for x in known if shown_by(c, x["quote"], names)), key=lambda x: not x["checked"])
                    src = next((x for x in fits if x is last and x["checked"] == fits[0]["checked"]), fits[0]) if fits else None
                    last = src or last                      # one sample config shows the lines that follow each other
                    if src and (not src.get("shows") or _PQ_WORD.search(c) and not _PQ_WORD.search(src["shows"])):
                        src["shows"] = c
                    if src and src not in shown:
                        shown.append(src)
                    ok = bool(src and src["checked"])
                    own = not ok and self._own(c, s["device"])
                    before = not ok and c in saved          # the rollback puts back what the device has today
                    ok = ok or own or before or bool(re.match(self.facts[s["device"]].get("moves") or r"(?!)", c))
                    proof, wait = self.use == "vpn" and section != "pre_check" and self._proves(c, s["device"]), None
                    if proof and (late or marked and not self._proves(marked[-1]["text"], s["device"])):
                        late, wait = False, WAIT
                    marked.append({"text": c, "wait": wait, "source": shown.index(src) + 1 if src else None, "verified": ok, "own": own, "before": before})
                    if not ok:
                        unverified.append({"device": s["device"], "step": f"{section} step {n}", "command": c, "why":
                                           "the vendor page could not be opened" if src else
                                           "no vendor quote in the plan shows this command"})
                s["commands"] = marked
        return shown, unverified


def _reads_config(command, cfg, platform):
    """Whether a command shows settings and not a session: a saved config command, or any FortiOS show."""
    return command in [c.lower() for c in cfg["commands"]] or bool(re.match(r"sh\w*\s+(run|start)", command)) or \
        bool(platform.get("hides_defaults") and re.match(r"show\b", command))


# ---------- how long it prints ----------
def _wrapped(text, width):
    return -(-len(text) // width) if text else 0


def _step_lines(s):
    return (_wrapped(s["do"] or "", 88) + sum(_wrapped(c["text"], 88) + bool(c["wait"]) for c in s["commands"]) + bool(s["commands"]) + (s["check"] == FALLBACK_OFF)
            + _wrapped(s["expect"] or "", 80) + 0.5)


def too_long(steps, sources, most):
    """None, or why the plan is too long and what to cut, longest first."""
    size = {k: sum(map(_step_lines, rows)) for k, rows in steps.items()}
    total = math.ceil(sum(size.values()) + 2 * len(sources))
    if total <= most:
        return None
    longest = sorted(((_step_lines(s), k, n) for k, rows in steps.items() for n, s in enumerate(rows, 1)), reverse=True)[:3]
    return (f"length: the plan prints as about {total} lines, and the limit is {most}. Cut {total - most} "
            "or more. Longest steps: " + ", ".join(f"{k} step {n} ({round(x)} lines)" for x, k, n in longest) + ". By section: "
            + ", ".join(f"{k} {round(v)}" for k, v in size.items()) + f", sources {2 * len(sources)}. Leave out commands that repeat "
            "another check, output nobody has to compare, and any step that is not needed for this change")


def check(doc, head, methods, ends, devices, platforms, vendor):
    """(the checked plan, problems). Any problem means no plan is written."""
    if not isinstance(doc, dict):
        return None, ["the plan file must be one mapping (references/plan-file.md)"]
    if doc.get("item") != head["key"]:
        return None, [f"the plan file is for item {fd._short(doc.get('item'))}, not {head['key']}: write it for this item"]
    if doc.get("method") not in methods:
        return None, [f"method {fd._short(doc.get('method'))} is not one of: {', '.join(methods)}"]
    c = _Check(head, doc["method"], ends, devices, platforms, vendor)
    outage = c.text(doc.get("outage"), "outage")
    steps = {}
    for section in SECTIONS:
        rows = doc.get(section)
        if rows == [] and section == "action" and all(e["set"][c.method] for e in ends):
            pass                            # set up on every end already: the plan only proves it
        elif not isinstance(rows, list) or not rows:
            c.bad(section, "it needs at least one step")
            rows = []
        steps[section] = [c.step(v, section, n) for n, v in enumerate(rows, 1)]
    if c.problems:                          # the checks below read whole steps
        return None, c.problems
    c.covers(steps)
    c.supported(steps, methods)
    ups = c.upgrades(doc.get("upgrades"), steps)
    sources, unverified = c.mark(steps)
    if long := too_long(steps, sources, limit(ends, head.get("far_end"))):
        c.problems.append(long)
    if c.problems:
        return None, c.problems
    words = " ".join([outage] + [s["do"] + " " + (s["expect"] or "") + " " + " ".join(x["text"] for x in s["commands"])
                                 for rows in steps.values() for s in rows])
    return {"method": doc["method"], "outage": outage, "steps": steps, "upgrades": ups, "sources": sources,
            "unverified": unverified, "ends": list(c.ends),
            "before_upgrade": [c.ends[u["device"]]["before_upgrade"] for u in ups if c.ends[u["device"]]["before_upgrade"]],
            "fragmentation": bool(c.on_first), "fragmentation_off": [n for n in c.on_first if c.on_first[n] == OFF],
            "key": doc["method"] == "stopgap" or bool(re.search(r"<(NEW|OLD)-KEY>|\b(shared|secret|new) key\b", words)),
            "fill_in": sorted({p for p in _PLACEHOLDER.findall(words) if p not in SECRETS})}, []
