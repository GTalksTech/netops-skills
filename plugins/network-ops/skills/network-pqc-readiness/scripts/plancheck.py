# ============================================================
# Script:       plancheck.py
# Purpose:      Check the plan file the model wrote (format: references/plan-file.md). It has to cover
#               every end, prove the negotiation from live output, undo every action, hold no key and stay
#               short. Each command is looked for in the vendor quotes given with it; one that is not there
#               is marked unverified here, never by the model.
# Usage:        plan, problems = plancheck.check(doc, head, methods, ends, devices, platforms, vendor)
# Author:       G Talks Tech
# Notes:        vendor(device) gives a findings._Vendor, so a quote is checked as a finding's quote is:
#               on the page itself, a copy an earlier run kept or a page saved from a browser.
#               A problem never repeats text that looks like a secret.
# ============================================================
import re

import findings as fd
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import releases
from devicefacts.mask import mask
from vpnproof import hide_keys

SECTIONS = {"pre_check": "Pre-check", "action": "Action", "post_check": "Post-check", "rollback": "Rollback"}
OOB, UPGRADE, NEGOTIATED, REKEY, NOT_BACK = CHECKS = ("out_of_band", "upgrade", "negotiated", "after_rekey", "not_back")
BELONGS = {OOB: "pre_check", UPGRADE: "action", NEGOTIATED: "post_check", REKEY: "post_check", NOT_BACK: "rollback"}
MAX_TEXT, MAX_COMMAND = 220, 150            # characters
MAX_LINES = 84                             # printed lines: two A4 or Letter pages in Chromium, header included
LIMIT_TEXT = (f"about two printed pages: {MAX_LINES} lines, counting every command, sentence and source. A sentence has at "
              f"most {MAX_TEXT} characters")
SECRETS = ("<NEW-KEY>", "<OLD-KEY>", "<PASSWORD>")
_PLACEHOLDER = re.compile(r"<[A-Z]+(?:-[A-Z]+)*>")
_PQ_WORD = re.compile(r"kem|kyber|pqc|ppk|addke|ml-?dsa", re.I)
_BLOB = re.compile(r"(?<![\w+/=])(?=[A-Za-z0-9+/=]*[a-z])(?=[A-Za-z0-9+/=]*[A-Z])(?=[A-Za-z0-9+/=]*\d)[A-Za-z0-9+/=]{24,}")
_INTERFACE = re.compile(r"[A-Za-z-]+\d+(?:/\d+)*")
_SAID = re.compile(r"\b(?:key|password|passphrase|secret|psk|ppk)\s*(?:is|to|:|=)\s*[\"']?([^\s\"',;]+)", re.I)
_APPLIES = re.compile(r"network-push|\bclaude\b|\bAI (?:agent|assistant|model)\b|\b(?:I|we) (?:can|will|could) (?:apply|push|run|do)\b"
                      r"|\bI'll\b|\blet me\b", re.I)


def _shown_commands(platform):
    """The filtered command only an engineer may run, split: (the command, the words its filter keeps)."""
    cmd = platform["uses"].get("vpn", {}).get("supplied") or ""
    base, _, rest = cmd.partition(" | ")
    m = re.fullmatch(r"grep '(.+)'", rest)
    return base, set(m.group(1).split("\\|")) if m else set()


def proof_commands(platform, use):
    """What shows the negotiation on this platform, for the first pass. Empty: no command is known."""
    cfg = platform["uses"].get(use) or {}
    return [cfg["supplied"]] if cfg.get("supplied") else list(cfg.get("live_commands") or [])


def must_have(use, names):
    both = " and ".join(names)
    rows = [f"pre_check: a step with check \"{OOB}\" for {both}",
            f"post_check: a step with check \"{NEGOTIATED}\" for {both}, with a command that shows live output"]
    if use == "vpn":
        rows.append(f"post_check: a step with check \"{REKEY}\"")
    return rows + [f"rollback: a step with check \"{NOT_BACK}\", and for each action a step whose undoes names it"]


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
        if raw[0] in "\"<" and not _PQ_WORD.search(raw) or raw in ("|", "<", ">"):
            continue
        value = raw.lower() in own or re.search(r"[A-Z]", raw) or re.fullmatch(r"\d+(\.\d+){3}(/\d+)?", raw)
        if value and not _PQ_WORD.search(raw):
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
        self.platform = {n: platforms[devices[n]["platform"]] for n in self.ends}
        self.names = set(self.ends) | {e["tunnel"] for e in ends if e["tunnel"]}
        self.vendor, self.problems, self.sources = vendor, [], {}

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
        if any(not _PLACEHOLDER.fullmatch(p) for p in re.findall(r"<[^>]*>?", line)):
            return self.bad(where, "write a placeholder in capitals and dashes, such as <NEW-KEY>")
        if len(line) > MAX_COMMAND:
            return self.bad(where, f"it has {len(line)} characters, and the limit is {MAX_COMMAND}")
        if _APPLIES.search(line):
            return self.bad(where, "the plan is for the engineer to carry out by hand")
        base, keeps = _shown_commands(self.platform[device])
        if base and re.match(re.escape(base).replace(r"\ ", r"\s+"), line):
            m = re.search(r"\| grep '([^']+)'$", line)
            if not m or not set(m.group(1).split("\\|")) <= keeps | {"PPK:"}:
                return self.bad(where, f"without its filter this command prints session keys. Keep only {', '.join(sorted(keeps))} "
                                       "and PPK:")
        return line

    def step(self, v, section, n):
        where = f"{section} step {n}"
        v = v if isinstance(v, dict) else {}
        device, check = v.get("device"), v.get("check")
        out = {"device": device, "check": check, "do": self.text(v.get("do"), where), "commands": [],
               "expect": self.text(v.get("expect"), f"{where}, expect", required=section == "post_check"), "undoes": []}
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
        self._need(steps, NEGOTIATED, names, "the command that proves post-quantum was negotiated")
        for check, why in ((REKEY, "the same proof after the next rekey"),
                           (NOT_BACK, "what to do when the connection does not come back")):
            if (vpn or check != REKEY) and not any(s["check"] == check for s in steps[BELONGS[check]]):
                self.bad(BELONGS[check], f"no step with check \"{check}\": {why}")
        changed = {s["device"] for s in steps["action"]}
        for n, e in self.ends.items():
            if not e["set"][self.method] and n not in changed:
                self.bad("action", f"no step for {n}, which does not have this set up yet")
        self._proof(steps)
        self._undone(steps)

    def _proof(self, steps):
        for n, platform in self.platform.items():
            cfg = platform["uses"][self.use]
            live = [c.split(" | ")[0] for c in proof_commands(platform, self.use)]
            mine = [(i, s) for i, s in enumerate(steps["post_check"], 1) if s["device"] == n and s["check"] in (NEGOTIATED, REKEY)]
            for i, s in mine:
                said = [c.lower() for c in s["commands"]]
                if live and not any(c.startswith(x) for c in said for x in live):
                    self.bad(f"post_check step {i}", f"the proof has to come from live output: {' or '.join(live)}")
                elif not live and (not said or all(_reads_config(c, cfg, platform) for c in said)):
                    self.bad(f"post_check step {i}", "the proof has to show what a live session negotiated, not what is configured")
            if live and mine and self.method != "stopgap":
                for x in live:
                    if not any(c.lower().startswith(x) for _, s in mine for c in s["commands"]):
                        self.bad("post_check", f"{n} also needs {x}: each command shows one of the two key exchanges")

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
            if self.method != "stopgap" and pq and not e["first_exchange_set"] and not any(re.search(pq, c, re.I) for _, c in mine):
                self.bad("action", f"no command on {n} turns on a standardized ML-KEM group")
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
        first_change = next((i for i, s in enumerate(steps["action"]) if s["check"] != UPGRADE), len(steps["action"]))
        for i, s in enumerate(steps["action"]):
            if s["check"] == UPGRADE and i > first_change:
                self.bad(f"action step {i + 1}", "an upgrade comes before every other action")
            if s["check"] == UPGRADE and s["device"] not in ups and s["device"] in self.ends:
                self.bad(f"action step {i + 1}", f"name the release for {s['device']} in upgrades")
        return out

    def mark(self, steps):
        """Give each command its source, or mark it unverified. Returns (sources shown, unverified)."""
        shown, unverified = [], []
        for section, rows in steps.items():
            for n, s in enumerate(rows, 1):
                known = list(self.sources.get(id(self.platform[s["device"]]), {}).values())
                marked = []
                for c in s["commands"]:
                    fits = sorted((x for x in known if shown_by(c, x["quote"], self.names)), key=lambda x: not x["checked"])
                    src = fits[0] if fits else None
                    if src and src not in shown:
                        shown.append(src)
                    ok = bool(src and src["checked"])
                    marked.append({"text": c, "source": shown.index(src) + 1 if src else None, "verified": ok})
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
    return (_wrapped(s["do"] or "", 88) + sum(_wrapped(c["text"], 88) for c in s["commands"]) + bool(s["commands"])
            + _wrapped(s["expect"] or "", 80) + 0.5)


def too_long(steps, sources):
    """None, or why the plan is too long and what to cut, longest first."""
    size = {k: sum(map(_step_lines, rows)) for k, rows in steps.items()}
    total = round(sum(size.values()) + 2 * len(sources))
    if total <= MAX_LINES:
        return None
    longest = sorted(((_step_lines(s), k, n) for k, rows in steps.items() for n, s in enumerate(rows, 1)), reverse=True)[:3]
    return (f"length: the plan prints as about {total} lines, and the limit is {MAX_LINES} (two pages). Cut {total - MAX_LINES} "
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
    if long := too_long(steps, sources):
        c.problems.append(long)
    if c.problems:
        return None, c.problems
    words = " ".join([outage] + [s["do"] + " " + (s["expect"] or "") + " " + " ".join(x["text"] for x in s["commands"])
                                 for rows in steps.values() for s in rows])
    return {"method": doc["method"], "outage": outage, "steps": steps, "upgrades": ups, "sources": sources,
            "unverified": unverified, "ends": list(c.ends),
            "key": head["use"] == "vpn" or bool(re.search(r"<(NEW|OLD)-KEY>|\b(shared|secret|new) key\b", words))}, []
