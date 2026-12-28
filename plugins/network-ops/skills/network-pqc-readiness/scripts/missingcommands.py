# ============================================================
# Script:       missingcommands.py
# Purpose:      The read-only commands whose output the snapshot lacks. The model names them in the
#               findings file ('commands'); this module turns them into one question with the exact
#               commands per device, runs them on a yes through network-snapshot's own runner, and
#               keeps what was run, declined, refused or not run, so nothing is asked twice in one
#               audit.
# Usage:        audit = missingcommands.Audit(folder, repo)
#               ask, problems = audit.plan(findings_doc, covered_devices)
#               audit.question(ask)                       # {"status": "question", ...}
#               audit.run(covered_devices)                # the user said yes
#               audit.decline()                           # the user said no
#               audit.report(covered_devices)             # {ran, declined, refused, not_run}
# Author:       G Talks Tech
# Notes:        Never connects to a device: network-snapshot does (lib/askedcommands), and it checks
#               every command again. Only what the last question showed can run. One audit runs from
#               a first pass to its report; a new full snapshot also starts a new one, because it
#               removes the output of asked commands.
#               network-snapshot commits what it saves, so commands that print keys are refused here.
# ============================================================
import json
from pathlib import Path

import pluginlib
import askedcommands
import snapshotage
from snapshotfiles import is_current, slug

FILE = "asked-commands.json"
SNAPSHOT_SCRIPT = pluginlib.LIB.parent / "skills" / "network-snapshot" / "scripts" / "snapshot.py"
YES, NO = "--run-missing", "--skip-missing"
SAVED, DECLINED, REFUSED, NOT_RUN = RESULTS = ("ran", "declined", "refused", "not_run")

KEYS = "its output can hold keys, and network-snapshot would commit it"
CONFIG = ("the config is already saved, with secret values hidden: read that file. To see defaults, spell it out: "
          "show running-config all")
# Each word also matches when it is shortened, as the device would take it. FortiOS prints the tunnel's
# encryption keys (a user's paste of 'get vpn ipsec tunnel name':
# https://community.fortinet.com/t5/Support-Forum/show-phase-2-status-up-down-fortigate-200F-v7-4-8/m-p/420509);
# the Cisco lines are a precaution, not read on a vendor page.
BLOCKED = [("show key chain", KEYS), ("show crypto isakmp key", KEYS), ("get vpn ipsec tunnel", KEYS),
           ("show running-config", CONFIG), ("show startup-config", CONFIG), ("show configuration", CONFIG),
           ("show derived-config", CONFIG), ("show archive", CONFIG), ("show tech-support", CONFIG)]
SPELLED_OUT = ("show running-config", "show startup-config")    # network-snapshot hides their secrets
# Which VPNs are up and what they negotiated changes on its own: network-snapshot keeps it as device
# state, out of git. Any shorter or longer form becomes the one it collects and vpnproof reads.
VPN_STATUS = {"show crypto ikev2 sa": "show crypto ikev2 sa detail", "show crypto ipsec sa": "show crypto ipsec sa detail"}
TUNNEL_SUMMARY = "get vpn ipsec tunnel summary"                 # names and counters only


def _means(words, command):
    """True when the words are this command, each spelled out or shortened, with or without more after it."""
    want = command.split()
    return len(words) >= len(want) and all(w.startswith(g) for g, w in zip(words, want))


def usable(command):
    """The exact command that would run. Raises ValueError with the reason when it never may."""
    cmd = askedcommands.runnable(command)
    words = cmd.lower().split()
    if " ".join(words[:2]) in SPELLED_OUT or _means(words, TUNNEL_SUMMARY):
        return cmd
    for status, collected in VPN_STATUS.items():
        if _means(words, status):
            return collected
    for blocked, why in BLOCKED:
        if _means(words, blocked):
            raise ValueError(f"refused, {why}: {cmd!r}")
    return cmd


# ---------- the permission that fixes a refusal ----------
# FortiOS access groups by the config section a command reads, with the words of the CLI reference:
# https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/309990135/config-system-accprofile
FORTIGATE_GROUPS = {"vpn": "vpngrp", "system": "sysgrp", "user": "authgrp", "firewall": "fwgrp", "log": "loggrp",
                    "wireless-controller": "wifi", "switch-controller": "wifi"}


def _permission(platform, command, level):
    """(why the device refused it, the permission that fixes it), as far as the refusal tells."""
    if platform == "cisco_ios":
        same = "IOS answers the same way for a command it does not have and one this account may not run"
        if level == 15:
            return (f"{same}. The account was at privilege 15 at the last snapshot, so the device most likely does not "
                    "have it", "none at privilege 15, unless a TACACS+ server authorizes commands: then allow it there")
        return same, (f"privilege exec level {level or '<the level of the snapshot account>'} {command} (this also moves "
                      "the shorter forms of the command, such as show, to that level)")
    if platform == "fortinet":
        verb, *rest = [w for w in command.lower().split() if w != "full-configuration"]
        group = FORTIGATE_GROUPS.get(rest[0] if rest else "")
        return ("FortiOS refused it: the account's admin profile does not allow it, or this release does not have it",
                f"in the account's admin profile (config system accprofile): set cli-{verb} enable, and "
                + (f"set {group} read" if group else "read access to the group this section belongs to"))
    return "the device refused it: not supported, or not allowed for this account", "the right to run this command"


# ---------- one audit's questions and answers ----------
def _rows(v):
    """The saved rows that are whole: device, command and uses."""
    return [r for r in v if isinstance(r, dict) and isinstance(r.get("device"), str) and isinstance(r.get("command"), str)
            and isinstance(r.get("uses"), list)] if isinstance(v, list) else []


def _key(row):
    return row["device"], slug(row["command"])      # one output file is one command


def _by_device(rows):
    out = {}
    for r in rows:
        e = out.setdefault(r["device"], {"device": r["device"], "commands": [], "uses": []})
        e["commands"].append(r["command"])
        e["uses"] += [u for u in r["uses"] if u not in e["uses"]]
    return list(out.values())


class Audit:
    """What this audit asked and what came of it, kept in the readiness folder between passes."""

    def __init__(self, folder, repo):
        self.path, self.repo = Path(folder) / FILE, Path(repo)
        last = snapshotage.last_report(repo) or {}
        self.snapshot, self.privilege = last.get("taken"), last.get("privilege") or {}
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = None
        if not isinstance(doc, dict) or doc.get("snapshot") != self.snapshot:
            doc = {}
        self.finished = bool(doc.get("finished"))
        self.open = _rows(doc.get("open"))
        self.answered = [r for r in _rows(doc.get("answered")) if r.get("result") in RESULTS]

    def _save(self, **more):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({
            "about": "the read-only commands this audit asked to run, and the user's answers; written by readiness.py",
            "snapshot": self.snapshot, "finished": self.finished, "open": self.open, "answered": self.answered,
            **more}, indent=1), encoding="utf-8")

    def begin(self):
        """A first pass: a new audit when the last one reached its report, which keeps only the output
        already saved. An unanswered question is dropped; it is asked again, with its commands, when an
        answer still needs them."""
        if self.finished:
            self.answered = [r for r in self.answered if r["result"] == SAVED]
        self.finished, self.open = False, []
        self._save()

    def finish(self):
        self.finished, self.open = True, []
        self._save()

    def plan(self, doc, covered):
        """([rows to ask about], [rejections]) from the findings file's 'commands'. A command that was
        already answered in this audit is left out; one whose output is saved is rejected."""
        by_name = {d["name"]: d for d in covered}
        answered = {_key(r) for r in self.answered}
        ask, problems = {}, []
        for f in doc.get("findings") or [] if isinstance(doc, dict) and isinstance(doc.get("findings"), list) else []:
            d = by_name.get(f.get("device")) if isinstance(f, dict) and isinstance(f.get("device"), str) else None
            use, commands = (f.get("use"), f.get("commands")) if d else (None, None)
            if commands is None or use not in [a["use"] for a in d["answer_for"]]:
                continue
            if not isinstance(commands, list):
                problems.append({"device": d["name"], "use": use, "reason": "commands must be a list of show commands"})
                continue
            for c in commands:
                try:
                    if not isinstance(c, str):
                        raise ValueError(f"refused, not a command: {c!r}")
                    row = {"device": d["name"], "command": usable(c), "uses": [use]}
                except ValueError as e:
                    problems.append({"device": d["name"], "use": use, "reason": f"commands: {e}"})
                    continue
                live = d["live_files"].get(slug(row["command"]))
                if live["why_not"] is None if live else is_current(Path(d["folder"]) / slug(row["command"])):
                    problems.append({"device": d["name"], "use": use, "reason": (
                        f"commands: the output of '{row['command']}' is already saved in {slug(row['command'])}. Read it, "
                        "answer from it, and leave the command out")})
                elif _key(row) not in answered:
                    seen = ask.setdefault(_key(row), row)
                    seen["uses"] += [use] if use not in seen["uses"] else []
        return sorted(ask.values(), key=lambda r: r["device"]), problems

    def question(self, ask):
        """Keep the commands the question shows (a yes runs exactly these) and return the question."""
        self.finished, self.open, devices = False, ask, _by_device(ask)
        self._save()
        listing = "; ".join(f"{e['device']}: " + ", ".join(f"'{c}'" for c in e["commands"]) for e in devices)
        return {"status": "question", "question": (
                    "Some answers need output the snapshot does not have. Run these read-only commands now through "
                    f"network-snapshot and save their output in the snapshot repo? {listing}. Answer yes or no."),
                "answers": {"yes": YES, "no": NO}, "commands": devices,
                "how": "ask the user this question word for word, with every command and device, then run the same "
                       "command again with the flag of their answer added, once. Nothing runs without a yes."}

    def _settle(self, row, result, **more):
        self.answered.append({**{k: row[k] for k in ("device", "command", "uses")}, "result": result, **more})

    def decline(self):
        """The user said no. Returns how many commands that settles."""
        n = len(self.open)
        for r in self.open:
            self._settle(r, DECLINED)
        self.open = []
        self._save()
        return n

    def run(self, covered):
        """The user said yes: network-snapshot runs the commands the question showed, on this run's
        devices only. Returns the rows it settled; [] when no question was open for these devices."""
        platforms, before = {d["name"]: d["platform"] for d in covered}, len(self.answered)
        todo = []
        for r in [r for r in self.open if r["device"] in platforms]:
            try:                                    # again: the file may have changed since the question
                todo.append({**r, "command": usable(r["command"])})
            except ValueError as e:
                self._settle(r, REFUSED, why=f"never sent: {e}", permission=None)
        self.open = []
        self._save(devices=[{k: e[k] for k in ("device", "commands")} for e in _by_device(todo)])
        if todo:
            got = askedcommands.run(SNAPSHOT_SCRIPT, self.repo, self.path)
            self._sort(todo, got["report"] or {}, got["error"], platforms)
        self._save()
        return self.answered[before:]

    def _sort(self, rows, rep, stopped, platforms):
        """Give each command its result from network-snapshot's report."""
        failures = {f.get("device"): f.get("error") for f in rep.get("failures") or []}
        blocked = {(r.get("device"), r.get("command")): r.get("error") for r in rep.get("refused") or []}
        for r in rows:
            name, cmd = r["device"], r["command"]
            files = {s["command"]: s["file"] for s in (rep.get("saved") or {}).get(name) or []}
            errors = {e["cmd"]: e["error"] for e in (rep.get("command_errors") or {}).get(name) or []}
            if cmd in files:
                self._settle(r, SAVED, file=files[cmd])
            elif cmd in ((rep.get("rejected") or {}).get(name) or []):
                why, permission = _permission(platforms[name], cmd, self.privilege.get(name))
                self._settle(r, REFUSED, why=why, permission=permission)
            elif (name, cmd) in blocked:
                self._settle(r, REFUSED, why=f"never sent: {blocked[name, cmd]}", permission=None)
            else:
                self._settle(r, NOT_RUN, why=stopped or errors.get(cmd) or failures.get(name)
                             or "network-snapshot reported no result")

    def report(self, covered):
        """{ran, declined, refused, not_run}: this audit's commands on this run's devices."""
        names = {d["name"] for d in covered}
        return {k: [{x: v for x, v in r.items() if x != "result"} for r in self.answered
                    if r["result"] == k and r["device"] in names] for k in RESULTS}

    def output_of(self, device):
        """[{command, file, uses}] of the asked output saved for one device, for the model to read."""
        return [{k: r[k] for k in ("command", "file", "uses")} for r in self.answered
                if r["result"] == SAVED and r["device"] == device["name"]
                and (r["file"] in device["live_files"] or is_current(Path(device["folder"]) / r["file"]))]
