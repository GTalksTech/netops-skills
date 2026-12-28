#!/usr/bin/env python3
# ============================================================
# Script:       lab_check.py
# Purpose:      The bar for "lab-tested" (issue #82): the same check for every platform. It runs the
#               real snapshot command three times against one device:
#                 1. baseline  a snapshot with health output
#                 2. repeat    again with nothing changed: must commit nothing
#                 3. change    again after one deliberate change: must commit that change only
#               and says PASS or FAIL. A failure names the command and shows its output. A pass
#               saves a recording (recordings/<platform>-<version>.json): what the device answered
#               in each pass, clocks and counters included, secret values hidden. The test suite
#               replays every recording through this same check, with no device.
# Usage:        py evals/lab-check/lab_check.py --inventory FILE --device NAME --image TEXT
#                   --version TEXT --expect TEXT [--was TEXT] [--limits FILE]
#                   [--planted FILE] [--hide TEXT] [--wait SECONDS] [--out FOLDER]
#               See README.md here.
# Dependencies: the snapshot command's own (Python 3.9+, netmiko, keyring, pyyaml, git on PATH).
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (evals/lab-check)
# Notes:        Read-only: the snapshot command is the only thing that talks to the device. You make
#               the change, and put it back, yourself. The snapshots go to a throwaway repo that is
#               deleted at the end, so no real snapshot repo or saved setting is touched.
# ============================================================
"""Run the lab check against one device: three snapshots, pass or fail, and a recording."""
import argparse
import contextlib
import datetime as dt
import io
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from unittest import mock

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "plugins" / "network-ops" / "skills" / "network-snapshot" / "scripts"))
import snapshot  # noqa: E402

PASSES = ("baseline", "repeat", "change")
SITE = "bench"
HIDDEN = "<hidden>"
SHOWN = 15              # lines of output shown for one problem
# A short answer that reads like a refusal, in case an untested profile's invalid_markers miss it.
REFUSAL = re.compile(r"\b(invalid|unknown|unrecogni[sz]ed|incomplete|ambiguous|bad) (input|command)|syntax error"
                     r"|permission denied|not (authori[sz]ed|permitted|allowed)|authori[sz]ation failed"
                     r"|command (not found|parse error|authori[sz]ation)", re.I)
REFUSAL_LINES = 6


# ---------- the SSH connection: listened to, or played back ----------

class Listener:
    """A device connection that also keeps every command's answer, as the device gave it."""

    def __init__(self, conn, heard):
        self._conn, self._heard = conn, heard

    def send_command(self, cmd, **kw):
        out = self._heard[cmd] = self._conn.send_command(cmd, **kw)
        return out

    def is_alive(self):
        return self._conn.is_alive()

    def disconnect(self):
        self._conn.disconnect()


class Playback:
    """A device connection that answers from one pass of a recording."""

    def __init__(self, outputs):
        self._outputs = outputs

    def send_command(self, cmd, **kw):
        if cmd not in self._outputs:
            raise LookupError("not in the recording: the profile changed since it was made, "
                              "so run the lab check on a device again")
        return "\n".join(self._outputs[cmd])

    def is_alive(self):
        return True

    def disconnect(self):
        pass


# ---------- the snapshot command ----------

def take_snapshot(repo, connect):
    """Run the snapshot command on the throwaway repo. (report, None) or (None, what it said)."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(snapshot, "connect", connect), \
            mock.patch.object(sys, "argv", ["snapshot.py", "--repo", str(repo), "--health"]), \
            mock.patch.dict(os.environ, {"NETOPS_CONFIG": str(repo.parent / "settings.yaml")}), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            snapshot.main()
        except SystemExit as e:
            return None, f"{err.getvalue()}{e}".strip()
    return json.loads(out.getvalue()), None


def committed_lines(repo):
    """{file name: the lines the last commit removed (-) and added (+)}."""
    def show(*args):
        return snapshot.git(repo, "show", "--format=", "--no-color", "--no-ext-diff", "--no-renames", "--text", *args)
    files = {}
    for path in show("--name-only").splitlines():
        body = show("--unified=0", "--", path).split("\n@@", 1)
        files[Path(path).name] = [l for l in ("@@" + body[-1]).splitlines() if l[:1] in "+-"]
    return files


# ---------- secret values ----------

def secret_values(heard, prof):
    """The secret values in the device's config: the words redaction takes out of it. Used to find
    the same values in output that is not a config."""
    def words(text):
        return Counter(w.strip("\"';,") for w in text.split())
    found = set()
    for text in (heard[c["cmd"]] for c in prof["commands"] if c["redact"] and heard.get(c["cmd"])):
        lines = [l for l in text.splitlines() if "-----" not in l]      # key block markers
        found |= set(words("\n".join(lines))) - set(words(snapshot.redact_text(text, prof)))
        for line in lines:
            found |= set(words(line) - words(snapshot.redact_text(line, prof)))     # counted: a password
                                                                                     # can equal the user name
    # '7' would match everywhere, and stars ('secret *****') are what a device prints instead of a secret
    return {w for w in found if w.strip("*") and not (w.isdigit() and len(w) < 4)}


def secret_pattern(values):
    """One pattern that finds any of the values. A short one counts only as a whole word."""
    ordered = sorted(values, key=len, reverse=True)
    return re.compile("|".join(re.escape(v) if len(v) > 3 else rf"(?<!\w){re.escape(v)}(?!\w)" for v in ordered)
                      or r"(?!)")


def hide(text, values, prof):
    """Output that is safe to print or keep. Every known secret value goes, wherever it is, then the
    shared redaction (ADR 0005) runs on all of it, not only on configs: a log line can hold an old
    secret the config no longer has. Clocks, timers and counters stay."""
    return snapshot.redact_text(secret_pattern(values).sub(HIDDEN, text), prof)


# ---------- the check ----------

class LabCheck:
    """Three passes over one device and what was wrong with them.

    connect(number, prof, params)  the device connection for that pass (0, 1, 2)
    make_change()                  called before the third pass
    expect                         the new text: every added line must hold one, and each must show up
    was                            the old text: every removed line must hold one of these (or of expect)
    planted                        secret values known to be on the device, besides those redaction finds
    limits                         {command: why this image rejects it}
    hidden                         extra texts to treat like secret values in what is kept or shown
    """

    def __init__(self, device, connect, make_change, expect, was, limits, version, credentials=None,
                 planted=(), hidden=(), wait=0, say=lambda text: None):
        self.device = {**device, "site": SITE}
        self.connect, self.make_change, self.say, self.wait = connect, make_change, say, wait
        self.expect, self.was, self.limits, self.version, self.hidden = expect, was, limits, version, set(hidden)
        self.inventory = {"devices": [self.device], **({"credentials": credentials} if credentials else {})}
        self.prof = snapshot.load_profile(device["device_type"])
        self.config_cmd = self.prof["commands"][0]["cmd"]
        self.problems, self.used_limits, self.heard, self.changed = [], {}, [], {}
        self.secrets, self.skipped, self.empty = set(planted), [], []

    def problem(self, what, command=None, lines=()):
        """Keep one problem. The same one in a later pass is not repeated."""
        number = len(self.heard) - 1
        lines = self.clean("\n".join(lines)).splitlines()
        if not any((p["what"], p["command"]) == (what, command) for p in self.problems):
            self.problems.append({"pass": PASSES[number], "what": what, "command": command, "lines": lines})

    def command(self, file_name):
        """The command a committed file came from."""
        return next((c for c in self.heard[-1] if snapshot.slug(c) == file_name), file_name)

    def clean(self, text):
        return hide(text, self.secrets | self.hidden, self.prof)

    def run(self):
        """Run the passes and return the problems; none means the device passed."""
        with tempfile.TemporaryDirectory(prefix="lab-check-") as tmp:
            repo = Path(tmp) / "snapshots"
            repo.mkdir()
            (repo / "inventory.yaml").write_text(yaml.safe_dump(self.inventory), encoding="utf-8")
            for number, name in enumerate(PASSES):
                if name == "repeat" and self.wait:
                    self.say(f"Waiting {self.wait} seconds so clocks and timers move.")
                    time.sleep(self.wait)
                if name == "change":
                    if self.problems:       # already failed: no reason to touch the device
                        break
                    self.make_change()
                self.say(f"Pass {number + 1} of {len(PASSES)}: {name}")
                if not self.one_pass(number, repo):
                    break
        return self.problems

    def one_pass(self, number, repo):
        heard = {}
        self.heard.append(heard)
        report, said = take_snapshot(
            repo, lambda prof, params: Listener(self.connect(number, prof, params), heard))
        self.secrets |= secret_values(heard, self.prof)
        if report is None:
            self.problem("the snapshot command stopped", lines=said.splitlines())
            return False
        for f in report["failures"]:
            self.problem("the device was not read", lines=[f["error"]])
        if report["failures"]:
            return False
        if self.config_cmd not in heard:
            # its secrets are unknown, so nothing else the device said is safe to show
            self.problem("the config could not be read, so the check stopped here", self.config_cmd)
            return False
        self.judge_answers(report, heard)
        self.judge_commit(PASSES[number], report, repo)
        self.judge_secrets(repo)
        return True

    def judge_answers(self, report, heard):
        name = self.device["name"]
        state, health = report["state"][name], report["health"][name]
        for e in report["command_errors"].get(name, []):
            self.problem("the command failed", e["cmd"], [e["error"]])
        # the report's lists, plus the profile's own commands (privilege, vrfs) that it does not list
        rejected = report["unsupported_commands"].get(name, []) + state["rejected"] + health["rejected"]
        rejected += [c for c, out in heard.items() if snapshot.is_unsupported(out, self.prof)]
        for cmd in dict.fromkeys(rejected):
            if cmd in self.limits:
                self.used_limits[cmd] = self.limits[cmd]
            else:
                self.problem("the device rejected this command, and it is not listed as a limit of the image",
                             cmd, heard[cmd].splitlines())
        for cmd, out in heard.items():
            if cmd not in rejected and len(out.split("\n")) <= REFUSAL_LINES and REFUSAL.search(out):
                self.problem("this reads like a rejection the profile does not know: add its text to "
                             "invalid_markers", cmd, out.splitlines())
        if state["invalid_vrfs"]:
            self.problem("a VRF was not read, because its name was refused", lines=state["invalid_vrfs"])
        if report["hosts"].get("error"):
            self.problem("the host table failed", lines=[report["hosts"]["error"]])
        version = re.compile(rf"(?<![\d.]){re.escape(self.version)}(?!\w|\.\d)")
        if not any(version.search(out) for out in heard.values()):
            self.problem(f"the device's output does not show version {self.version}")
        self.skipped = report["skipped_by_when"].get(name, [])
        self.empty = [c for c, out in heard.items() if not out.strip()]

    def judge_commit(self, name, report, repo):
        lines = committed_lines(repo) if report["commit"] and name != "baseline" else {}
        changed = {self.command(f): ls for f, ls in lines.items()}
        if name == "repeat":
            for cmd, ls in changed.items():
                self.problem("this output changed with nothing changed on the device", cmd, ls)
        if name == "change":
            self.changed = changed
            self.judge_change(repo)

    def judge_change(self, repo):
        """The third pass must commit the deliberate change, all of it, and nothing else."""
        def holds(texts, line):         # as a whole word, so Et1 is not found in Et1/7
            return any(re.search(rf"(?<![\w/]){re.escape(t)}(?![\w/]|\.\d)", line) for t in texts)

        for cmd, ls in self.changed.items():
            extra = [l for l in ls if not holds(self.expect if l[0] == "+" else self.expect + self.was, l[1:])]
            if extra:
                self.problem("this output changed beyond the deliberate change", cmd, extra)
        for text in self.expect:
            if not any(l[0] == "+" and holds([text], l[1:]) for ls in self.changed.values() for l in ls):
                self.problem(f"the deliberate change was missed: no added line shows '{text}'")
        if self.config_cmd not in self.changed:
            self.problem("the deliberate change was missed: the config shows no change", self.config_cmd)
        committed = {self.command(p.name) for p in (repo / SITE).rglob("*.txt")}
        for cmd, out in self.heard[-1].items():
            seen = [l for l in out.splitlines() if holds(self.expect, l)]
            if seen and cmd in committed and cmd not in self.changed:
                self.problem("the deliberate change was missed: the device shows it here, the profile hides it",
                             cmd, seen)

    def judge_secrets(self, repo):
        secret = secret_pattern(self.secrets)
        for path in sorted((repo / SITE).rglob("*.txt")):
            leaks = [l for l in path.read_text(encoding="utf-8").splitlines() if secret.search(l)]
            if leaks:
                self.problem("a secret value is in this committed output (if it is an ordinary word, give the "
                             "bench device a secret that is not)", self.command(path.name), leaks)

    def recording(self, image):
        """What a passing run keeps. Everything the device said is cleaned here, before any of it
        can be written."""
        return {"platform": self.device["device_type"], "image": image, "version": self.version,
                "date": dt.date.today().isoformat(), "device": self.device["name"],
                "expect": self.expect, "was": self.was, "limits": self.used_limits,
                "passes": [{"pass": name, "outputs": {cmd: self.clean(out).split("\n") for cmd, out in heard.items()}}
                           for name, heard in zip(PASSES, self.heard)]}


def replay(rec):
    """Put a recording through the same check with no device. Returns the problems."""
    device = {"name": rec["device"], "host": "192.0.2.1", "username": "replay", "device_type": rec["platform"]}
    with mock.patch.dict(os.environ, {"NETOPS_SECRET_REPLAY": "not-used"}):
        return LabCheck(device, lambda number, prof, params: Playback(rec["passes"][number]["outputs"]),
                        lambda: None, rec["expect"], rec["was"], rec["limits"], rec["version"]).run()


# ---------- the command ----------

def read_limits(path):
    """{command: reason} from a YAML file, or from the 'limits' of an earlier recording (.json)."""
    text = Path(path).read_text(encoding="utf-8")
    doc = json.loads(text)["limits"] if str(path).endswith(".json") else yaml.safe_load(text) or {}
    if not isinstance(doc, dict) or not all(isinstance(why, str) and why.strip() for why in doc.values()):
        sys.exit(f"{path}: expected one 'command: reason' per line, each with a reason")
    return doc


def print_problems(problems):
    for p in problems:
        print(f"\n[{p['pass']}] {p['command'] or 'device'}: {p['what']}")
        for line in p["lines"][:SHOWN]:
            print(f"    {line}")
        if len(p["lines"]) > SHOWN:
            print(f"    ... {len(p['lines']) - SHOWN} more lines")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inventory", required=True, help="inventory file that lists the device")
    ap.add_argument("--device", required=True, help="the device's name in the inventory")
    ap.add_argument("--image", required=True, help="the virtual image it runs, by name")
    ap.add_argument("--version", required=True, help="its software version, as the device prints it")
    ap.add_argument("--expect", required=True, action="append", metavar="TEXT",
                    help="new text the deliberate change puts in the output; every added line must hold it")
    ap.add_argument("--was", action="append", default=[], metavar="TEXT",
                    help="text on the lines the change replaces, such as the interface name; every removed "
                         "line must hold it")
    ap.add_argument("--limits", metavar="FILE", help="YAML file, 'command: reason', of commands this image "
                    "can't run; or an earlier recording, to use its list")
    ap.add_argument("--planted", metavar="FILE", help="the secret values you set on the bench device, one per "
                    "line; the check fails if one is in committed output")
    ap.add_argument("--hide", action="append", default=[], metavar="TEXT",
                    help="more text to hide in the recording, such as a home device's MAC address")
    ap.add_argument("--wait", type=int, default=60, metavar="SECONDS",
                    help="wait before the second pass, so clocks and timers move (default 60)")
    ap.add_argument("--out", default=str(HERE / "recordings"), help="where the recording goes")
    a = ap.parse_args(argv)
    if not all(t.strip() for t in a.expect + a.was):
        ap.error("--expect and --was need some text")

    inv = yaml.safe_load(Path(a.inventory).read_text(encoding="utf-8"))
    device = next(({**inv.get("defaults", {}), **d} for d in inv["devices"] if d["name"] == a.device), None)
    if device is None:
        sys.exit(f"no device '{a.device}' in {a.inventory}")
    device.pop("api_credential", None)      # this checks SSH: leave the REST collectors out
    limits = read_limits(a.limits) if a.limits else {}
    planted = Path(a.planted).read_text(encoding="utf-8").split() if a.planted else []

    def say(text):
        print(text, flush=True)

    asked = []

    def ask_for_change():
        asked.append(True)
        say("Make the one deliberate change on the device now. Do not save it.")
        try:
            input("Press Enter when it is made. ")
        except EOFError:
            sys.exit("no one to make the change: the third pass did not run, and nothing was saved")

    connect = snapshot.connect
    check = LabCheck(device, lambda number, prof, params: connect(prof, params), ask_for_change, a.expect,
                     a.was, limits, a.version, credentials=inv.get("credentials"), planted=planted,
                     hidden=a.hide, wait=a.wait, say=say)
    try:
        problems = check.run()
    finally:
        if asked:       # even when the third pass fails or is stopped
            say("If you made the change, put the device back the way it was now.")
    unused = sorted(set(limits) - set(check.used_limits))
    if not problems:
        rec = check.recording(a.image)
        problems = [{**p, "what": f"the recording does not replay: {p['what']}"} for p in replay(rec)]
    if problems:
        print_problems(problems)
        print(f"\nFAIL: {a.device} ({device['device_type']} {a.version}), {len(problems)} problem(s). Nothing was saved.")
        return 1
    path = Path(a.out) / f"{device['device_type']}-{re.sub(r'[^A-Za-z0-9.]+', '-', a.version)}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("\nThe deliberate change, as committed:")
    for cmd, lines in check.changed.items():
        print(f"  {cmd}")
        for line in lines:
            print(f"    {check.clean(line)}")
    if unused:
        print(f"\nListed as limits but not rejected, so left out of the recording: {', '.join(unused)}")
    if check.empty:
        print(f"\nAccepted with no output, so not proven: {', '.join(check.empty)}")
    if check.skipped:
        print(f"\nNot run, the config does not use them: {', '.join(check.skipped)}")
    print(f"\nPASS: {a.device} ({device['device_type']} {a.version}), {len(check.used_limits)} limit(s) of the image."
          f"\nRecording: {path}\nRead it before you commit it.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")    # device output on a console that can't print it all
    sys.exit(main())
