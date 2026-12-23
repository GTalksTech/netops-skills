# ============================================================
# Script:       missingoutput.py
# Purpose:      The read-only commands whose output the snapshot lacks for a vendor's condition
#               (issue #66). The unconfirmed calls with reason 'output missing' name the vendor's
#               check commands; this module turns them into the exact command per device that
#               network-snapshot would run (the check command without its output filter), asks the
#               user once, runs them on yes through network-snapshot's own read-only runner
#               (snapshot.py --run-commands), and offers each command as a permanent snapshot
#               profile addition and as a pre-filled issue for the project.
# Usage:        import missingoutput
#               p = missingoutput.plan(report["unconfirmed"], inventory_devices)
#               missingoutput.question(p)                      # {"status": "question", ...}
#               missingoutput.save_asked(out_dir, p)           # what the user is shown, run only on yes
#               missingoutput.run_yes(snapshot_script, repo, out_dir)      # the yes pass
# Author:       G Talks Tech
# Notes:        Never connects to a device itself: network-snapshot's runner does, and it checks
#               every command again. Only the commands shown to the user run (the saved plan of the
#               pass that asked). A command that is not a plain show, get or display, or that
#               carries a pipe that writes (redirect, tee, append, copy, save, >, ;), is refused
#               here and never handed on. An unattended run never asks and never runs them.
#               The issue is a file and a gh command for the user to run; never created here.
# ============================================================
import json
import re
import subprocess
import sys
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import prereq
from snapshotfiles import check_command, slug

import coverage

ASKED = "asked-commands.json"       # <out>/calls: the commands the question showed, run only on yes
ISSUES = "issues"                   # <out>/issues: the pre-filled issue bodies
ANSWERS = {"yes": "--run-missing", "no": "--skip-missing"}
ISSUE_REPO = "GTalksTech/netops-skills"
TIMEOUT = 15 * 60
HOW = ("ask the user this question word for word, with the commands and devices as listed, then run the "
       "same command again with the flag of their answer added")


def runnable(command):
    """The command network-snapshot would run for one vendor check command: the command without its
    output filter (the filter is applied to the saved file), its first word spelled out ('sh' is
    'show'), spaces squeezed. Saved under the file the scan reads it from (snapshotfiles.slug).
    Raises ValueError when the check command is not a plain read: not show, get or display, a pipe
    that writes, a second line, or a template."""
    raw = str(command or "")
    words = raw.split()
    if words and len(words[0]) >= 2 and "show".startswith(words[0].lower()):
        raw = raw.replace(words[0], "show", 1)
    check_command(raw)                  # the whole command, its filter too
    base = " ".join(raw.partition("|")[0].split())
    check_command(base)
    if re.search(r"[{}`$]", base):
        raise ValueError(f"refused, not a plain command: {command!r}")
    return base


def plan(unconfirmed, inventory_devices, snapshot_report=None):
    """What the run would ask for: {devices: [{device, platform, commands, cves}], refused: [{device,
    command, error}], not_runnable: [{device, commands, why}]}. From every unconfirmed call whose
    reason is 'output missing'; only inventory devices (network-snapshot reaches them over SSH).
    snapshot_report: network-snapshot's last report. A command the device refused in that run is not
    asked for again: it needs a right the account lacks, or the device does not have it."""
    snap = snapshot_report or {}
    said_no = {n: set(c) for n, c in (snap.get("unsupported_commands") or {}).items()}
    denied = {}
    inv = {d["name"]: d for d in inventory_devices or []}
    by, refused, elsewhere = {}, [], {}
    for f in unconfirmed or []:
        for x in f.get("devices") or []:
            why = x.get("reason") or {}
            if why.get("code") != "output missing":
                continue
            name = x["device"]
            for c in why.get("commands") or []:
                try:
                    cmd = runnable(c)
                except ValueError as e:
                    r = {"device": name, "command": str(c), "error": str(e)}
                    if r not in refused:
                        refused.append(r)
                    continue
                if name not in inv:
                    e = elsewhere.setdefault(name, {"device": name, "commands": [], "why": (
                        "not a device in the inventory: network-snapshot reaches only those over SSH")})
                    e["commands"] += [cmd] if cmd not in e["commands"] else []
                    continue
                if cmd in said_no.get(name, ()):
                    e = denied.setdefault(name, {"device": name, "commands": [], "why": (
                        "the device refused it in the last snapshot: not supported there, or not allowed for the "
                        "snapshot account; allow it for that account or check by hand")})
                    e["commands"] += [cmd] if cmd not in e["commands"] else []
                    continue
                e = by.setdefault(name, {"device": name, "platform": inv[name].get("device_type"),
                                         "commands": [], "cves": []})
                e["commands"] += [cmd] if cmd not in e["commands"] else []
                e["cves"] += [f["id"]] if f["id"] not in e["cves"] else []
    return {"devices": [by[n] for n in sorted(by)], "refused": refused,
            "not_runnable": [x[n] for x in (elsewhere, denied) for n in sorted(x)]}


def count(p):
    return sum(len(e["commands"]) for e in (p or {}).get("devices") or [])


def listing(p):
    """The commands per device, as the question shows them."""
    return "; ".join(f"{e['device']}: " + ", ".join(f"'{c}'" for c in e["commands"]) for e in p["devices"])


def question(p):
    """The question for an interactive run: the exact commands and devices, yes or no."""
    calls = sum(len(e["cves"]) for e in p["devices"])
    q = (f"The scan needs output the snapshot does not have to settle {calls} unconfirmed call(s). Run these "
         f"read-only commands now through network-snapshot and save their output with the snapshot? {listing(p)}. "
         "Answer yes or no.")
    return {"status": "question", "question": q, "answers": dict(ANSWERS), "how": HOW,
            "commands": [{k: e[k] for k in ("device", "commands", "cves")} for e in p["devices"]],
            **({"refused": p["refused"]} if p["refused"] else {})}


def asked_path(out_dir):
    return Path(out_dir).expanduser() / "calls" / ASKED


def save_asked(out_dir, p):
    """Keep the commands the question showed: on yes, exactly these run."""
    path = asked_path(out_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "about": "the read-only commands the scan asked the user to run; "
                                "run by network-snapshot only on yes (--run-missing)",
                                "devices": [{k: e[k] for k in ("device", "platform", "commands", "cves")}
                                            for e in p["devices"]]}, indent=1), encoding="utf-8")
    return path


def _asked_doc(out_dir):
    try:
        doc = json.loads(asked_path(out_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def load_asked(out_dir):
    """The commands the last question showed, or None when no question is open."""
    doc = _asked_doc(out_dir)
    devs = doc.get("devices")
    if "ran" in doc or not isinstance(devs, list) or not devs:
        return None
    return {"devices": devs, "refused": [], "not_runnable": []}


def load_ran(out_dir):
    """What the yes pass ran (run_yes's result), kept for the passes that judge its output, or None."""
    ran = _asked_doc(out_dir).get("ran")
    return ran if isinstance(ran, dict) else None


def close(out_dir):
    """Close the open question or forget the last yes pass: a no, or a new run that starts over. A
    later --run-missing then runs nothing until a new question shows its commands."""
    asked_path(out_dir).unlink(missing_ok=True)


def run_snapshot_commands(script, repo, asked_file, timeout=TIMEOUT):
    """Run network-snapshot's runner on the asked commands, with no terminal to prompt on. Returns
    {ok, command, error, report}: report is the runner's JSON (saved, refused, rejected, failures,
    commit)."""
    argv = [sys.executable, str(script), "--repo", str(repo), "--run-commands", str(asked_file)]
    res = {"ok": False, "command": " ".join(["snapshot.py"] + argv[2:]), "error": None, "report": None}
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        res["error"] = f"network-snapshot did not finish in {timeout // 60} minutes and was stopped"
        return res
    except OSError as e:
        res["error"] = f"could not start network-snapshot: {type(e).__name__}: {e}"
        return res
    if p.returncode:
        text = prereq.why_stopped(p.stderr)[1] or f"exit code {p.returncode}"
        res["error"] = f"network-snapshot stopped: {text[:300]}"
        return res
    try:
        res["report"] = json.loads(p.stdout)
    except ValueError:
        res["error"] = "network-snapshot printed no report"
        return res
    res["ok"] = True
    return res


def run_yes(script, repo, out_dir):
    """The yes pass: the commands the question showed, checked again here, run by network-snapshot.
    The open question is closed whatever happens (a new run asks again); the result is kept in its
    place for the passes that judge the new output (load_ran). Returns {asked, command, error,
    commit, saved, saved_count, refused, rejected, command_errors, failures}, or None when no
    question was open."""
    asked = load_asked(out_dir)
    if asked is None:
        return None
    devices, refused = [], []
    for e in asked["devices"]:
        good = []
        for c in e.get("commands") or []:
            try:
                good.append(runnable(c))
            except ValueError as err:
                refused.append({"device": e.get("device"), "command": str(c), "error": str(err)})
        if good:
            devices.append({**e, "commands": good})
    path = asked_path(out_dir)
    path.write_text(json.dumps({"devices": [{"device": e["device"], "commands": e["commands"]} for e in devices]},
                               indent=1), encoding="utf-8")
    ran = run_snapshot_commands(script, repo, path) if devices else {"ok": True, "command": None, "error": None,
                                                                     "report": {}}
    rep = ran.get("report") or {}
    saved = rep.get("saved") or {}
    out = {"asked": devices, "command": ran["command"], "error": ran["error"], "commit": rep.get("commit"),
           "saved": saved, "saved_count": sum(len(v) for v in saved.values()),
           "refused": refused + (rep.get("refused") or []), "rejected": rep.get("rejected") or {},
           "command_errors": rep.get("command_errors") or {}, "failures": rep.get("failures") or []}
    path.write_text(json.dumps({"version": 1, "about": "answered yes: what network-snapshot ran", "ran": out},
                               indent=1), encoding="utf-8")
    return out


def offers(ran, out_dir, profiles=None):
    """For each command that ran and saved output: the snapshot profile addition (the approved
    'profile' command, as the coverage proposals give it) and a pre-filled issue for the project
    (a body file with no device name, address or output, and the gh command the user may run).
    A command the profile already saves is offered neither."""
    by = {}
    for e in (ran or {}).get("asked") or []:
        done = {s["command"] for s in (ran.get("saved") or {}).get(e["device"]) or []}
        for c in e["commands"]:
            if c in done and e.get("platform"):
                o = by.setdefault((e["platform"], c), {"platform": e["platform"], "command": c, "devices": [],
                                                       "cves": []})
                o["devices"] += [e["device"]] if e["device"] not in o["devices"] else []
                o["cves"] += [x for x in e.get("cves") or [] if x not in o["cves"]]
    out = []
    for (platform, c), o in sorted(by.items()):
        if c.lower() in [x.lower() for x in coverage.profile_commands(platform, profiles) or []]:
            continue
        show = f'vulnscan.py profile --platform {platform} --add-command "{c}"'
        title = f"network-snapshot: save '{c}' in the {platform} profile"
        body = issue_body(platform, c, o["cves"])
        path = Path(out_dir).expanduser() / ISSUES / f"{platform}-{slug(c)[:-4]}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        out.append({**o, "profile": {"show": show, "apply": show + " --write"},
                    "issue": {"title": title, "body_file": str(path),
                              "create": f'gh issue create --repo {ISSUE_REPO} --title "{title}" --body-file "{path}"'}})
    return out


def issue_body(platform, command, cves):
    """The issue text: the platform, the command and the public CVE IDs only."""
    return (f"## Add a show command to the network-snapshot profile `{platform}`\n\n"
            f"`{command}`\n\n"
            "network-vuln-scan needed this command's output to check the vendor's condition for "
            f"{', '.join(cves) if cves else 'a CVE'}, and the {platform} profile does not save it. It was run once "
            "through network-snapshot's read-only runner, after the user said yes.\n\n"
            "Proposal: add it to the profile's `commands` so every snapshot saves it.\n\n"
            "Filed from the network-vuln-scan run (issue #66). No device name, address or output is included.\n")
