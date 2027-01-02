#!/usr/bin/env python3
# ============================================================
# Script:       access.py
# Purpose:      Try a quick login on every device in the inventory at once and say which ones the
#               skills can reach, with a reason for each one they can't. Read-only: a login, and the
#               platform's own command for the account's privilege level where it has one. With
#               --commands, also what a default snapshot sends, on one device per platform (what it refuses, on up to 5 more of that account; the config command, on every device that logged in).
# Usage:        python access.py [--repo PATH | --network NAME] [--device NAME ...] [--failed]
#                                [--commands] [--workers N]
#                 --device NAME   only this device (repeat for more)
#                 --failed        only devices with no working login on record (a login discovery
#                                 made counts as one)
#                 --commands      then log in once more to one working device per platform and try the
#                                 snapshot commands; the ones it refuses are tried on up to 5 more of
#                                 that account (a router refuses switch commands). The config command is
#                                 also tried on every device that logged in. config_denied names each
#                                 other device that could not show its config; config_read there is only
#                                 the first device. Lists what all of them refused; output is thrown
#                                 away. With --failed, logins on record count too
# Dependencies: netmiko, keyring, pyyaml (network-snapshot's requirements.txt).
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Prints one JSON report: {kind, ready, counts, devices, stopped, notice, level_unknown,
#               commands (with --commands), ...}. notice: an admin account was used. Neither that nor
#               a refused command changes "ready", which is true when at least one inventory device
#               has a working login on record. One login test per device; a password that the first devices all refuse is not tried on the rest
#               (logins.py). Results are kept in <repo>/.snapshot/setup/access.json, outside git and
#               without secrets; a changed address or account makes a device's result void. When it
#               can't start, it prints one JSON line on stderr and exits 3, like the other skills.
# ============================================================
import argparse
import datetime as dt
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq

prereq.require_packages("network-setup")
import check
import credentials
import logins
import snapshotrepo
from devicelogin import is_unsupported, send_read
from snapshotfiles import check_command, read_json, slug

RESULTS = Path(".snapshot") / "setup" / "access.json"
SNAPSHOT_SCRIPTS = Path(__file__).resolve().parents[2] / "network-snapshot" / "scripts"
ADMIN_LEVEL = 15    # Cisco's highest; the only platform whose profile reads a level
MORE_DEVICES = 5    # how many others try the commands the first device of a platform refused
SPARSE = 5          # a config with fewer lines than this is not a whole config
REFUSED_NOTE = ("A refused command may be not permitted for this account or not supported on these devices: "
                "the answer doesn't say which.")
NOT_RUN = {"ran": 0, "refused": [], "no_answer": [], "config_read": None}
NOTICE = ("This is an admin account. Setup continues. With a read-only account the device itself blocks changes. "
          "With an admin account the only protection is that these skills send read-only commands. network-push is "
          "the only skill that changes a device, and it shows every command before anything is sent. Consider a "
          "read-only account later.")


def _account(device):
    """What a saved result was for: when any of it changes, the result says nothing any more."""
    return {"host": str(device.get("host")), "credential": logins.credential_name(device),
            "username": str(device.get("username"))}


def _saved(repo):
    devices = (read_json(repo / RESULTS) or {}).get("devices")
    return {n: r for n, r in devices.items() if isinstance(r, dict)} if isinstance(devices, dict) else {}


def last_results(repo, devices):
    """{device name: its last result}, only for these devices and only where the result still holds."""
    saved, out = _saved(repo), {}
    for d in devices:
        name = str(d.get("name"))
        r = saved.get(name)
        if r and all(r.get(k) == v for k, v in _account(d).items()):
            out[name] = r
    return out


def save(repo, devices, results):
    """Add these results to the saved ones. `tested`: when, if the login was made earlier (discover.py)."""
    path = repo / RESULTS
    path.parent.mkdir(parents=True, exist_ok=True)
    # a repo made by hand may not ignore .snapshot/, and this must never be committed
    (path.parent / ".gitignore").write_text("*\n", encoding="utf-8")
    now = dt.datetime.now().isoformat(timespec="seconds")
    saved = _saved(repo)
    for d, r in zip(devices, results):
        saved[r["device"]] = {**_account(d), "status": r["status"], "reason": r["reason"],
                              "privilege": r["value"], "tested": r.get("tested") or now}
    part = path.with_suffix(".tmp")
    part.write_text(json.dumps({"devices": saved}, indent=1), encoding="utf-8")
    os.replace(part, path)


def quick_check(conn, job):
    """The account's privilege level, or None where the platform doesn't say."""
    ask = job.profile.get("privilege")
    if not ask:
        return None
    try:
        out = send_read(conn, job.profile, check_command(ask["cmd"]), 20)
    except Exception:  # the login worked, which is what was asked
        return None
    m = None if is_unsupported(out, job.profile) else re.search(ask["regex"], out)
    return int(m.group(1)) if m else None


def _admin(level):
    return isinstance(level, int) and level >= ADMIN_LEVEL


def level_unknown(jobs, results):
    """[{platform, note}] for each platform with a login whose account level could not be read."""
    unread = {}
    for job, r in zip(jobs, results):
        if r["status"] == "ok" and r["value"] is None:
            unread.setdefault(str(job.device["device_type"]), (job.profile, []))[1].append(r["device"])
    return [{"platform": p, "note": (f"the account's level could not be read on {', '.join(names)}" if prof.get("privilege")
                                     else "the skills can't read the account's level on this platform")
             + ", so setup can't say whether it is read-only"} for p, (prof, names) in unread.items()]


def load_snapshot():
    """network-snapshot's engine, so the commands tried are the ones a snapshot sends."""
    if str(SNAPSHOT_SCRIPTS) not in sys.path:
        sys.path.append(str(SNAPSHOT_SCRIPTS))
    import snapshot
    return snapshot


def config_seen(res, prof):
    """Whether the device showed its config. The when: rules read it, so without it some commands are never sent."""
    text = res["files"].get(slug(prof["commands"][0]["cmd"]), "")
    return sum(1 for line in text.splitlines() if line.strip() and line[0] not in "!#") >= SPARSE


def try_commands(job, snapshot):
    """Run a default snapshot's commands on one device and report only which ones it refused."""
    prof = job.profile
    res = snapshot.collect(job.device, prof, job.password, state=True)
    refused = list(dict.fromkeys(res["unsupported"] + res["unsupported_state"]))
    no_answer = [e["cmd"] for e in res["command_errors"]]  # the error text can hold device output
    note = []
    if refused:
        note.append(REFUSED_NOTE)
    seen = config_seen(res, prof)
    if not seen:
        note.append("The config was refused or came back nearly empty, so the account probably can't read it, and "
                    "commands that depend on what is configured were not tried.")
    if prof.get("vrfs") and not res["vrfs_read"]:
        note.append("The VRF list could not be read, so the per-VRF commands were not tried.")
    if res["uptime"] is None:
        note.append(f"No uptime was found in the answer to '{prof['uptime']['cmd']}'.")
    return {"ran": res["run"]["commands_sent"] - len(refused) - len(no_answer), "refused": refused,
            "no_answer": no_answer, "config_read": seen, "note": " ".join(note) or None}


def allowed_elsewhere(refused, jobs, workers, config=None, proven=(), refused_logins=None):
    """(devices that answered, the commands of `refused` that at least one of them took, the config
    command's output per device). `config`, when set, is asked in this same login; its output is left
    out when that read raised. `proven` and `refused_logins` are the lockout gate, as for the first
    command-check login."""
    def work(conn, job):
        taken, cfg = [], None
        cmds = list(refused)
        if config and config not in cmds:
            cmds.append(config)
        for cmd in cmds:
            try:
                text = send_read(conn, job.profile, check_command(cmd), 60)
            except Exception:  # no answer proves nothing: the command stays refused
                if not conn.is_alive():
                    break
                continue
            if cmd in refused and not is_unsupported(text, job.profile):
                taken.append(cmd)
            if cmd == config:
                cfg = text
        return taken, cfg

    done = [r for r in logins.run(jobs, work, workers=workers, proven=proven, refused=refused_logins)
            if r["status"] == "ok" and r["value"]]
    return ([r["device"] for r in done], {c for r in done for c in r["value"][0]},
            {r["device"]: r["value"][1] for r in done if r["value"][1] is not None})


def command_check(jobs, results, snapshot, workers, proven, refused):
    """(the report per platform, the login results): try_commands on the first working device of each
    platform. What it refused is tried on up to 5 more of that account: one that takes a command shows
    the account may run it there. The config command is also tried on every other device of the platform
    whose login worked, including a different account and devices past those 5, in that same login when
    the device is already one of the 5. config_denied names each of them that could not show a config;
    config_read on the row is only the first device. A command the first device accepted is not added to
    refused or refused_by_some. `proven`: the accounts that logged in during this run; any other password
    may have changed since its login was recorded, so these logins go through the lockout gate too.
    `refused`: {username: how many logins this run saw refused}."""
    chosen, more, others = {}, {}, {}
    for job, r in zip(jobs, results):
        if job.profile:
            platform = str(job.device["device_type"])
            if r["status"] == "ok" and not chosen.get(platform):
                chosen[platform] = job
            elif r["status"] == "ok" and job.account == chosen[platform].account:
                more.setdefault(platform, []).append(job)
            if r["status"] == "ok" and chosen[platform] is not job:
                others.setdefault(platform, []).append(job)
            chosen.setdefault(platform, None)
    first = [j for j in chosen.values() if j]
    tried = logins.run(first, None, workers=workers, attempt=lambda j: try_commands(j, snapshot),
                       proven=proven, refused=refused)
    done = {}
    for job, r in zip(first, tried):
        platform = str(job.device["device_type"])
        t = done[platform] = {"platform": platform, "device": r["device"], "credential": job.credential,
                              **(r["value"] or {**NOT_RUN, "note": f"the commands could not be tried: {r['reason']}"})}
        t["tried_on"], t["refused_by_some"] = [t["device"]] if r["value"] else [], []
        cmd = job.profile["commands"][0]["cmd"]
        follow = more.get(platform, [])[-MORE_DEVICES:] if t["refused"] else []
        asked = {id(j) for j in follow}
        configs = {}
        if follow:
            names, taken, configs = allowed_elsewhere(t["refused"], follow, workers, cmd, proven, refused)
            t["tried_on"] += names
            t["refused_by_some"] = [c for c in t["refused"] if c in taken]
            t["refused"] = [c for c in t["refused"] if c not in taken]
            if not t["refused"]:
                t["note"] = (t["note"] or "").replace(REFUSED_NOTE, "").strip() or None
        pending = [j for j in others.get(platform, []) if id(j) not in asked]
        if pending:
            _, _, found = allowed_elsewhere([], pending, workers, cmd, proven, refused)
            configs.update(found)
        denied = []
        for other in others.get(platform, []):
            name = str(other.device["name"])
            text = configs.get(name)
            if text is None:
                continue
            if is_unsupported(text, other.profile):
                denied.append({"device": name, "config_read": False, "refused": [cmd]})
            elif not config_seen({"files": {slug(cmd): text}}, other.profile):
                denied.append({"device": name, "config_read": False, "refused": []})
        t["config_denied"] = denied
    return [done.get(p) or {"platform": p, "device": None, "credential": None, **NOT_RUN, "tried_on": [],
                            "refused_by_some": [], "config_denied": [],
                            "note": "No device of this platform let the login in, so its commands were not tried."}
            for p in chosen], tried


def forget_changed(repo, on_record, tried, proven):
    """Correct the saved logins after the command check. A device that refused a login it took before has
    the password changed; when that password worked nowhere in this run, what it did earlier on the other
    devices no longer counts either."""
    outcome = {r["device"]: r for r in tried}
    account = {str(d.get("name")): (str(d.get("username")), logins.credential_name(d)) for d in on_record}
    good = set(proven) | {account[n] for n, r in outcome.items() if n in account and r["status"] == "ok"}
    lost = {account[n] for n, r in outcome.items() if n in account and r["status"] == "login_refused"} - good
    stale = []
    for d in on_record:
        name = str(d.get("name"))
        r = outcome.get(name, {})
        if r.get("status") == "login_refused":
            stale.append((d, {**r, "value": None}))
        elif account[name] in lost and r.get("status") != "ok":
            stale.append((d, {"device": name, "status": "not_tried", "value": None, "reason":
                              "its password was refused by another device since this one last took it"}))
    if stale:
        save(repo, *zip(*stale))


def fail(code, message):
    snapshotrepo.fail(snapshotrepo.RepoError(code, message))


def run(args):
    snapshot = load_snapshot() if args.commands else None  # stops here, before any login, if packages are missing
    loc = snapshotrepo.resolve(repo=args.repo, network=args.network)
    snapshotrepo.announce(loc)
    repo = loc["path"]
    found, inv, devices = check.read_inventory(repo)
    if not devices:
        prereq.stop("network-setup", "no_inventory", inventory=str(repo / "inventory.yaml"), detail=found["detail"],
                    found=(repo / "inventory.yaml").is_file())
    unknown = sorted(set(args.device) - {str(d.get("name")) for d in devices})
    if unknown:
        fail("unknown_device", f"not in the inventory: {', '.join(unknown)}")
    try:
        creds = credentials.Credentials(inv.get("credentials"))
    except credentials.CredentialError as e:
        fail("bad_credentials_setting", f"the inventory's credentials block: {e}")
    todo = [d for d in devices if not args.device or str(d.get("name")) in args.device]
    on_record = []
    if args.failed:
        last = last_results(repo, devices)
        on_record = [d for d in todo if last.get(str(d.get("name")), {}).get("status") == "ok"]
        todo = [d for d in todo if d not in on_record]

    jobs = logins.prepare(todo, creds)
    results = logins.run(jobs, quick_check, workers=args.workers)
    report = {"kind": "access-test", **snapshotrepo.report_fields(loc), "ready": False,
              "counts": dict(Counter(r["status"] for r in results)),
              "devices": [{"name": r["device"], "host": r["host"], "credential": r["credential"],
                           "status": r["status"], "reason": r["reason"], "privilege": r["value"]} for r in results],
              "stopped": logins.stopped(results),
              "notice": NOTICE if any(_admin(r["value"]) for r in results) else None,
              "level_unknown": level_unknown(jobs, results)}
    try:
        if results:
            save(repo, todo, results)
    except OSError as e:  # the logins were made: report them, so nobody has to repeat them
        report["not_saved"] = f"{repo / RESULTS}: {e.strerror or type(e).__name__}"
    if snapshot:
        proven = {j.account for j, r in zip(jobs, results) if r["status"] == "ok"}
        refused = Counter(str(r["username"]) for r in results if r["status"] == "login_refused")
        gone = {str(r["username"]) for r in results if r["stopped"]}
        # a device whose login is on record: its account level was read then, and is told now
        before = [(j, {"device": str(j.device["name"]), "status": "ok", "value": last[str(j.device["name"])].get("privilege")})
                  for j in logins.prepare(on_record, creds) if not j.problem and (j.account in proven or j.account[0] not in gone)]
        jobs, results = jobs + [j for j, _ in before], results + [r for _, r in before]
        report["notice"] = NOTICE if any(_admin(r["value"]) for r in results) else None
        report["level_unknown"] = level_unknown(jobs, results)
        report["commands"], tried = command_check(jobs, results, snapshot, args.workers, proven, refused)
        report["stopped"] += logins.stopped(tried)
        forget_changed(repo, on_record, tried, proven)
    report["ready"] = (any(r["status"] == "ok" for r in last_results(repo, devices).values())
                       or "not_saved" in report and any(r["status"] == "ok" for r in results))
    print(json.dumps(report, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Try a quick login on every inventory device.")
    ap.add_argument("--repo", help="the snapshot repo to use; default: the one chosen on first use")
    ap.add_argument("--network", help="use this network's snapshot repo")
    ap.add_argument("--device", action="append", default=[], metavar="NAME", help="only this device; repeat for more")
    ap.add_argument("--failed", action="store_true", help="only devices with no working login on record")
    ap.add_argument("--commands", action="store_true",
                    help="also try a snapshot's commands: the full list on one device per platform, "
                         "refused ones on up to 5 more of that account, and the config command on every device that logged in")
    ap.add_argument("--workers", type=int, default=logins.WORKERS, help="logins at once (default %(default)s)")
    args = ap.parse_args(argv)
    try:
        run(args)
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e)


if __name__ == "__main__":
    main()
