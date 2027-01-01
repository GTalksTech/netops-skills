#!/usr/bin/env python3
# ============================================================
# Script:       snapshot.py
# Purpose:      Read-only, multi-vendor network snapshot. Logs in to every device
#               in an inventory over SSH, runs the read-only commands its vendor
#               profile lists, strips the lines that change on their own (clocks,
#               timers, counters), saves one text file per command, and commits the
#               run to a git repo so any two runs can be compared. Also saves device
#               state (ARP, MAC tables, bindings; per VRF) outside git with the previous
#               run beside it, and joins it into a host table (.snapshot/hosts.csv).
#               Writes a JSON report: failures first, reboots, changed files, hosts.
#               Also runs the read-only REST API collectors (api_collectors.py): FTD versions
#               from each FMC under the inventory's fmc: (committed), the VPN settings of Check Point
#               gateways from checkpoint_mgmt: (committed), and the IPS log of each
#               FortiGate with an api_credential (kept outside git).
# Usage:        python snapshot.py [--repo PATH | --network NAME] [--site S | --device D]
#                                  [--no-state] [--full] [--health] [--inventory FILE]
#               python snapshot.py --set-repo PATH [--network NAME] [--replace]
#               python snapshot.py --set-credential <username>
#               python snapshot.py --check-profiles
#               python snapshot.py --run-commands FILE   (only the read commands a skill asked for,
#                                                         after the user said yes; run_asked)
# Dependencies: Python 3.9+, netmiko, keyring, pyyaml, git on PATH.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-snapshot)
# Notes:        Never changes config. Every profile command must start with a
#               read verb (show / get / display) or the profile is refused at load;
#               commands built from device output (VRF names) are checked again just
#               before they are sent. Logins go through the shared read-only login
#               (lib/devicelogin), FortiGate ones through its guard.
#               Passwords come from the shared credential lookup (lib/credentials):
#               an environment variable, the inventory's credentials command, then the
#               OS credential store. Never from files or arguments; never printed.
#               The snapshot repo comes from the shared resolver (lib/snapshotrepo): no
#               repo set up exits 3 with {"error": "no_snapshot_repo"} on stderr; every
#               run prints "Snapshot repo: <path> (network: <name>)" on stderr. Missing
#               packages, no inventory and no usable password stop it the same way (lib/prereq).
# ============================================================
import argparse
import datetime as dt
import getpass
import json
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq
# before the first import that needs one; a health check is this script with --health
prereq.require_packages("network-health-check" if "--health" in sys.argv else "network-snapshot")

import api_collectors  # noqa: E402
import credentials  # noqa: E402
import devicelogin  # noqa: E402
import hosttable  # noqa: E402
import snapshotrepo  # noqa: E402
from snapshotfiles import CHECKPOINT_VPN, slug, state_dir as device_state_dir  # noqa: E402  (the file each command's output is saved to)
# the read-only rule, shared with the skills that ask this script to run a command
from snapshotfiles import check_command  # noqa: E402
# the read-only login every skill that reads a device uses
from devicelogin import conn_params, connect, is_unsupported, send_read  # noqa: E402
from devicefacts.mask import hide_session_keys, redact  # noqa: E402

# a VRF name comes from device output, so it is untrusted text until it matches this
VRF_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
PLATFORMS = devicelogin.PLATFORMS
# Committed at the repo root once redaction is on; its absence on a repo with history means older
# commits may still hold secret values (ADR 0005).
REDACTION_MARK = ".netops-redaction"
HISTORY_WARNING = ("Secret values are now redacted, but older commits in this snapshot repo still hold them as "
                   "the devices printed them. To clear them, start a fresh snapshot repo or rewrite its history, "
                   "and rotate anything that was exposed (see the skill's README, 'Secrets in older commits').")
UNITS = {"year": 31536000, "week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1}


def valid_vrfs(names):
    """(good, bad): VRF names that may go into a command, and the ones refused."""
    good, bad = [], []
    for n in names:
        (good if VRF_NAME.match(n or "") else bad).append(n)
    return good, bad


def expand(cmd, vrfs):
    """[(command, vrf)]: a '{vrf}' template once per VRF (none when there are no VRFs), any
    other command once with vrf None. Every VRF name is validated and every result guarded."""
    if "{vrf}" not in cmd:
        return [(check_command(cmd), None)]
    good, bad = valid_vrfs(vrfs)
    if bad:
        raise ValueError(f"refused VRF names {bad!r} for {cmd!r}")
    return [(check_command(cmd.replace("{vrf}", v)), v) for v in good]


def load_profile(device_type):
    """This skill's platform profile, compiled and refused unless every command is a plain read."""
    return devicelogin.load_profile(device_type, PLATFORMS)


def normalize(text, prof, cmd=None):
    lines = [l.rstrip() for l in text.replace("\r", "").split("\n")]
    lines = [l for l in lines if not any(p.search(l) for p in prof["_strip"])]
    if cmd and cmd in prof.get("sort_blocks", {}):
        # neighbor tables list entries in discovery order, which shuffles after a reboot
        start = re.compile(prof["sort_blocks"][cmd])
        head, blocks = [], []
        for l in lines:
            if start.search(l):
                blocks.append([l])
            elif blocks:
                blocks[-1].append(l)
            else:
                head.append(l)
        lines = head + [l for b in sorted(blocks) for l in b]
    out = ("\n".join(lines).strip("\n") or "(no output)") + "\n"
    for pat, rep in prof["_mask"]:
        out = pat.sub(rep, out)
    return out


def redact_text(text, prof):
    """Committed output with every secret value hidden: the profile's own redact_patterns (on the
    text as the device printed it), then the shared engine."""
    for pat, rep in prof["_redact"]:
        text = pat.sub(rep, text)
    return redact(text)


# Config-printing commands no profile runs, but another skill can ask for.
_CONFIG_WORDS = ("startup-config", "tech-support", "derived-config", "full-configuration", "candidate-config")


def asked_redacts(cmd, prof):
    """An asked command is redacted when it can print a config: it starts like one of the profile's
    redacted commands, spelled out or shortened the way a device accepts it ('show run' for
    'show running-config view full'; any FortiOS 'show'), or names another config ('show
    startup-config', 'show archive config'). A shortening that could mean something else ('show r')
    counts too: hiding too much is safe, a saved password is not."""
    words = cmd.split("|")[0].lower().split()
    if len(words) > 1 and (any("conf" in w for w in words[1:]) or any(c.startswith(words[1]) for c in _CONFIG_WORDS)):
        return True
    for c in prof["commands"]:
        if c["redact"]:
            head = c["cmd"].split("|")[0].lower().split()[:2]
            if len(words) >= len(head) and all(h.startswith(w) for h, w in zip(head, words)):
                return True
    return False


def asked_is_state(cmd, prof):
    """An asked command whose output is device state and so never committed: it starts like one of the
    profile's never_committed commands, each word spelled out or shortened."""
    words = cmd.split("|")[0].lower().split()
    return any(len(words) >= len(want) and all(w.startswith(g) for g, w in zip(words, want))
               for want in (c.split() for c in prof.get("never_committed", [])))


def uptime_seconds(text, regex):
    m = re.search(regex, text, re.I)
    if not m:
        return None
    total = 0
    text = m.group(1)
    for num, unit in re.findall(r"(\d+)\s*(year|week|day|hour|minute|second)", text, re.I):
        total += int(num) * UNITS[unit.lower()]
    if not total:  # compact forms: "1w2d", "2d05h"
        short = {"y": 31536000, "w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
        for num, unit in re.findall(r"(\d+)([ywdhms])", text):
            total += int(num) * short[unit]
    hms = re.search(r"\b(\d{1,2}):(\d{2})(?::(\d{2}))?\b", text)
    if hms and not re.search(r"hour|minute", text, re.I):  # "12 days, 3:04:05", "1w2d 03:04"
        total += int(hms.group(1)) * 3600 + int(hms.group(2)) * 60 + int(hms.group(3) or 0)
    # a device that booted seconds ago says "0 minutes": that is uptime 0, not unknown
    if not total and not re.search(r"\d", text):
        return None
    return total


def is_no_data(output, prof):
    """Accepted, but nothing to show (no IPv6 in this VRF, BGP not running): not an error."""
    return any(marker in output for marker in prof.get("no_data_markers", []))


def collect_asked(dev, prof, password, commands):
    """Run only these read commands on one device: the ones another skill asked for (network-vuln-
    scan, after the user said yes). Each is checked read-only right before it is sent. Returns
    {files: {file: normalized text}, state: {file: text, never committed}, saved, rejected (the device
    refused it), command_errors}."""
    result = {"files": {}, "state": {}, "saved": [], "rejected": [], "command_errors": []}
    conn = connect(prof, conn_params(dev, prof, password))
    try:
        for cmd in commands:
            check_command(cmd)
            try:
                out = hide_session_keys(send_read(conn, prof, cmd, 90))
            except Exception as e:
                result["command_errors"].append(
                    {"cmd": cmd, "error": (str(e).strip().splitlines() or [type(e).__name__])[0]})
                if not conn.is_alive():
                    raise
                continue
            if is_unsupported(out, prof):
                result["rejected"].append(cmd)
                continue
            text = normalize(out, prof, cmd)
            if asked_is_state(cmd, prof):       # as the device printed it, like the rest of device state
                result["state"][slug(cmd)] = (out.replace("\r", "").strip("\n") or "(no output)") + "\n"
            else:
                result["files"][slug(cmd)] = redact_text(text, prof) if asked_redacts(cmd, prof) else text
            result["saved"].append(cmd)
    finally:
        conn.disconnect()
    return result


def collect(dev, prof, password, health=False, state=False, full=False):
    """Run one device's profile. Order: uptime, privilege, committed commands (then the
    '{vrf}' ones, once VRFs are known from this run's output), state, health. A command listed
    in more than one class runs once. Every command is checked read-only right before it is
    sent."""
    params = conn_params(dev, prof, password)
    result = {"files": {}, "health": {}, "state": {}, "unsupported": [], "unsupported_health": [],
              "unsupported_state": [], "no_data": [], "no_data_state": [], "skipped_by_when": [],
              "command_errors": [], "uptime": None, "reload_reason": None, "privilege": None,
              "vrfs": [], "invalid_vrfs": [], "vrfs_read": False, "outputs": []}
    started = time.monotonic()
    conn = connect(prof, params)
    cache = {}

    def send(cmd, timeout):
        # one slow or broken command never costs the rest of the device: record it and move on
        check_command(cmd)
        if cmd in cache:
            return cache[cmd]
        try:
            out = hide_session_keys(send_read(conn, prof, cmd, timeout))
        except Exception as e:
            result["command_errors"].append(
                {"cmd": cmd, "error": (str(e).strip().splitlines() or [type(e).__name__])[0]})
            if not conn.is_alive():
                raise
            out = None
        cache[cmd] = out
        return out

    def run_list(entries, kind, vrf_pass):
        """kind: 'files' (committed), 'state' or 'health'. vrf_pass: run the '{vrf}' templates
        (True) or the plain commands (False)."""
        for c in entries:
            if ("{vrf}" in c["cmd"]) != vrf_pass:
                continue
            if c.get("tier") == "full" and not full:
                continue
            if c.get("_when") and not c["_when"].search(config_text()):
                result["skipped_by_when"].append(c["cmd"])
                continue
            for cmd, vrf in expand(c["cmd"], result["vrfs"]):
                fname = slug(cmd)
                if vrf and fname in result[kind]:  # two VRFs whose names differ only in case
                    result["invalid_vrfs"].append(vrf)
                    continue
                out = send(cmd, c.get("timeout", 90))
                if out is None:
                    continue
                if is_unsupported(out, prof):
                    # rejected: not supported on this platform, or not permitted for this account
                    result[{"files": "unsupported", "state": "unsupported_state",
                            "health": "unsupported_health"}[kind]].append(cmd)
                    continue
                if kind != "health" and is_no_data(out, prof):
                    result["no_data" if kind == "files" else "no_data_state"].append(cmd)
                if kind != "health":  # what the host table is built from
                    result["outputs"].append({"cmd": cmd, "vrf": vrf, "text": out})
                if kind == "files":
                    text = normalize(out, prof, cmd)
                    result["files"][fname] = redact_text(text, prof) if c["redact"] else text
                else:
                    # state and health are kept as the device printed them: the moving numbers are the point
                    result[kind][fname] = (out.replace("\r", "").strip("\n") or "(no output)") + "\n"

    def config_text():
        # 'when:' rules match the config, which is the profile's first command
        return cache.get(prof["commands"][0]["cmd"]) or ""

    try:
        up_raw = send_read(conn, prof, prof["uptime"]["cmd"], 60)
        cache[prof["uptime"]["cmd"]] = up_raw
        result["uptime"] = uptime_seconds(up_raw, prof["uptime"]["regex"])
        if prof["uptime"].get("reload_reason"):
            m = re.search(prof["uptime"]["reload_reason"], up_raw, re.I | re.M)
            result["reload_reason"] = m.group(1).strip() if m else None
        if prof.get("privilege"):
            m = re.search(prof["privilege"]["regex"], send(prof["privilege"]["cmd"], 60) or "")
            result["privilege"] = int(m.group(1)) if m else None
        run_list(prof["commands"], "files", False)
        if prof.get("vrfs"):
            vrf_out = send(prof["vrfs"]["cmd"], 90) or ""
            names = [] if is_unsupported(vrf_out, prof) else prof["vrfs"]["_rx"].findall(vrf_out)
            result["vrfs_read"] = bool(vrf_out) and not is_unsupported(vrf_out, prof)
            result["vrfs"], result["invalid_vrfs"] = valid_vrfs(list(dict.fromkeys(names)))
        run_list(prof["commands"], "files", True)
        lists = ([(prof["state_commands"], "state")] if state else []) + \
                ([(prof["health_commands"], "health")] if health else [])
        for entries, kind in lists:
            run_list(entries, kind, False)
            run_list(entries, kind, True)
    finally:
        conn.disconnect()
    result["run"] = {"seconds": round(time.monotonic() - started, 1), "commands_sent": len(cache)}
    return result


def retired(folder, prof, vrfs, vrfs_read):
    """Committed files in a device's folder that no command in its profile makes any more: a
    command dropped or renamed in an upgrade, or a '{vrf}' file for a VRF the device no longer
    has. A file a current command could still make is kept even when this run didn't write it
    (rejected, timed out, skipped by when:, --full only), and every '{vrf}' file is kept when
    this run could not read the device's VRFs."""
    plain, templates = set(), []
    for c in prof["commands"]:
        if "{vrf}" in c["cmd"]:
            pat = re.escape(slug(c["cmd"].replace("{vrf}", "VRFSLOT"))).replace("vrfslot", "(.+)")
            templates.append(re.compile(pat + "$"))
        else:
            plain.add(slug(c["cmd"]))
    live = {slug(c["cmd"].replace("{vrf}", v)) for c in prof["commands"] if "{vrf}" in c["cmd"] for v in vrfs}
    out = []
    for f in sorted(folder.glob("*.txt")):
        if f.name in plain or f.name in live or f.name == slug(CHECKPOINT_VPN):     # that one is an API collector's
            continue
        if not vrfs_read and any(t.match(f.name) for t in templates):
            continue
        out.append(f)
    return out


def cred_key(dev):
    """Credential-store entry for a device: its 'credential' field, else its username."""
    return dev.get("credential", dev["username"])


def rotate(state_dir, kind, d, name):
    """(dir, prev_dir, prev_taken) for one device's state or health output: this run's
    folder, emptied, with the last run's moved to '<kind>-prev' so the two can be compared."""
    rel = Path(d.get("site", "unassigned")) / name
    cur, prev = state_dir / kind / rel, state_dir / f"{kind}-prev" / rel
    if cur.exists():
        if prev.exists():
            shutil.rmtree(prev)
        prev.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(cur), str(prev))
    cur.mkdir(parents=True, exist_ok=True)
    ptaken = prev / "_taken.txt"
    return cur, prev, ptaken.read_text().strip() if ptaken.exists() else None


# FortiGate output that holds live VPN keys. Up to 0.4.6 a health check saved it as printed.
KEY_FILES = "get-vpn-ipsec-tunnel*.txt"
KEYS_WARNING = ("An older version saved live VPN encryption keys in clear. They are now hidden in the files listed, and the ones "
                "under removed are deleted, but copies, backups and earlier commits still hold them. FortiGate makes new keys "
                "on its own schedule. To replace them now, reset the tunnel in a quiet moment.")


def hide_saved_keys(repo):
    """Hide the VPN keys in files an earlier version saved. Returns the files that held some."""
    found = []
    for path in sorted(repo.rglob(KEY_FILES)):
        text = path.read_bytes().decode("utf-8", errors="replace")
        if (hidden := hide_session_keys(text)) != text:
            path.write_bytes(hidden.encode("utf-8"))
            found.append(path.relative_to(repo).as_posix())
    return found


def write_hosts(state_dir, devices):
    """Build the host table for this run's devices, keep the last one as hosts-prev.csv, and
    return {file, rows, devices, changes} (changes: hosts new and gone since last run)."""
    path, prev = state_dir / "hosts.csv", state_dir / "hosts-prev.csv"
    rows = hosttable.build(devices)
    before = None
    if path.exists():
        before = hosttable.read_csv(path)
        shutil.move(str(path), str(prev))
    hosttable.write_csv(rows, path)
    return {"file": str(path), "rows": len(rows), "devices": [d["name"] for d in devices],
            "kinds": {k: sum(r["kind"] == k for r in rows) for k in sorted({r["kind"] for r in rows})},
            "changes": hosttable.compare(before, rows)}


def git(repo, *args, check=True):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=check).stdout


def skill_name(args):
    """The skill this run is for, named in the message when something it needs is missing."""
    return "network-health-check" if args.health else "network-snapshot"


def load_inventory(args, repo, skill):
    """(path, inventory). A path the user gave (--inventory) that isn't there is their typo, not a
    setup gap."""
    path = Path(args.inventory) if args.inventory else repo / "inventory.yaml"
    if args.inventory and not path.exists():
        sys.exit(f"no inventory at {path}")
    return path, prereq.read_inventory(skill, path)


def has_secret(creds, name):
    try:
        return bool(creds.get(name))
    except credentials.CredentialError:
        return False


def run(args):
    skill = skill_name(args)
    loc = snapshotrepo.resolve(repo=args.repo, network=getattr(args, "network", None))
    snapshotrepo.announce(loc)
    repo = loc["path"]
    inv_path, inv = load_inventory(args, repo, skill)
    defaults = inv.get("defaults", {})
    listed = devices = [{**defaults, **d} for d in inv.get("devices") or []]
    if args.site:
        devices = [d for d in devices if d.get("site") == args.site]
    if args.device:
        devices = [d for d in devices if d["name"] == args.device]
    # the REST API collectors: FMCs (FTD versions), FortiGate IPS logs and Check Point VPN settings (api_collectors.py)
    fmcs, fgts, mgmts, api_problems = api_collectors.targets(inv, devices, args.site, args.device)
    if not devices and not fmcs:
        sys.exit("no devices match that target")

    try:
        creds = credentials.Credentials(inv.get("credentials"))
    except credentials.CredentialError as e:
        sys.exit(f"{inv_path}: {e}")
    profiles, passwords, failures, results, locked = {}, {}, [], {}, []
    for d in devices:
        try:
            profiles.setdefault(d["device_type"], load_profile(d["device_type"]))
        except ValueError as e:
            failures.append({"device": d["name"], "error": str(e)})
            continue
        try:
            passwords[cred_key(d)] = creds.get(cred_key(d))  # one lookup per name, then cached
        except credentials.CredentialError as e:
            failures.append({"device": d["name"], "error": str(e)})
            locked.append(cred_key(d))
    # one device without a password is that device's failure; stop only when nothing can be read
    if locked and not passwords and not fmcs and not any(has_secret(creds, e["credential"]) for e in fgts):
        prereq.stop(skill, "no_password", names=list(dict.fromkeys(locked)), failures=failures)
    failed = {f["device"] for f in failures}
    todo = [d for d in devices if d["name"] not in failed]

    repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        git(repo, "init", "-q")
        (repo / ".gitignore").write_text(".snapshot/\n", encoding="utf-8")
    state_dir = repo / ".snapshot"
    state_dir.mkdir(exist_ok=True)
    up_file = state_dir / "uptime.json"
    last_up = json.loads(up_file.read_text()) if up_file.exists() else {}

    taken_iso = dt.datetime.now().isoformat(timespec="seconds")
    do_state = not getattr(args, "no_state", False)
    full = getattr(args, "full", False)

    def work(d):
        try:
            return d, collect(d, profiles[d["device_type"]], passwords[cred_key(d)], args.health,
                              state=do_state, full=full), None
        except Exception as e:  # keep going: one bad device never stops the run
            return d, None, (str(e).strip().splitlines() or [type(e).__name__])[0]

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for d, res, err in pool.map(work, todo):
            if err:
                failures.append({"device": d["name"], "error": err})
            else:
                results[d["name"]] = (d, res)

    held_keys = hide_saved_keys(repo)      # before this run removes a file, so the report names each one
    reboots, recent, unsupported, health, cmd_errors = [], [], {}, {}, {}
    state, no_data, privilege, skipped, timing, removed = {}, {}, {}, {}, {}, {}
    for name, (d, res) in results.items():
        folder = repo / d.get("site", "unassigned") / name
        folder.mkdir(parents=True, exist_ok=True)
        for fname, text in res["files"].items():
            (folder / fname).write_bytes(text.encode("utf-8"))
        old = retired(folder, profiles[d["device_type"]], res["vrfs"], res["vrfs_read"])
        for f in old:  # its command is gone from the profile: a file left behind would go stale
            f.unlink()
        if old:
            removed[name] = [f.name for f in old]
        if res["unsupported"]:
            unsupported[name] = res["unsupported"]
        if res["command_errors"]:
            cmd_errors[name] = res["command_errors"]
        if res["no_data"]:
            no_data[name] = res["no_data"]
        if res["skipped_by_when"]:
            skipped[name] = sorted(set(res["skipped_by_when"]))
        privilege[name] = res["privilege"]
        timing[name] = res["run"]
        if do_state:
            sdir, spdir, prev_taken = rotate(state_dir, "state", d, name)
            for fname, text in res["state"].items():
                (sdir / fname).write_bytes(text.encode("utf-8"))
            (sdir / "_taken.txt").write_text(taken_iso + "\n", encoding="utf-8")
            state[name] = {"dir": str(sdir), "files": sorted(res["state"]), "rejected": res["unsupported_state"],
                           "no_data": res["no_data_state"], "vrfs": res["vrfs"],
                           "invalid_vrfs": sorted(set(res["invalid_vrfs"])),
                           "previous": {"dir": str(spdir), "taken": prev_taken} if spdir.exists() else None}
        prev, now = last_up.get(name), res["uptime"]
        if prev is not None and now is not None and now < prev:
            reboots.append({"device": name, "uptime_before_s": prev, "uptime_now_s": now})
        if now is not None:
            last_up[name] = now
            if now < 86400:  # catches a reboot even with no earlier snapshot to compare against
                recent.append({"device": name, "uptime_s": now, "reload_reason": res["reload_reason"]})
        if args.health:
            hdir, pdir, prev_taken = rotate(state_dir, "health", d, name)
            for fname, text in res["health"].items():
                (hdir / fname).write_bytes(text.encode("utf-8"))
            (hdir / "_taken.txt").write_text(taken_iso + "\n", encoding="utf-8")
            health[name] = {"dir": str(hdir), "files": sorted(res["health"]), "uptime_s": now,
                            "rejected": res["unsupported_health"],
                            "previous": {"dir": str(pdir), "taken": prev_taken} if pdir.exists() else None}
            if d["device_type"] == "checkpoint_gaia" and (log := res["health"].get("show-syslog-logs.txt")):
                n = len(log.encode("utf-8"))
                if n >= 523264:  # 512 KiB (524288) minus 1 KiB; Gaia can drop the newest lines
                    health[name]["syslog_warning"] = (
                        f"syslog output is {n} bytes, near the 512 KiB where it appears to stop: "
                        "the newest entries may be missing")
    up_file.write_text(json.dumps(last_up, indent=1), encoding="utf-8")

    hosts = None
    if do_state:
        try:  # a join error must never cost the run its commit
            hosts = write_hosts(state_dir, [{"name": n, "platform": profiles[d["device_type"]].get("host_table", d["device_type"]),
                                             "outputs": res["outputs"]} for n, (d, res) in sorted(results.items())])
        except Exception as e:
            hosts = {"error": f"host table not built: {type(e).__name__}: {e}"}

    api = api_collectors.run(fmcs, fgts, repo, creds, mgmts=mgmts, devices=devices, listed=listed)

    # a health run has moved the last run's files by now: name each file where it is
    held_keys = [moved if (repo / (moved := f.replace(".snapshot/health/", ".snapshot/health-prev/", 1))).exists() else f
                 for f in held_keys]
    redaction = {"on": True, **({"vpn_keys": {
        "files": [f for f in held_keys if (repo / f).exists()], "removed": [f for f in held_keys if not (repo / f).exists()],
        "warning": KEYS_WARNING}} if held_keys else {})}
    mark = repo / REDACTION_MARK
    if not mark.exists():
        had_history = git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False).strip() != ""
        if had_history:
            redaction["history_warning"] = HISTORY_WARNING
        mark.write_text("Secret values in this repo are redacted by network-snapshot (ADR 0005).\n"
                        + (HISTORY_WARNING + "\n" if had_history else ""), encoding="utf-8")

    warnings = {}
    for name, (d, res) in results.items():
        first = profiles[d["device_type"]]["commands"][0]["cmd"]
        if first in res["unsupported"]:
            warnings[name] = f"{first} was rejected, and its output was not saved. Set up a read-only account as in network-setup/references/accounts.md."

    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    target = f"site {args.site}" if args.site else f"device {args.device}" if args.device else "all"
    git(repo, "add", "-A")
    # device state is never committed, also where the user's own repo has no .gitignore for it
    git(repo, "rm", "-rq", "--cached", "--ignore-unmatch", ".snapshot")
    changed = [l.split("\t", 1) for l in git(repo, "diff", "--cached", "--name-status").splitlines() if l]
    commit = None
    if changed:
        msg = (f"snapshot {stamp} {target}: {len(results) - len(warnings)} ok, {len(failures)} failed"
               + (f", {len(warnings)} with rejected config" if warnings else ""))
        git(repo, "-c", "user.name=network-snapshot", "-c", "user.email=network-snapshot@localhost",
            "commit", "-q", "-m", msg)
        commit = git(repo, "rev-parse", "--short", "HEAD").strip()

    by_device = {}
    for status, path in changed:
        parts = Path(path).parts
        if len(parts) >= 3:
            by_device.setdefault(parts[1], []).append(f"{status} {parts[2]}")
    report = {
        "taken": stamp, "target": target, **snapshotrepo.report_fields(loc), "commit": commit,
        "first_snapshot": commit is not None and git(repo, "rev-list", "--count", "HEAD").strip() == "1",
        "redaction": redaction,
        "devices_ok": sorted(results), "failures": failures, "reboots": reboots,
        "up_less_than_24h": recent,
        "changed": by_device, "unchanged": sorted(n for n in results if n not in by_device),
        "unsupported_commands": unsupported,
        **({"warnings": warnings} if warnings else {}),
        "no_data_commands": no_data,
        "skipped_by_when": skipped,
        "privilege": {n: p for n, p in privilege.items() if p is not None},
        "command_errors": cmd_errors,
        "retired_files": removed,
        "run": timing,
    }
    if do_state:
        report["state"] = state
        report["hosts"] = hosts
    if args.health:
        report["health"] = health
    if any(api.values()) or api_problems:
        report["api_failures"] = api.pop("failures")
        report["api"] = {"fmc": api.pop("fmc"), "fortigate_logs": api.pop("fortigate_logs"), "problems": api_problems,
                         **{k: v for k, v in api.items() if v}}
    (state_dir / "last-report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps(report, indent=1))


ASKED_REPORT = "last-asked-report.json"


def asked_list(path):
    """[(device, [commands])] from the file a skill wrote for --run-commands:
    {"devices": [{"device": name, "commands": ["show ..."]}]}."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = doc.get("devices") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{path}: no 'devices' list")
    return [(str(e.get("device")), [c for c in e.get("commands") or []]) for e in entries if isinstance(e, dict)]


def run_asked(args):
    """--run-commands FILE: run only the read commands another skill asked for (network-vuln-scan,
    after the user said yes to the exact commands and devices), on inventory devices only. Every
    command is checked read-only (show, get, display; no writing pipe) before anything connects
    and again right before it is sent; a refused one is listed, never sent. The output is saved
    in each device's folder like a profile command's and committed, except what the profile lists
    under never_committed (VPN status), which goes to .snapshot/state. Prints a JSON report, also
    kept in .snapshot/last-asked-report.json. The full snapshot report is left as it was."""
    loc = snapshotrepo.resolve(repo=args.repo, network=getattr(args, "network", None))
    snapshotrepo.announce(loc)
    repo = loc["path"]
    inv_path, inv = load_inventory(args, repo, "network-snapshot")
    defaults = inv.get("defaults", {})
    by_name = {d["name"]: {**defaults, **d} for d in inv.get("devices") or []}
    try:
        asked = asked_list(args.run_commands)
    except (OSError, ValueError) as e:
        sys.exit(f"--run-commands: {e}")
    refused, failures, todo = [], [], []
    for name, cmds in asked:
        good = []
        for c in cmds:
            try:
                check_command(c if isinstance(c, str) else "")
                if "{" in c or "}" in c:
                    raise ValueError(f"refused, a template is not a command: {c!r}")
            except ValueError as e:
                refused.append({"device": name, "command": str(c), "error": str(e)})
                continue
            good.append(" ".join(c.split()))
        if name not in by_name:
            failures.append({"device": name, "error": "not a device in the inventory"})
        elif good:
            todo.append((by_name[name], list(dict.fromkeys(good))))
    try:
        creds = credentials.Credentials(inv.get("credentials"))
    except credentials.CredentialError as e:
        sys.exit(f"{inv_path}: {e}")
    ready, locked = [], []
    for d, cmds in todo:
        try:
            ready.append((d, cmds, load_profile(d["device_type"]), creds.get(cred_key(d))))
        except (ValueError, KeyError, credentials.CredentialError) as e:
            failures.append({"device": d["name"], "error": str(e)})
            if isinstance(e, credentials.CredentialError):
                locked.append(cred_key(d))
    if locked and not ready:
        prereq.stop("network-snapshot", "no_password", names=list(dict.fromkeys(locked)), failures=failures)

    def work(item):
        d, cmds, prof, pw = item
        try:
            return d, collect_asked(d, prof, pw, cmds), None
        except Exception as e:  # one bad device never stops the others
            return d, None, (str(e).strip().splitlines() or [type(e).__name__])[0]

    saved, rejected, errors, written = {}, {}, {}, []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for d, res, err in pool.map(work, ready):
            if err:
                failures.append({"device": d["name"], "error": err})
                continue
            folder = repo / d.get("site", "unassigned") / d["name"]
            folder.mkdir(parents=True, exist_ok=True)
            for fname, text in res["files"].items():
                (folder / fname).write_bytes(text.encode("utf-8"))
                written.append((folder / fname).relative_to(repo).as_posix())
            if res["state"]:                    # device state stays out of git, with its own time
                sdir = device_state_dir(repo, d.get("site"), d["name"])
                sdir.mkdir(parents=True, exist_ok=True)
                for fname, text in res["state"].items():
                    (sdir / fname).write_text(text, encoding="utf-8", newline="\n")
                    (sdir / f"_taken-{fname}").write_text(dt.datetime.now().isoformat(timespec="seconds") + "\n",
                                                          encoding="utf-8")
            if res["saved"]:
                saved[d["name"]] = [{"command": c, "file": slug(c)} for c in res["saved"]]
            if res["rejected"]:
                rejected[d["name"]] = res["rejected"]
            if res["command_errors"]:
                errors[d["name"]] = res["command_errors"]
    commit = None
    if written and (repo / ".git").exists():
        git(repo, "add", "--", *written)
        if git(repo, "diff", "--cached", "--name-only").strip():
            stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
            git(repo, "-c", "user.name=network-snapshot", "-c", "user.email=network-snapshot@localhost",
                "commit", "-q", "-m", f"snapshot {stamp} asked commands: {sum(map(len, saved.values()))} saved on "
                f"{len(saved)} device(s)")
            commit = git(repo, "rev-parse", "--short", "HEAD").strip()
    report = {"kind": "asked-commands", "taken": dt.datetime.now().isoformat(timespec="seconds"), **snapshotrepo.report_fields(loc),
              "commit": commit, "saved": saved, "refused": refused, "rejected": rejected,
              "command_errors": errors, "failures": failures}
    state_dir = repo / ".snapshot"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / ASKED_REPORT).write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps(report, indent=1))
    return report


def main():
    ap = argparse.ArgumentParser(description="Read-only multi-vendor network snapshot to git.")
    ap.add_argument("--inventory", help="inventory file (default: inventory.yaml inside the snapshot repo)")
    ap.add_argument("--repo", help="the snapshot repo (git) for this run; default: the one chosen on first use")
    ap.add_argument("--network", help="use this network's snapshot repo from the settings file; "
                                      "with --set-repo, the network to save it under")
    ap.add_argument("--set-repo", metavar="PATH",
                    help="save PATH as the snapshot repo (of --network NAME, else the default network) and exit")
    ap.add_argument("--replace", action="store_true",
                    help="with --set-repo: allow moving a network that already points to another folder")
    ap.add_argument("--site")
    ap.add_argument("--device")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--health", action="store_true",
                    help="also run each profile's health_commands; saved under .snapshot/health, never committed")
    ap.add_argument("--no-state", action="store_true",
                    help="skip the state_commands (ARP, MAC tables, bindings, protocol detail) and the host table")
    ap.add_argument("--full", action="store_true",
                    help="also run the heavy state commands marked 'tier: full' (per-neighbor routes, full LSDB)")
    ap.add_argument("--set-credential", metavar="NAME",
                    help="store a password in the OS store under NAME (a username, or an inventory 'credential' name)")
    ap.add_argument("--check-profiles", action="store_true", help="load every vendor profile and exit")
    ap.add_argument("--run-commands", metavar="FILE",
                    help="run only the read commands this JSON file asks for, per device (written by "
                         "network-vuln-scan after the user said yes); output saved and committed like the profile's")
    args = ap.parse_args()

    if args.set_credential:
        pw = getpass.getpass(f"Password for {args.set_credential} (stored in the OS credential store): ")
        credentials.store(args.set_credential, pw)
        print(f"stored: service '{credentials.SERVICE}', user '{args.set_credential}'")
        return
    if args.set_repo:
        try:
            out = snapshotrepo.set_repo(args.set_repo, args.network, args.replace)
        except snapshotrepo.RepoError as e:
            snapshotrepo.fail(e)
        made = " (folder created)" if out["created"] else ""
        print(f"Snapshot repo for network '{out['network']}': {out['path']}{made}")
        if out["replaced"]:
            print(f"Replaced: network '{out['network']}' was {out['replaced']} (that folder is left as it is)")
        print(f"Saved in {out['settings']}. Default network: {out['default']}. "
              "Runs that pass no --repo or --network use the default.")
        return
    if args.check_profiles:
        for p in sorted(PLATFORMS.glob("*.yaml")):
            try:
                prof = load_profile(p.stem)
                print(f"OK      {p.stem}: {len(prof['commands'])} snapshot + {len(prof['health_commands'])} health"
                      f" commands ({prof.get('status', 'untested')})")
            except Exception as e:
                print(f"REFUSED {p.stem}: {e}")
        return
    try:
        if args.run_commands:
            run_asked(args)
            return
        run(args)
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e, skill_name(args))


if __name__ == "__main__":
    main()
