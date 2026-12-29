# ============================================================
# Script:       coverage.py
# Purpose:      Coverage gaps: what a vulnerability scan run could not get (a device the last
#               snapshot did not reach, a command the account may not run, a missing output or
#               advisory data, a condition no saved output shows), each with the exact change that
#               closes it, compared with the last run (new, still open, fixed). Also proposes show
#               commands for the network-snapshot profile when a condition stays unconfirmed for
#               lack of one, and adds one to the profile only from the approved profile command
#               (issue #25).
# Author:       G Talks Tech
# Notes:        Run history lives in <out>/history/coverage-gaps.json (out: the scan's --out, default
#               ~/network-security), next to the reports. The scan reads it; only a finished run
#               (write_history) or the approved profile command writes anything. Gap keys are stable
#               (kind, device, command or feature) so a gap is tracked across runs. FMC gaps (an
#               FMC that could not be read for its FTD versions) name the FMC as their device and
#               count as checked only on a run that tried the FMC (issue #30).
# ============================================================
import datetime as dt
import json
import os
import re
from pathlib import Path

import yaml

import advisories
import modelcalls
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from snapshotfiles import READ_VERBS, check_command, ran_later, slug  # network-snapshot's read-only rule; its file names

HERE = Path(__file__).resolve().parent
SETTINGS = HERE.parent / "settings"
PROFILES = HERE.parent.parent / "network-snapshot" / "platforms"
ASKED_REPORT = "last-asked-report.json"      # network-snapshot's report of commands run on request
HISTORY = Path("history") / "coverage-gaps.json"
STALE_DAYS = 7
RUNS_KEPT = 50

# Report order: what blocks the most first.
KIND_LABEL = {"unreachable": "device not reached", "no_snapshot": "no snapshot",
              "rejected": "command not allowed", "api_access": "API access", "command_failed": "command failed",
              "output": "output missing or unreadable", "parser": "config not read (no config reader)",
              "advisories": "advisory data", "support": "end of security support not known",
              "key": "missing key", "condition": "condition not in the saved output",
              "by_hand": "checked by hand only"}
KINDS = tuple(KIND_LABEL)
SNAPSHOT_KINDS = ("unreachable", "rejected", "command_failed")   # read from the snapshot's own report


def base(cmd):
    """A check command without its output filter: what a snapshot profile would save."""
    return cmd.split(" | ", 1)[0].strip()


def role_hints():
    return (yaml.safe_load((SETTINGS / "coverage.yaml").read_text(encoding="utf-8")) or {}).get("role_hint") or {}


def _role(platform, cmd, hints):
    return (hints.get(platform) or hints.get("default") or "let the account run '{cmd}'").format(cmd=cmd)


# ---------- inputs ----------
def load_snapshot_report(repo):
    """network-snapshot's report of its last run (<repo>/.snapshot/last-report.json): per-device
    failures, rejected commands and command errors. None when there is none or it can't be read."""
    path = Path(repo) / ".snapshot" / "last-report.json"
    try:
        rep = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return rep if isinstance(rep, dict) else None


def refused_commands(repo):
    """{device: the commands it refused in network-snapshot's last run}, without the ones that ran
    since then on request (<repo>/.snapshot/last-asked-report.json)."""
    snap = load_snapshot_report(repo) or {}
    try:
        asked = json.loads((Path(repo) / ".snapshot" / ASKED_REPORT).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        asked = {}
    newer = isinstance(asked, dict) and ran_later(asked, snap)
    ran = {n: {s.get("command") for s in v} for n, v in (asked.get("saved") or {}).items()} if newer else {}
    return {n: [c for c in cmds if c not in ran.get(n, ())] for n, cmds in (snap.get("unsupported_commands") or {}).items()}


def profile_commands(platform, profiles=None):
    """The commands a network-snapshot profile saves on a default run, committed or as device state, or
    None when there is no such profile."""
    if not re.match(r"^[a-z0-9_]+$", str(platform or "")):
        return None
    try:
        prof = yaml.safe_load((Path(profiles or PROFILES) / f"{platform}.yaml").read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    return [str(c.get("cmd")) for c in (prof.get("commands") or []) + (prof.get("state_commands") or [])
            if isinstance(c, dict) and c.get("cmd") and c.get("tier") != "full"]


def covered(cmd, saved, config_cmd=None):
    """The profile command whose saved output holds cmd's output, or None: the same command, or the
    command that saves the whole config when cmd is a form of it (show running-config -> show
    running-config view full) or a section of it (FortiOS show -> show vpn ssl settings). Any other
    longer command is not taken as covering a shorter one (show ip interface brief is not show ip
    interface)."""
    b = base(cmd).lower()
    for c in saved or []:
        if c.lower() == b:
            return c
    cc = (config_cmd or "").lower()
    if cc and (cc.startswith(b + " ") or b.startswith(cc + " ")):
        return config_cmd
    return None


def cache_age_days(cache):
    try:
        fetched = dt.datetime.fromisoformat(cache.get("fetched", ""))
    except (ValueError, TypeError):
        return 999
    fetched = fetched if fetched.tzinfo else fetched.replace(tzinfo=dt.timezone.utc)
    return (dt.datetime.now(dt.timezone.utc) - fetched).days


PSIRT_TIP = ("Cisco devices are scanned without a Cisco PSIRT API key, so their CVEs are matched from "
             "Cisco's CSAF advisories and CVE.org release lists. With the key (free with any Cisco.com "
             "account), each run asks Cisco's openVuln API, the data behind Cisco's Software Checker, "
             "which advisories affect each Cisco software version in use: exact matching per release, "
             "Cisco's own severity rating (SIR), and the first fixed release to upgrade to. Only the OS "
             "type and version string are sent to Cisco, never a device name, address or config")
PSIRT_FIX = ("To set it up: sign in at https://apiconsole.cisco.com, open My Apps & Keys, Register a New "
             "App (application type Service, grant type Client Credentials, API: Cisco PSIRT openVuln API). "
             "Store its client ID and secret as the credentials 'cisco-psirt-client-id' and "
             "'cisco-psirt-client-secret' the way the device passwords are stored: python snapshot.py "
             "--set-credential cisco-psirt-client-id (then the same for cisco-psirt-client-secret), or the "
             "environment variables NETOPS_SECRET_CISCO_PSIRT_CLIENT_ID and "
             "NETOPS_SECRET_CISCO_PSIRT_CLIENT_SECRET, or the inventory's credentials command. The next run "
             "uses it.")


def _cisco_devices(facts):
    cisco = advisories.openvuln_platforms()     # the key does nothing for IOS XR or ISE
    return [d["name"] for d in facts if d.get("platform") in cisco]


KEY_OK = ("used", "key set")      # the key was found (and used, or no version to ask about)


def psirt_status(cache):
    """'used', 'key set', 'no key', 'failed' or None (no fetch with Cisco gear yet): the last
    advisory refresh's use of the Cisco PSIRT key."""
    return ((cache or {}).get("cisco_psirt") or {}).get("status")


NVD_TIP = ("The last advisory refresh ran without an NVD API key. NVD answers 5 requests per 30 seconds "
           "without one and 50 with one, so the first fetch for a vendor takes several minutes and a busy "
           "NVD can cut a refresh short. The key is free and only speeds up the fetch: the CVEs matched are "
           "the same")
NVD_FIX = ("Request a key at https://nvd.nist.gov/developers/request-an-api-key, then set it as the "
           "environment variable NVD_API_KEY in your own shell (or the scheduled job's environment) before "
           "the run. The scan reads it from there and never stores it.")
TIPS_SHOWN = Path("history") / "tips-shown.json"


def fallback_gap(out, platform, names, pcfg, cache):
    """A gap for the CVEs whose vendor could not be reached (vendor_retry), so that their versions
    are CVE.org's: it leaves out some versions the vendor lists as affected."""
    recs = cache.get("records") or {}
    left = [c for c in cache["platform_cves"][platform]
            if (recs.get(c) or {}).get("vendor_retry") and str(recs[c].get("source")).startswith("CVE.org")]
    if left:
        vendor = pcfg.get("vendor", platform)
        out.add(f"advisories:fallback:{platform}", "advisories", names, f"{vendor}'s own advisories for {len(left)} "
                f"CVE(s) could not be read, so their versions come from CVE.org, which can leave out a version "
                f"{vendor} lists as affected", "scan again later: the next run asks only for the missing ones")


def setup_tips(facts, cache):
    """The optional keys that would improve this scan ({id, text, fix}), listed in the report's
    closing section 'Ways to improve this scan' while they apply: the Cisco PSIRT key whenever Cisco
    devices are in scope and the last refresh did not find a usable key, and the NVD API key when
    the last refresh ran without one."""
    tips = psirt_tip(cache) if _cisco_devices(facts) else []
    return tips + nvd_tip(cache)


def nvd_tip(cache):
    """The NVD API key tip: [] unless the last refresh recorded that it ran without the key."""
    if (cache or {}).get("nvd_key") is not False:
        return []
    return [{"id": "nvd-api-key", "text": NVD_TIP, "fix": NVD_FIX}]


def tips_once(out_dir, tips):
    """The tips not shown in chat yet, each marked shown in <out>/history/tips-shown.json: a tip
    reaches the chat once, on the first run that would benefit; the report keeps listing it.
    A tip's variant (the PSIRT key found but failing) counts as a tip of its own."""
    path = Path(out_dir).expanduser() / TIPS_SHOWN
    try:
        shown = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        shown = {}
    shown = shown if isinstance(shown, dict) else {}
    new = [t for t in tips if _tip_key(t) not in shown]
    if new:
        stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        shown.update({_tip_key(t): stamp for t in new})
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(shown, indent=1), encoding="utf-8")
        except OSError:
            pass        # not recorded: the tip shows again next run, never lost
    return new


def _tip_key(t):
    return t["id"] + (f":{t['variant']}" if t.get("variant") else "")


def psirt_tip(cache):
    """The Cisco PSIRT key tip for this cache's key status ([] when the key was found)."""
    if psirt_status(cache) in KEY_OK:
        return []
    if psirt_status(cache) == "failed":
        why = ((cache or {}).get("cisco_psirt") or {}).get("why") or "no reason given"
        return [{"id": "cisco-psirt-key", "variant": "failed",
                 "text": f"The Cisco PSIRT API key was found but could not be used ({why}). "
                 "Cisco CVEs were matched from Cisco's CSAF advisories and CVE.org instead, without Cisco's "
                 "severity rating (SIR) or first fixed releases",
                 "fix": "Check that the stored client ID and secret are the ones apiconsole.cisco.com shows for "
                        "the app (My Apps & Keys) and that the app has the Cisco PSIRT openVuln API; "
                        "if Cisco was down, the next run tries again."}]
    return [{"id": "cisco-psirt-key", "text": PSIRT_TIP, "fix": PSIRT_FIX}]


# ---------- the gaps ----------
class _Gaps:
    def __init__(self):
        self.by_key = {}

    def add(self, key, kind, devices, what, fix, source="scan", **extra):
        g = self.by_key.get(key)
        if g is None:
            g = self.by_key[key] = {"key": key, "kind": kind, "devices": list(devices), "what": what, "fix": fix,
                                    "cves": [], "source": source, **extra}
        return g

    def cve(self, key, cid):
        g = self.by_key.get(key)
        if g is not None and cid not in g["cves"]:
            g["cves"].append(cid)

    def sorted(self):
        return sorted(self.by_key.values(), key=_order)


def _order(g):
    """Worst kind first, then by device and key."""
    return (KINDS.index(g["kind"]) if g.get("kind") in KINDS else len(KINDS), (g.get("devices") or [])[:1],
            g.get("key", ""))


def _reach_fix(err, dev):
    host, acct = dev.get("host") or "the device", dev.get("credential") or dev.get("username") or "its account"
    if re.search(r"no password found|credential", err, re.I):
        return f"store the password for '{acct}': python snapshot.py --set-credential {acct}, then run network-snapshot"
    if re.search(r"authenticat|permission denied|login", err, re.I):
        return (f"the device refused the account '{acct}': check the username in the inventory and the stored "
                f"password (python snapshot.py --set-credential {acct}), and that the account may log in over SSH")
    if re.search(r"no profile for device_type", err, re.I):
        return f"set a supported device_type for {dev.get('name')} in the inventory, or add a network-snapshot profile"
    if re.search(r"time(d)? ?out|refused|unreachable|no route|getaddrinfo|errno|tcp|connect", err, re.I):
        return (f"make {host} reachable over SSH (TCP 22) from the machine that runs network-snapshot, "
                "then run network-snapshot again")
    return f"fix what stopped the snapshot ('{err}'), then run network-snapshot again"


def gaps(facts, devices, unconfirmed, cache, platforms, snap, repo, no_cves=False,
         profiles=None, fmc=None, fgt=None):
    """Every coverage gap of this run, worst kind first: [{key, kind, devices, what, fix, cves,
    source, and for a condition a show command could settle: proposal {platform, command}}].

    facts: the device facts records; devices: their inventory entries; unconfirmed: the unconfirmed
    CVE findings; cache: the advisory cache (None: none); platforms: the merged platform settings;
    snap: load_snapshot_report(repo); fmc: the FMC reads of this
    run (vulnscan.fmc_state), for the FTDs they manage; fgt: the FortiGate IPS log reads of this run
    (vulnscan.fortigate_evidence)."""
    hints = role_hints()
    inv = {d["name"]: d for d in devices}
    snap = snap or {}
    fails = {f.get("device"): str(f.get("error") or "") for f in snap.get("failures") or []}
    rejected = snap.get("unsupported_commands") or {}
    errors = snap.get("command_errors") or {}
    when = f" (snapshot of {snap['taken']})" if snap.get("taken") else ""
    out = _Gaps()
    lost = {}        # device -> keys of the device-level gaps that hide its conditions
    profile_cache = {}

    def saved_for(p):
        if p not in profile_cache:
            profile_cache[p] = profile_commands(p, profiles)
        return profile_cache[p]

    def config_of(p):
        """The profile command that saves the config file the device facts read."""
        file = ((platforms.get(p) or {}).get("config") or {}).get("file")
        return next((c for c in saved_for(p) or [] if slug(c) == file), None)

    for d in facts:
        n, p = d["name"], d.get("platform")
        dev, pcfg = inv.get(n, {"name": n}), platforms.get(p) or {}
        folder = Path(repo) / str(d.get("site")) / n
        vcfg, ccfg = pcfg.get("version") or {}, pcfg.get("config") or {}
        files = {f for f in (vcfg.get("file"), vcfg.get("model_file"), ccfg.get("file"),
                             *(vcfg.get("jumbo_files") or ())) if f}
        files |= {slug(base(c)) for f in modelcalls.general_features(pcfg).values() for c in f["check"]}
        saved = saved_for(p) or []
        notes = d.get("notes") or []
        blocked = set()      # files whose command the device rejected or that failed
        lost[n] = []
        if d.get("source") == "fmc":       # an FTD read from FMC: no snapshot files (fmc_gaps)
            if not d.get("version"):
                out.add(f"output:{n}:fmc", "output", [n], f"FMC {d.get('managed_by')} lists no software version "
                        f"for {n}: no CVE could be matched", f"check {n} in FMC (Devices > Device Management): if "
                        "it is registered and its version shows there, report it with the device record "
                        "(GET .../devices/devicerecords/<id>, sanitized)", source="fmc")
            continue

        if n in fails:
            out.add(f"unreachable:{n}", "unreachable", [n], f"the last network-snapshot run did not reach "
                    f"{n}{when}: {fails[n]}. The scan used older saved output, if any", _reach_fix(fails[n], dev),
                    source="snapshot")
        if any(x.startswith("no snapshot folder") for x in notes):
            if n not in fails:
                out.add(f"no_snapshot:{n}", "no_snapshot", [n], f"no saved output for {n}: nothing could be read",
                        f"run network-snapshot for it (python snapshot.py --device {n})")
            lost[n].append(f"unreachable:{n}" if n in fails else f"no_snapshot:{n}")
            continue
        for cmd in rejected.get(n) or []:
            if slug(cmd) not in files:
                continue                       # an output this scan doesn't read: not its gap
            blocked.add(slug(cmd))
            out.add(f"rejected:{n}:{cmd}", "rejected", [n], f"{n} rejected '{cmd}'{when}, so {slug(cmd)} is "
                    "not in the snapshot", f"{_role(p, cmd, hints)}; if this software has no such command, "
                    f"remove it from the network-snapshot profile {p}", source="snapshot", command=cmd)
        for e in errors.get(n) or []:
            cmd = str(e.get("cmd") or "")
            if slug(cmd) not in files:
                continue
            blocked.add(slug(cmd))
            err = str(e.get("error") or "")
            fix = (f"give '{cmd}' more time: add 'timeout: 300' under it in the network-snapshot profile {p}, then "
                   "run network-snapshot again" if re.search(r"time|pattern not detected", err, re.I) else
                   f"run network-snapshot again; if '{cmd}' fails again ('{err}'), report it with the error")
            out.add(f"command_failed:{n}:{cmd}", "command_failed", [n], f"'{cmd}' failed on {n}{when}: {err}", fix,
                    source="snapshot", command=cmd)

        def gone(file):
            """The key of the gap that already explains a missing file, if any."""
            for k in out.by_key:
                if k.startswith(("rejected:", "command_failed:")) and k.split(":", 1)[1].startswith(f"{n}:") \
                        and slug(k.split(":", 2)[2]) == file:
                    return k
            return None

        cfg_file, cmd_for = ccfg.get("file"), (lambda f: next((c for c in saved if slug(c) == f), None))
        for x in notes:
            key = None
            if x.startswith("config file") and "missing" in x:
                key = gone(cfg_file) or out.add(
                    f"output:{n}:{cfg_file}", "output", [n], f"{cfg_file} is not in the snapshot of {n}: feature "
                    "conditions could not be read", f"run network-snapshot again for {n} (its profile saves it with "
                    f"'{cmd_for(cfg_file) or 'the config command'}')")["key"]
            elif x.startswith("software version not found"):
                vf = vcfg.get("file")
                if (folder / str(vf)).exists():
                    g = out.add(f"output:{n}:{vf}", "output", [n], f"no software version line in {vf} of {n}: no "
                                "CVE could be matched", f"check that {vf} holds the full '{cmd_for(vf) or 'version'}' "
                                "output; if it does, report the format with a sanitized copy of the file")
                    key = g["key"]
                else:
                    key = gone(vf) or out.add(
                        f"output:{n}:{vf}", "output", [n], f"{vf} is not in the snapshot of {n}: no CVE could be "
                        "matched", f"run network-snapshot again for {n} (its profile saves it with "
                        f"'{cmd_for(vf) or 'the version command'}')")["key"]
            elif x.startswith("config is nearly empty"):
                c = cmd_for(cfg_file) or "the config command"
                key = out.add(f"output:{n}:{cfg_file}", "output", [n], f"the saved config of {n} ({cfg_file}) is "
                              "nearly empty: the account likely cannot see the configuration",
                              f"{_role(p, c, hints)}, so it returns the whole configuration, then run "
                              "network-snapshot again")["key"]
            elif "parsed to no interfaces" in x:
                key = out.add(f"output:{n}:{cfg_file}", "output", [n], f"the saved config of {n} parsed to no "
                              "interfaces: feature conditions are unreliable", "save the config in the format the "
                              "reader expects" + (": for PAN-OS, the default brace format, not 'set cli "
                                                  "config-output-format set/json/xml'" if p == "paloalto_panos"
                                                  else f" (the full '{cmd_for(cfg_file) or 'config'}' output)")
                              + ", then run network-snapshot again")["key"]
            elif x.startswith("no config parser"):
                key = out.add(f"parser:{n}", "parser", [n], _parser_what(n, d, dev, pcfg, p),
                              _parser_fix(n, p, cmd_for(cfg_file) or cfg_file,
                                          manual=pcfg.get("cve_matching") == "manual"), commands=[])["key"]
            elif x.startswith("Jumbo Hotfix take not found"):
                jfiles = vcfg.get("jumbo_files") or []
                if not (jfiles and all(gone(f) for f in jfiles)):
                    out.add(f"output:{n}:jumbo-take", "output", [n],
                            f"Jumbo Hotfix take of {n} ({d['version']}) could not be read from the snapshot "
                            "(show-installer-cpinfo.txt and show-installer-packages-installed.txt missing or "
                            "unreadable, and the Management API returns only the major version): CVEs fixed in a "
                            "Jumbo Hotfix take cannot be ruled out by take",
                            "grant the snapshot account a read-only Gaia clish role with uid 0, shell /etc/cli.sh and "
                            "readonly-features including 'installer' so it can run 'show installer packages installed' "
                            "and 'show installer cpinfo' (never expert mode), or configure a Management API read-only "
                            "login (Read Only All profile; Management API Login enabled for Smart-1 Cloud) for the "
                            "major version plus clish installer access for the take, then run network-snapshot again")
            elif x.startswith("config parser failed"):
                key = out.add(f"output:{n}:{cfg_file}", "output", [n], f"the config reader failed on {n}: {x}",
                              f"report it with a sanitized copy of {cfg_file}; until it is fixed, check the "
                              "unconfirmed CVEs by hand")["key"]
            if key:
                lost[n].append(key)
        if cfg_file in blocked and gone(cfg_file):
            lost[n].append(gone(cfg_file))

    fmc_gaps(out, fmc)
    fgt_gaps(out, fgt)

    # advisory data
    in_scope = [d for d in facts if d.get("version")]
    if not no_cves:
        for d in in_scope:
            skipped = (d.get("cve_stats") or {}).get("not_listed") or []
            if skipped:
                n, vendor = d["name"], (platforms.get(d.get("platform")) or {}).get("vendor", d.get("platform"))
                g = out.add(f"advisories:not_listed:{n}", "advisories", [n], f"{len(skipped)} CVE(s) could not be "
                            f"decided for {n}: {vendor}'s list leaves out {d['version']} without saying it is not "
                            "affected", f"check them in {vendor}'s advisories, or move {n} to a release {vendor} "
                            "still supports")
                for cid in skipped:
                    out.cve(g["key"], cid)
        if cache is None:
            out.add("advisories:cache", "advisories", [], "no advisory cache: no CVE was matched",
                    "run 'vulnscan.py fetch' (needs HTTPS to CVE.org, NVD, CISA KEV, FIRST EPSS)")
        else:
            age = cache_age_days(cache)
            if age > STALE_DAYS:
                out.add("advisories:stale", "advisories", [], f"the advisory cache is {age} days old: newer KEV "
                        "entries and EPSS scores are missing", "run 'vulnscan.py fetch'")
            for p in sorted({d["platform"] for d in in_scope}):
                pcfg = platforms.get(p) or {}
                names = [d["name"] for d in in_scope if d["platform"] == p]
                if pcfg.get("cve_matching") == "manual":
                    for d in in_scope:
                        if d["platform"] == p:
                            out.add(f"by_hand:manual:{d['name']}", "by_hand", [d["name"]],
                                    f"{pcfg.get('vendor', p)} publishes no machine-readable CVE records: no CVE was "
                                    f"matched on {d['name']}", f"check version {d['version']} by hand at "
                                    f"{pcfg.get('psirt')}")
                elif p not in (cache.get("platform_cves") or {}):
                    out.add(f"advisories:{p}", "advisories", names, f"no {pcfg.get('vendor', p)} advisory data in "
                            "the cache: no CVE was matched on these devices", "run 'vulnscan.py fetch' (it fetches "
                            "the platforms in the inventory)")
                elif pcfg.get("advisory_source") == "fortinet_csaf":    # the source seen refusing a whole run
                    fallback_gap(out, p, names, pcfg, cache)
            cisco = _cisco_devices(in_scope)
            if cisco and psirt_status(cache) not in KEY_OK:
                out.add("key:cisco-psirt", "key", cisco, "no usable Cisco PSIRT API key: Cisco CVEs were matched "
                        "from Cisco's CSAF advisories and CVE.org, without Cisco's severity rating (SIR) or first "
                        "fixed releases",
                        "set up the free key as 'Ways to improve this scan' at the end of the report says")
            ov = cache.get("openvuln") or {}
            for d in in_scope:
                err = ((ov.get(d["platform"]) or {}).get(d["version"]) or {}).get("error")
                if err:
                    out.add(f"by_hand:openvuln:{d['name']}", "by_hand", [d["name"]], f"{err}: {d['name']}'s "
                            "CVEs were matched from Cisco CSAF and CVE.org", f"check version {d['version']} in "
                            f"Cisco's Software Checker ({(platforms.get(d['platform']) or {}).get('psirt')})")

    # conditions the saved output cannot show
    facts_by = {d["name"]: d for d in facts}
    for f in unconfirmed or []:
        for x in f["devices"]:
            n = x["device"]
            d = facts_by.get(n) or {}
            p = d.get("platform")
            pcfg = advisories.for_device(platforms.get(p) or {}, d)     # classic IOS: by_os
            if lost.get(n):
                for k in lost[n]:
                    out.cve(k, f["id"])
                    g = out.by_key.get(k)
                    if k.startswith("parser:") and g and x.get("check_commands"):   # the advisory's own
                        g["commands"] = list(dict.fromkeys(g["commands"] + x["check_commands"]))
                        g["fix"] = _parser_fix(n, p, config_of(p) or (pcfg.get("config") or {}).get("file"),
                                               g["commands"], manual=pcfg.get("cve_matching") == "manual")
                continue
            # every unconfirmed call says why it is unconfirmed (ADR 0004, modelcalls.reason)
            _reason_gap(out, n, p, f["id"], x, saved_for(p), config_of(p))
    for n, keys in lost.items():
        for k in keys:
            if k in out.by_key:
                out.by_key[k]["hides_conditions"] = True
    return out.sorted()


def _reason_gap(out, n, p, cid, x, saved, config_cmd):
    """The coverage gap behind one unconfirmed call of the run-time path, by its reason. The
    saved output lacks a check command: one gap per command, with the profile proposal that would
    save it. The advisory source that neither the script nor the model's web fetch could read:
    one gap per device. Not judged yet, proof not verified and not lab-tested are not gaps: the run
    had the data."""
    why = x["reason"]
    if why["code"] == "source not fetched" and why.get("gap"):
        g = out.add(f"advisories:unread:{n}", "advisories", [n], f"the vendor advisory of these CVEs on {n} could "
                    f"not be fetched by the script or by the model's web fetch: {why['text']}", why["closes"])
        out.cve(g["key"], cid)
    elif why["code"] == "output missing":
        for cmd in dict.fromkeys(base(c) for c in why.get("commands") or []):
            key = f"condition:{n}:{slug(cmd)}"
            by = covered(cmd, saved, config_cmd)
            # A section the saved whole config lacks (FortiOS 'show router ospf' under 'show'):
            # nothing is set there or the account cannot see it. Its own saved output settles it.
            section = bool(by) and by == config_cmd and cmd.lower().startswith(by.lower() + " ")
            propose = bool(saved) and (not by or section)
            out.add(key, "condition", [n], f"the snapshot of {n} has no saved output of '{cmd}', which the vendor "
                    "advisory uses to check the condition",
                    (f"add '{cmd}' to the network-snapshot profile {p} (proposed below: nothing changes until you "
                     "approve it), then run network-snapshot" if propose else
                     f"run network-snapshot again for {n} so '{cmd}' is saved") + f"; until then, run it on {n} by hand",
                    **({"proposal": {"platform": p, "command": cmd}} if propose else {}))
            out.cve(key, cid)
        if not why.get("commands"):
            g = out.add(f"condition:{n}:by-hand", "condition", [n], f"the saved output of {n} does not settle the "
                        "vendor's condition for these CVEs", why["closes"])
            out.cve(g["key"], cid)


def _parser_what(n, d, dev, pcfg, p):
    """What a device with no config reader for its platform leaves unseen."""
    tag = dev.get("exposure")
    exposure = (f"taken from the inventory (exposure: {tag})" if tag in ("public", "internal") else
                "assumed internet-facing (a firewall)" if d.get("internet_facing") else "assumed internal")
    return (f"no config reader for {pcfg.get('vendor', p)} ({p}) yet: the saved config of {n} is not read, so no "
            f"CVE condition on it can be confirmed and its internet exposure is {exposure}")


def _parser_fix(n, p, config, commands=(), manual=False):
    """The fix for a platform with no config reader: version only until one exists. config: the
    profile command that saves its config, else the config file name, else None. commands: the
    check commands of its unconfirmed CVEs (from their advisories), if any; manual: its CVEs are matched by
    hand anyway (cve_matching: manual), so there is no Unconfirmed list to check."""
    by_hand = "" if manual else (
        ", check each of its CVEs by hand (listed under Unconfirmed) " +
        (f"with {', '.join(repr(c) for c in commands)}" if commands else "against the vendor advisory"))
    return (f"until {p} has a config reader the scan is version only on {n}: set exposure: public in the inventory "
            f"if {n} faces the internet{by_hand}, and file a test report with a sanitized copy of its config"
            + (f" ('{config}')" if config else " (its full configuration)") + " so a reader can be added")


# ---------- FMC (FTD versions) ----------
FMC_ROLE = ("a read-only role is enough: in FMC, System > Users > User Roles, copy a role that has Devices > "
            "Device Management and clear every Modify permission, then give it to the API user")
FMC_USER = ("Use a dedicated API user for network-snapshot, not a person's GUI login (Cisco advises separate "
            "users)")


def with_support_gaps(gap_list, unknown):
    """The gaps with one more per device whose release has no end-of-security-support date from
    endoflife.date or the vendor's page (support.Lookup.unknown), worst kind first."""
    out = list(gap_list)
    for u in unknown or []:
        n, name, tr, page = u["device"], u["platform"], u.get("train"), u.get("vendor_page")
        if not tr:
            fix = f"report the version string of {n} ({u.get('version')}) so its release train can be read"
        elif page:
            fix = (f"run the scan interactively so the model reads {page} for {name} {tr} "
                   "(references/judging-calls.md, End of security support)")
        else:
            fix = (f"report {name} so a support-dates source is added for it (settings/platforms.yaml, "
                   "end_of_support)")
        out.append({"key": f"support:{n}", "kind": "support", "devices": [n], "cves": [], "source": "scan",
                    "what": f"no end-of-security-support date for {name} {tr or u.get('version')} on {n}: "
                            f"{u['why']}. The scan cannot warn if it gets no more security fixes", "fix": fix})
    return sorted(out, key=_order)


def fmc_gaps(out, fmc):
    """The gaps of network-snapshot's last read of each FMC (vulnscan.fmc_state): the FMC could not
    be reached, refused the user or the role, has no stored password, listed no device, or was never
    read. Each names the FMC as its device, and says when the FTD versions the scan used were read."""
    import credentials
    for f in fmc or []:
        n, acct, err = f["name"], f.get("account") or f.get("username"), f.get("error") or {}
        kind, text = err.get("kind"), err.get("text") or ""
        used = (f" The scan used the FTD versions read {str(f['read_at'])[:16].replace('T', ' ')}."
                if f.get("read_at") else " No FTD version from it is known yet.")
        port = f.get("port") or 443
        if kind == "key":
            out.add(f"key:fmc:{n}", "key", [n], f"no password found for the FMC API user '{acct}' of {n}.{used}",
                    f"store it the way device passwords are stored: python snapshot.py --set-credential {acct}, or "
                    f"the environment variable {credentials.env_name(str(acct))}, or the inventory's credentials "
                    f"command. {FMC_USER}; {FMC_ROLE}.", source="fmc")
        elif kind in ("unreachable", "tls"):
            fix = (f"FMC's certificate could not be checked ({text}): set ca_file: <the CA certificate that signed "
                   f"it> on the fmc entry {n} in the inventory (verify_tls: false only in a lab)" if kind == "tls" else
                   f"make {f.get('host')} reachable over HTTPS (TCP {port}) from the machine that runs "
                   "network-snapshot, then run network-snapshot again")
            out.add(f"unreachable:fmc:{n}", "unreachable", [n], f"FMC {n} could not be reached: {text}.{used}", fix,
                    source="fmc")
        elif kind == "auth":
            out.add(f"api_access:fmc:{n}", "api_access", [n], f"FMC {n} refused the API user '{f.get('username')}' "
                    f"({text}).{used}", f"check username: on the fmc entry {n} in the inventory and the stored "
                    f"password ('{acct}'), and that the REST API is on (System > Configuration > REST API "
                    f"Preferences). {FMC_USER}.", source="fmc")
        elif kind == "permission":
            out.add(f"api_access:fmc:{n}", "api_access", [n], f"FMC {n} would not let '{f.get('username')}' read its "
                    f"devices ({text}).{used}", f"give '{f.get('username')}' a role that may read Device "
                    f"Management: {FMC_ROLE}.", source="fmc")
        elif kind:
            out.add(f"api_access:fmc:{n}", "api_access", [n], f"FMC {n} could not be read: {text}.{used}",
                    "run network-snapshot again; if it fails the same way, report it with this error", source="fmc")
        elif f.get("tried") and not f.get("devices"):
            out.add(f"api_access:fmc:{n}", "api_access", [n], f"FMC {n} listed no managed device to "
                    f"'{f.get('username')}': no FTD version was read",
                    f"if {n} manages FTD devices, give '{f.get('username')}' access to the domains they are in "
                    "(System > Users > the user > Domains), with a role that may read Device Management",
                    source="fmc")
        elif not f.get("tried") and not f.get("read_at"):
            out.add(f"no_snapshot:fmc:{n}", "no_snapshot", [n], f"the FTD devices of FMC {n} have never been read: "
                    "no FTD version is known", "run network-snapshot (scripts/snapshot.py): it reads FMC's device "
                    "records over its REST API (GET only); if it reported an FMC failure, close that first",
                    source="fmc")


# ---------- FortiGate IPS log over the REST API (issue #36) ----------
FGT_SOURCE = "fortigate_api"
FGT_SETUP = ("references/fortinet.md, 'IPS log over the REST API': a REST API admin with a read-only profile "
             "that has Log & Report read (loggrp read), trusted hosts set to the machine that runs network-snapshot")
FGT_WHY = ("so attacks on a CVE a device here is affected by are not raised to P1 as targeted from this "
           "FortiGate's log")


def fgt_gaps(out, fgt):
    """The gaps of network-snapshot's last read of each FortiGate's IPS log (vulnscan.fortigate_evidence):
    no api_credential in the inventory, no stored key, not reachable, the key or the profile refused,
    the log source empty or missing, or never read. Each names the FortiGate as its device."""
    import credentials
    for f in fgt or []:
        n, err = f["name"], f.get("error") or {}
        kind, text, acct = err.get("kind"), err.get("text") or "", f.get("account")
        if not f.get("configured"):
            out.add(f"api_access:fgt-log:{n}", "api_access", [n], f"the IPS log of FortiGate {n} is not read: the "
                    f"inventory gives it no api_credential, {FGT_WHY}",
                    f"create the API user ({FGT_SETUP}), store its key: python snapshot.py --set-credential "
                    f"fortigate-api-{n}, then set api_credential: fortigate-api-{n} on {n} in the inventory "
                    "(or pass exported logs with --events)", source=FGT_SOURCE)
            continue
        used = (f" The scan used the log as network-snapshot read it {str(f['read_at'])[:16].replace('T', ' ')}."
                if f.get("read_at") else " Its log has never been read.")
        port = f.get("port") or 443
        if kind == "key":
            out.add(f"key:fgt-log:{n}", "key", [n], f"no REST API key found for FortiGate {n} ('{acct}').{used}",
                    f"store it the way device passwords are stored: python snapshot.py --set-credential {acct}, or "
                    f"the environment variable {credentials.env_name(str(acct))}, or the inventory's credentials "
                    f"command ({FGT_SETUP})", source=FGT_SOURCE)
        elif kind in ("unreachable", "tls"):
            fix = (f"the FortiGate's certificate could not be checked ({text}): set ca_file: <the CA certificate "
                   f"that signed it> on {n} in the inventory (verify_tls: false only in a lab)" if kind == "tls" else
                   f"make {f.get('host')} reachable over HTTPS (TCP {port}) from the machine that runs "
                   f"network-snapshot (set api_host / api_port on {n} if the API listens elsewhere), then run "
                   "network-snapshot again")
            out.add(f"unreachable:fgt-log:{n}", "unreachable", [n], f"the REST API of FortiGate {n} could not be "
                    f"reached: {text}.{used}", fix, source=FGT_SOURCE)
        elif kind == "auth":
            out.add(f"api_access:fgt-log:{n}", "api_access", [n], f"FortiGate {n} refused the REST API key "
                    f"'{acct}' ({text}).{used}",
                    f"check that the key stored as '{acct}' is the current one (execute api-user generate-key "
                    f"<user> makes a new one and voids the old), and that the API user's trusthost includes the "
                    f"machine that runs network-snapshot ({FGT_SETUP})", source=FGT_SOURCE)
        elif kind == "permission":
            out.add(f"api_access:fgt-log:{n}", "api_access", [n], f"FortiGate {n} would not let the API user read "
                    f"its IPS log ({text}).{used}",
                    "give the API user's admin profile Log & Report read: config system accprofile, edit "
                    "<profile>, set loggrp read", source=FGT_SOURCE)
        elif kind == "source":
            out.add(f"api_access:fgt-log:{n}", "api_access", [n], f"FortiGate {n} has no IPS log where "
                    f"network-snapshot read it ({text}).{used}",
                    f"set api_log_source: on {n} in the inventory to where its IPS log is kept (disk, memory, "
                    "fortianalyzer or forticloud), and that the firewall policies use an IPS sensor whose entries "
                    "log (config ips sensor, entries: set log enable)", source=FGT_SOURCE)
        elif kind:
            out.add(f"api_access:fgt-log:{n}", "api_access", [n], f"the IPS log of FortiGate {n} could not be read: "
                    f"{text}.{used}", "run network-snapshot again; if it fails the same way, report it with this "
                    "error", source=FGT_SOURCE)
        elif not f.get("tried") and not f.get("read_at"):
            out.add(f"no_snapshot:fgt-log:{n}", "no_snapshot", [n], f"the IPS log of FortiGate {n} has never been "
                    "read", "run network-snapshot (scripts/snapshot.py): it reads the log over the REST API "
                    "(GET only)", source=FGT_SOURCE)


# ---------- snapshot profile proposals ----------
def proposals(gap_list, profiles=None):
    """One proposal per (profile, show command) the condition gaps ask for: [{platform, command,
    profile, devices, features, cves, show, apply}]. Applied only by the approved profile command."""
    by = {}
    for g in gap_list:
        pr = g.get("proposal")
        if not pr:
            continue
        k = (pr["platform"], pr["command"])
        e = by.setdefault(k, {"platform": pr["platform"], "command": pr["command"],
                              "profile": str(Path(profiles or PROFILES) / f"{pr['platform']}.yaml"), "devices": [],
                              "features": [],
                              "cves": []})
        for field, vals in (("devices", g["devices"]), ("features", [g.get("feature")]), ("cves", g["cves"])):
            e[field] += [v for v in vals if v and v not in e[field]]
    out = []
    for e in by.values():
        cmd = f'vulnscan.py profile --platform {e["platform"]} --add-command "{e["command"]}"'
        out.append({**e, "show": cmd, "apply": cmd + " --write"})
    return sorted(out, key=lambda e: (e["platform"], e["command"]))


class ProfileError(Exception):
    """A profile change the command can't make: nothing was changed."""


def _plain_read(command):
    """True when network-snapshot's read-only rule (lib/snapshotfiles) accepts the command."""
    try:
        check_command(command)
    except ValueError:
        return False
    return True


def _scalar(text):
    """text as a YAML scalar: plain when it reads back the same, else double-quoted."""
    try:
        if yaml.safe_load(f"x: {text}") == {"x": text}:
            return text
    except yaml.YAMLError:
        pass
    return json.dumps(text)


def add_command(platform, command, write=False, profiles=None):
    """Add one read-only show command to a network-snapshot profile's commands. Shows the change,
    and writes it only when write=True (the user approved it). The file is edited as text, so its
    comments and layout stay, then read back: if anything but that one command would change,
    nothing is written. Returns {platform, profile, command, change, written, already}."""
    command = " ".join(str(command or "").split())
    if not re.match(r"^[a-z0-9_]+$", str(platform or "")):
        raise ProfileError(f"not a profile name: {platform!r}")
    path = Path(profiles or PROFILES) / f"{platform}.yaml"
    if not path.exists():
        raise ProfileError(f"no network-snapshot profile {path.name}")
    if not command or re.search(r"[`]", command) or not _plain_read(command):
        raise ProfileError(f"refused: {command!r} is not one read-only command (it must start with "
                           f"{', '.join(READ_VERBS)})")
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    before = yaml.safe_load(text) or {}
    cmds = before.get("commands") or []
    line = f"- cmd: {_scalar(command)}"
    out = {"platform": platform, "profile": str(path), "command": command, "change": f"commands: + {line}",
           "written": False, "already": False}
    if any(isinstance(c, dict) and str(c.get("cmd", "")).lower() == command.lower() for c in cmds):
        out.update(already=True, change="none: the profile already saves it")
        return out
    if not write:
        return out
    new = _insert(text, line)
    want = {**before, "commands": cmds + [{"cmd": command}]}
    if new is None or (yaml.safe_load(new) or {}) != want:
        raise ProfileError(f"could not edit {path.name} safely: add '  {line}' under commands: by hand")
    tmp = path.with_name(path.name + ".editing")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(new)
    os.replace(tmp, path)
    out["written"] = True
    return out


def _insert(text, line):
    """text with line added as the last item of the top-level commands: list, or None."""
    lines = text.splitlines(keepends=True)
    start = next((i for i, ln in enumerate(lines) if re.match(r"^commands:\s*(#.*)?$", ln.rstrip("\r\n"))), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^[^\s#]", lines[i])), len(lines))
    while end > start + 1 and (not lines[end - 1].strip() or lines[end - 1].startswith("#")):
        end -= 1
    item = next((re.match(r"^(\s*)-\s", lines[i]) for i in range(start + 1, end)
                 if re.match(r"^\s*-\s", lines[i])), None)
    if item is None:
        return None
    nl = "\r\n" if lines[start].endswith("\r\n") else "\n"
    if not lines[end - 1].endswith("\n"):
        lines[end - 1] += nl
    lines.insert(end, f"{item.group(1)}{line}    # added by network-vuln-scan (approved){nl}")
    return "".join(lines)


# ---------- run history ----------
def history_path(out_dir):
    return Path(out_dir).expanduser() / HISTORY


def load_history(out_dir):
    try:
        h = json.loads(history_path(out_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return h if isinstance(h, dict) and isinstance(h.get("gaps"), dict) else None


def compare(gap_list, history, scope, snap_scope, at):
    """Mark each gap new or still open against the history, and list the gaps fixed since. scope:
    the device names this run covered; snap_scope: those the last snapshot run tried (None: no
    snapshot report). A gap on a device outside this run is left as it was. A snapshot gap on a
    device the last snapshot run did not try is carried forward as still open (its saved output is
    as old as the run that failed), not called fixed. Returns {gaps, fixed, previous_run, counts}."""
    prev = {k: h for k, h in ((history or {}).get("gaps") or {}).items() if isinstance(h, dict)}
    current = {g["key"] for g in gap_list}
    # Devices whose conditions this run could not read at all (no snapshot, config unreadable, no
    # advisory data): a condition gap on them is not checked this run, so it is not fixed either.
    hidden = {n for g in gap_list if g.get("hides_conditions") for n in g["devices"]}
    hidden |= {n for g in gap_list if g["kind"] == "advisories" for n in g["devices"]}
    no_cache = any(g["key"] == "advisories:cache" for g in gap_list)
    out = list(gap_list)
    for g in out:
        h = prev.get(g["key"])
        if h and h.get("status") == "open":
            g.update(since="still open", first_seen=h.get("first_seen"))
        else:
            g.update(since="new", first_seen=at)
    fixed = []
    for k, h in prev.items():
        if h.get("status") != "open" or k in current:
            continue
        old = h.get("gap") or {}
        devs = old.get("devices") or []
        if devs and not set(devs) & set(scope):
            continue                                   # not checked this run
        reads_conditions = old.get("kind") == "condition" or \
            k.startswith(("by_hand:version:", "by_hand:unmapped:", "by_hand:manual:"))
        if reads_conditions and (no_cache or set(devs) & hidden):
            continue                                   # its device's conditions were not read this run
        if old.get("source") == "snapshot" and (snap_scope is None or not set(devs) & set(snap_scope)):
            out.append({**old, "since": "still open", "first_seen": h.get("first_seen"),
                        "carried": "the last network-snapshot run did not try this device"})
            continue
        fixed.append({**old, "since": "fixed", "first_seen": h.get("first_seen")})
    out.sort(key=_order)
    counts = {"new": sum(g["since"] == "new" for g in out), "still_open": sum(g["since"] == "still open" for g in out),
              "fixed": len(fixed)}
    return {"gaps": out, "fixed": fixed, "previous_run": (history or {}).get("last_run"), "counts": counts}


def write_history(out_dir, cov, at, scope):
    """Save this run's gaps to the history (after the report is written). Fixed gaps stay in it,
    marked fixed, so one that comes back is new again."""
    path = history_path(out_dir)
    hist = load_history(out_dir) or {}
    gaps_h = dict(hist.get("gaps") or {})
    for g in cov["gaps"]:
        keep = {k: v for k, v in g.items() if k not in ("since", "first_seen", "carried")}
        gaps_h[g["key"]] = {"status": "open", "first_seen": g.get("first_seen") or at, "last_seen": at, "gap": keep}
    for g in cov["fixed"]:
        gaps_h[g["key"]] = {**gaps_h.get(g["key"], {}), "status": "fixed", "fixed_at": at}
    runs = (hist.get("runs") or [])[-(RUNS_KEPT - 1):] + [{"at": at, "devices": sorted(scope), **cov["counts"]}]
    new = {"version": 1, "last_run": at, "runs": runs, "gaps": gaps_h}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".writing")
    tmp.write_text(json.dumps(new, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return path
