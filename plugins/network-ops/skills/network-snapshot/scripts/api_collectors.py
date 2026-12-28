# ============================================================
# Script:       api_collectors.py
# Purpose:      network-snapshot's read-only REST API collectors, run with every snapshot:
#               - FMC: the FTD devices each Firewall Management Center in the inventory's fmc: list
#                 manages, with their versions (fmc_api.py). Committed to git like config:
#                 <repo>/<site>/<fmc>/fmc-device-records.json, so an FTD upgrade shows in the diff.
#               - FortiGate IPS log: each fortinet device with an api_credential, read since the
#                 last read (fortigate_logs.py) and kept KEEP_DAYS outside git:
#                 <repo>/.snapshot/api/<site>/<name>/fortigate-ips-log.json.
#               - Check Point: the VPN settings of the run's Check Point gateways, from each management
#                 server in the inventory's checkpoint_mgmt: list (checkpoint_api.py). Committed to git in
#                 the gateway's own folder: <repo>/<site>/<gateway>/management-server-vpn-communities.txt.
#               When each was read and the last error are kept outside git too
#               (<repo>/.snapshot/api/<site>/<name>/fmc-status.json or checkpoint-status.json, and in the
#               log file). The skills that use these files contact nothing (spec #16, issue #67).
# Usage:        fmcs, fgts, mgmts, problems = api_collectors.targets(inventory, devices, site, device)
#               report = api_collectors.run(fmcs, fgts, repo, creds, mgmts=mgmts, devices=devices)
# Author:       G Talks Tech
# Notes:        Reads only (checkpoint_api.py says how that holds for an API of POSTs), the same credential lookup as the
#               SSH logins (lib/credentials). A read that fails keeps what the last good read saved;
#               its error is recorded for the scan's coverage gaps. File names: lib/snapshotfiles.
# ============================================================
import datetime as dt
import json
import os
import time
from pathlib import Path

import checkpoint_api
import fmc_api
import fortigate_logs
import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import devicefacts
import snapshotfiles


def targets(inventory, devices, site=None, device=None):
    """What the API collectors read this run: (FMC entries in scope, FortiGate log entries among the
    run's devices, Check Point management servers when the run has such a gateway, problems with any
    inventory entry left out)."""
    fmcs, problems = devicefacts.fmc.in_scope(inventory, site, device)
    fgts, fgt_problems = devicefacts.fortigate_api.entries(devices)
    mgmts, cp_problems = devicefacts.checkpoint.in_scope(inventory, devices)
    return fmcs, fgts, mgmts, problems + fgt_problems + cp_problems


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".writing")
    tmp.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
    os.replace(tmp, path)


def _error(x):
    return {"kind": x.kind, "text": str(x)[:300]}


def read_fmc(e, repo, creds, when, transport=None, sleep=time.sleep):
    """Read one FMC. On success its device records are written (committed with the snapshot) and its
    status says when; on failure the last records stay and the status keeps the error. Returns the
    status: {fmc, attempted_at, read_at, devices, error}."""
    status_path = snapshotfiles.api_state_path(repo, e["site"], e["name"], snapshotfiles.FMC_STATUS)
    prev = snapshotfiles.read_json(status_path) or {}
    at = when.isoformat(timespec="seconds")
    try:
        saved = fmc_api.collect(e, creds, transport=transport, now=when, sleep=sleep)
    except fmc_api.FMCError as x:
        status = {"fmc": e["name"], "attempted_at": at, "read_at": prev.get("read_at"),
                  "devices": prev.get("devices"), "error": _error(x)}
    else:
        # the read time changes every run: it lives in the status, so a quiet FMC gives no diff
        _write(snapshotfiles.fmc_records_path(repo, e["site"], e["name"]),
               {k: v for k, v in saved.items() if k != "collected"})
        status = {"fmc": e["name"], "attempted_at": at, "read_at": saved["collected"],
                  "devices": len(saved["devices"]), "error": None}
    _write(status_path, status)
    return status


def read_fortigate_log(e, repo, creds, when, transport=None, sleep=time.sleep):
    """Read one FortiGate's IPS log since the last good read and keep KEEP_DAYS of it. A read the
    FortiGate had not finished searching is read again from the same start next time (the repeats
    are dropped); a truncated one moves on (the rows past the cap are not read). On failure the
    kept rows and the cursor stay and the error is recorded. Returns the saved file."""
    path = snapshotfiles.api_state_path(repo, e["site"], e["name"], snapshotfiles.FORTIGATE_IPS_LOG)
    prev = snapshotfiles.read_json(path) or {}
    at = when.isoformat(timespec="seconds")
    since = prev.get("read_through_ms") if isinstance(prev.get("read_through_ms"), int) else None
    try:
        read = fortigate_logs.collect(e, creds, since, transport=transport, now=when, sleep=sleep)
    except fortigate_logs.FGTError as x:
        state = {**prev, "device": e["name"], "attempted_at": at, "error": _error(x)}
        state.setdefault("rows", [])
    else:
        rows = fortigate_logs.merge(prev.get("rows") or [], read["rows"], read["now_ms"])
        floor = read["now_ms"] - fortigate_logs.KEEP_DAYS * 86_400_000
        first = prev.get("window_from_ms") if isinstance(prev.get("window_from_ms"), int) else read["since_ms"]
        state = {"device": e["name"], "source": read["source"], "attempted_at": at, "read_at": read["read_at"],
                 "error": None,
                 "read_through_ms": read["since_ms"] if read["partial"] else read["now_ms"],
                 "window_from_ms": max(first, floor), "keep_days": fortigate_logs.KEEP_DAYS,
                 "last_read": {k: read[k] for k in ("since_ms", "now_ms", "count", "total", "truncated", "partial")},
                 "rows": rows}
    _write(path, state)
    return state


def read_checkpoint(e, repo, creds, gateways, when, transport=None, sleep=time.sleep, listed=()):
    """Read one Check Point management server and save the VPN settings of each of the run's gateways it holds, in that
    gateway's folder. On failure what the last good read saved stays. Returns the status: {server, attempted_at, read_at,
    gateways: [device names], not_in_inventory: [object names], error}. listed: every Check Point in the inventory."""
    path = snapshotfiles.api_state_path(repo, e["site"], e["name"], snapshotfiles.CHECKPOINT_STATUS)
    status = {"server": e["name"], "attempted_at": when.isoformat(timespec="seconds"),
              "read_at": (snapshotfiles.read_json(path) or {}).get("read_at"), "gateways": [], "not_in_inventory": [], "error": None}
    try:
        saved = checkpoint_api.collect(e, creds, transport=transport, now=when, sleep=sleep, devices=gateways)
    except checkpoint_api.CheckPointError as x:
        status["error"] = _error(x)
    else:
        mine = checkpoint_api.match(e, saved, gateways)[0]
        status["not_in_inventory"] = checkpoint_api.match(e, saved, listed or gateways)[1]
        for d in [d for d in gateways if d["name"] in mine]:
            folder = Path(repo) / str(d.get("site") or "unassigned") / d["name"]
            folder.mkdir(parents=True, exist_ok=True)
            text = checkpoint_api.text(saved, mine[d["name"]])
            (folder / snapshotfiles.slug(snapshotfiles.CHECKPOINT_VPN)).write_bytes(text.encode("utf-8"))
        status.update(read_at=saved["collected"], gateways=sorted(mine))
    _write(path, status)
    return status


def _stale(gateways, repo, read):
    """{device: [file]} of the gateways whose saved VPN settings no management server gave again in this run: what they hold
    is of an earlier day, so no skill may take it as today's (snapshotfiles.is_current). A run of other devices says
    nothing about a gateway, so what the last run said of it stays."""
    file, ran = snapshotfiles.slug(snapshotfiles.CHECKPOINT_VPN), {d["name"] for d in gateways}
    last = (snapshotfiles.read_json(Path(repo) / ".snapshot" / "last-report.json") or {}).get("api") or {}
    kept = {n: files for n, files in (last.get("stale_files") or {}).items() if n not in ran}
    return kept | {d["name"]: [file] for d in gateways if d["name"] not in read
            and (Path(repo) / str(d.get("site") or "unassigned") / d["name"] / file).is_file()}


def run(fmcs, fgts, repo, creds, now=None, transport=None, sleep=time.sleep, mgmts=(), devices=(), listed=()):
    """Run every API collector in scope. Returns the report section: {fmc: [...], fortigate_logs:
    [...], checkpoint_mgmt: [...]} with one line each (ok, what was read, or the error), stale_files, and
    failures: [{device, collector, error}] for the report's api_failures. devices: the run's devices.
    listed: every device of the inventory."""
    when = now or dt.datetime.now(dt.timezone.utc)
    repo = Path(repo).expanduser()
    out = {"fmc": [], "fortigate_logs": [], "checkpoint_mgmt": [], "stale_files": {}, "failures": []}
    for e in fmcs:
        st = read_fmc(e, repo, creds, when, transport, sleep)
        out["fmc"].append({"name": e["name"], "ok": not st["error"], "ftd_devices": st["devices"],
                           "read_at": st["read_at"], "error": (st["error"] or {}).get("text")})
        if st["error"]:
            out["failures"].append({"device": e["name"], "collector": "fmc", "error": st["error"]["text"]})
    for e in fgts:
        st = read_fortigate_log(e, repo, creds, when, transport, sleep)
        last = st.get("last_read") or {}
        out["fortigate_logs"].append({"name": e["name"], "ok": not st["error"], "source": st.get("source"),
                                      "read_at": st.get("read_at"), "new_rows": None if st["error"] else last.get("count"),
                                      "kept_rows": len(st["rows"]),
                                      "truncated": not st["error"] and bool(last.get("truncated")),
                                      "partial": not st["error"] and bool(last.get("partial")),
                                      "error": (st["error"] or {}).get("text")})
        if st["error"]:
            out["failures"].append({"device": e["name"], "collector": "fortigate_log", "error": st["error"]["text"]})
    gateways, listed = ([d for d in some if d.get("device_type") == devicefacts.checkpoint.PLATFORM] for some in (devices, listed))
    read = set()
    for e in mgmts:
        st = read_checkpoint(e, repo, creds, [d for d in gateways if d["name"] not in read], when, transport, sleep, listed)
        read |= set(st["gateways"])
        out["checkpoint_mgmt"].append({"name": e["name"], "ok": not st["error"], "gateways": st["gateways"],
                                       "not_in_inventory": st["not_in_inventory"], "read_at": st["read_at"],
                                       "error": (st["error"] or {}).get("text")})
        if st["error"]:
            out["failures"].append({"device": e["name"], "collector": "checkpoint_mgmt", "error": st["error"]["text"]})
    # with no management server listed there is no VPN answer for these gateways: say it instead of leaving a gap unseen
    out["checkpoint_without_vpn_settings"] = sorted(d["name"] for d in gateways if d["name"] not in read)
    out["stale_files"] = _stale(gateways, repo, read)
    return out
