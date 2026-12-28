# ============================================================
# Script:       changeplan.py
# Purpose:      A change plan for the one finding the engineer picks from the last report. This module
#               decides what may be planned at all: only what every end can do on its running release or
#               after a named upgrade. The model writes the plan's content to a file, plancheck.py
#               checks it, planpage.py writes the page (ADR 0007).
# Usage:        doc, code = changeplan.run(repo, inventory, folder, item, written, now)
#               changeplan.key(finding)     # the short name an engineer picks a finding by
# Output:       status: pick, stale, write, rejected or done. The plan is <folder>/plans/<date>-<key>.html
# Author:       G Talks Tech
# Notes:        It rests on reports/last-report.json and the saved output behind it. When that output has
#               changed since, there is no plan until the audit has run again. Nothing here contacts a
#               device, and nothing here can apply a plan.
# ============================================================
import datetime as dt
import hashlib
import json
import re
from pathlib import Path

import beforeupgrade
import catalog
import findings as fd
import nextstep
import plancheck
import planpage
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import pqcdevices
import pqcfolder
import releases
import vendorpages
import vpnpairs
import vpnpolicy
from devicefacts.mask import mask
from snapshotfiles import is_current, slug

FORMAT = Path(__file__).resolve().parent.parent / "references" / "plan-file.md"
PLAN, PLANS = "plan.json", "plans"
DIRECT, STOPGAP = "post-quantum", "stopgap"             # the two methods a plan can use
YES, UPGRADE, NO, UNKNOWN = "yes", "after an upgrade", "no", "not settled"
OLD_DAYS = 7                                            # as for live output: a judgment call
NO_PLAN = (None, fd.NO_CHANGE, fd.CONFIRMED)            # statuses that ask for no change

PICK = "Ask the user which of these to plan, one at a time. Then run readiness.py plan again with --item and its key."
WRITE = ("Read plan_format and the notes of each platform. Write the plan for this one item to plan_file, replacing any older "
         "one, then run the same command with --written added. When methods holds two, ask the user which one first.")
AGAIN = "No plan was written. Correct each entry in the plan file, then run the same command again."
STALE = ("No plan was written: it would rest on output that has changed. Run the audit again (readiness.py run, then with "
         "--judged), then plan again.")
DONE = "Give the user the plan's path and what is in warnings and unverified. The skill stops here: the change is theirs to make."


def key(f):
    """A short name for a finding, the same in every report: its use and six characters of its identity."""
    who = f["vpn"]["id"] if f.get("vpn") else "|".join((f["device"], f["use"], f["name"] or ""))
    return f"{f['use'].replace('_', '-')}-{hashlib.sha256(who.encode('utf-8')).hexdigest()[:6]}"


def title(f, titles):
    if f.get("vpn"):
        return f"VPN {f['vpn']['id']}"
    return f"{titles[f['use']]} on {f['device']}" + (f" ({f['name']})" if f["name"] else "")


def _report(folder):
    path = folder / pqcfolder.REPORTS / "last-report.json"
    try:
        rep = json.loads(path.read_text(encoding="utf-8"))
        dt.date.fromisoformat(rep["date"])
        rep["snapshot"]["devices"], rep["use_titles"]
        if any(f["use"] == "vpn" and f["answer"] == fd.FOUND and not f.get("vpn") for f in rep["findings"]):
            raise KeyError("vpn")
    except FileNotFoundError:
        raise ValueError(f"there is no report at {path} yet: run the audit first") from None
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValueError(f"the report {path} can't be used ({type(e).__name__}): run the audit again") from None
    return rep


# ---------- what may be planned ----------
def _can(support, settled_by):
    """(state, why, first release) of one support answer. One the script could not check on the vendor's page
    counts too: the plan then says to open that page first (run)."""
    if not support:
        return UNKNOWN, settled_by or "This end was not judged. Audit it too.", None
    now, first, planned = support["running"], support["first_release"], support["planned"]
    if not support["release"]:
        return UNKNOWN, "The saved output does not show which release it runs. Take a new snapshot.", None
    if now["answer"] == fd.NOTHING:
        return UNKNOWN, fd.not_said(now), None
    if now["answer"] == "yes":
        return YES, f"Release {support['release']} supports it.", None
    here = f"Release {support['release']} does not support it"
    if first["answer"] == fd.NOTHING:
        return NO, f"{here}, and the vendor's pages name no release that adds it.", None
    if planned["answer"] != fd.NOTHING and releases.named_in(first["answer"], planned["answer"]):
        return NO, f"{here}. Release {first['answer']} is planned to add it.", None
    if not releases.older(support["release"], first["answer"]):
        return UNKNOWN, (f"{here}, yet the release said to add it, {first['answer']}, is not newer. Ask the vendor which "
                         "release adds it here."), None
    return UPGRADE, f"{here}. Release {first['answer']} adds it.", first["answer"]


def _ends(f, network):
    """Each end of the finding with what it can do for both methods. A use other than a VPN has one. network:
    vpnpairs.read, for whether the data tunnel takes ML-KEM over from the first key exchange."""
    out = []
    for e in f["vpn"]["ends"] if f.get("vpn") else [f]:
        phases = e.get("phases") or {}
        on = {p: v["post_quantum"] in (fd.IN_USE, fd.SET) for p, v in phases.items()}
        saved = next((x for x in network.of(e["device"]) if x["tunnel"] == e.get("tunnel")), None) if phases else None
        follows = bool(saved and saved["phases"]["data_tunnel"].get("follows_first"))
        psk = (e.get("pre_shared_key") or {}).get("state")
        direct = _can(e["support"], e["settled_by"])
        gap = _can(e.get("stopgap"), "Whether it can use a post-quantum pre-shared key was not looked up.")
        if on and all(on.values()) or e["post_quantum"] in (fd.IN_USE, fd.SET):
            direct = YES, "Post-quantum is set up in its saved config.", None
        if psk in ("required", "optional"):
            gap = YES, f"The saved config has a post-quantum pre-shared key ({psk}).", None
        out.append({"device": e["device"], "tunnel": e.get("tunnel"), "release": (e["support"] or {}).get("release"),
                    "ike_version": e.get("ike_version"), "support": e["support"], "stopgap": e.get("stopgap"),
                    "evidence": e["evidence"] or [], "first_exchange_set": on.get("first_exchange", False),
                    "data_tunnel_set": on.get("data_tunnel", False) or follows,
                    "can": {DIRECT: direct, STOPGAP: gap}, "needs_too": (saved or {}).get("plan_needs") or [],
                    "set": {DIRECT: bool(on) and all(on.values()) or e["post_quantum"] in (fd.IN_USE, fd.SET),
                            STOPGAP: psk in ("required", "optional")}})
    return out


def _far_open(f):
    """Whether it has to be settled first which device the far end is, or what it can do: this audit could find that out."""
    far = (f.get("vpn") or {}).get("far_end")
    return bool(far) and far["state"] != "outside"


def _methods(f, ends):
    """({method: its ends}, the methods worth settling). Nothing is planned while the finding is unconfirmed, or while it is
    not known which device the far end is. For one outside the inventory, the plan makes its owner's yes the first check."""
    states = {m: [e["can"][m][0] for e in ends] for m in (DIRECT, STOPGAP)}
    cannot_now = any((e["support"] or {}).get("running", {}).get("answer") == "no" for e in ends)
    worth = [DIRECT] + ([STOPGAP] if f.get("vpn") and cannot_now else [])
    if f["status"] == fd.UNCONFIRMED or _far_open(f):
        return [], worth
    return ([m for m in worth if set(states[m]) <= {YES, UPGRADE}],
            [m for m in worth if UNKNOWN in states[m] and NO not in states[m]])


def _no_plan(f, ends, worth):
    """The page's content when nothing can be planned: what to settle first, or what would change it."""
    if f["status"] == fd.UNCONFIRMED or worth or _far_open(f):
        rows = [f["settled_by"]] if f["status"] == fd.UNCONFIRMED or _far_open(f) else []
        rows += [f"{e['device']}: {e['can'][m][1]}" for m in worth for e in ends if e["can"][m][0] == UNKNOWN
                 and (e["can"][m][1] or "") not in " ".join(rows)]
        return {"kind": "settle first", "rows": [r for r in rows if r], "known": []}
    known, change = [], []
    for e in ends:
        state, why, _ = e["can"][DIRECT]
        known.append(f"{e['device']}: {why}")
        if state != NO:
            continue
        first, planned = e["support"]["first_release"], e["support"]["planned"]
        if first["answer"] != fd.NOTHING:
            change.append(f"{e['device']}: release {first['answer']} comes out and the vendor's pages confirm it for this model.")
        elif planned["answer"] != fd.NOTHING:
            change.append(f"{e['device']}: what the vendor has announced comes out: {planned['answer']}."
                          + ("" if planned["checked"] else " (Not checked: the page could not be opened.)"))
        elif planned["checked"]:
            change.append(f"{e['device']}: the vendor names a release that adds it. None is announced on the pages checked, so "
                          "ask the vendor before you think of other hardware.")
        else:
            change.append(f"{e['device']}: the vendor names a release that adds it. The pages on its plans could not be opened.")
    if f.get("vpn"):
        gap = [f"{e['device']}: {e['can'][STOPGAP][1]}" for e in ends if e["can"][STOPGAP][0] == NO]
        known += [f"Post-quantum pre-shared key, {g}" for g in gap]
        change.append("Both ends get a release that supports a post-quantum pre-shared key, the stopgap.")
    return {"kind": "nothing to plan", "rows": change, "known": known}


# ---------- what the saved output says of what the change can break ----------
def _own_lines(device, saved, facts):
    """The saved lines that can set IKEv2 fragmentation for this VPN. None: they are not saved."""
    if facts["where"] != "vpn":
        return fd._saved_lines(device, facts["where"])
    files = {f: fd._saved_lines(device, f) or [] for f, _ in saved["own"]} if saved else {}
    return [files[f][n - 1] for f, n in sorted(saved["own"]) if n <= len(files[f])] if files else None


def _fragmentation(device, saved, platform):
    """What the saved config says about IKEv2 fragmentation for one end: {state, why} and the commands for it."""
    facts = plancheck.change_facts(platform).get("fragmentation")
    if not facts:
        return {"state": plancheck.NOT_KNOWN, "why": "This skill does not know how this platform shows it.", "turn_on": None,
                "turn_off": None, "check_with": "the vendor's command that shows IKEv2 fragmentation"}
    if facts.get("no_setting"):
        return {"state": plancheck.NOT_KNOWN, "why": facts["no_setting"], "turn_on": None, "turn_off": None, "check_with": facts["check_with"]}
    lines = [" ".join(ln.split()) for ln in _own_lines(device, saved, facts) or []]
    hits = [(ln, state) for ln in lines for state in (plancheck.ON, plancheck.OFF) if re.search(facts[f"is_{state}"], ln)]
    command = next((c for c in platform["uses"]["vpn"]["commands"] if slug(c) == facts["where"]), None)
    if hits:
        state, why = hits[-1][1], f"The saved config has the line \"{hits[-1][0]}\"."
    elif not any(lines) or command and fd._cut_short(device, [{"command": command, "file": facts["where"]}], platform):
        state, why = plancheck.NOT_KNOWN, "The saved config is missing or may be cut short, so it does not show whether it is on."
    else:
        state, why = facts["missing"], f"The saved config has no line for it, and it is {facts['missing']} by default."
    return {"state": state, "why": why, **{k: facts[k] for k in ("turn_on", "turn_off", "check_with")}}


def _ssh_today(device, platform):
    """The SSH key exchange methods the device offers now, in order. None: the saved output does not show them."""
    for row in plancheck.change_facts(platform).get("ssh_list", {}).get("saved", []):
        for ln in fd._saved_lines(device, row["file"]) or []:
            if m := re.search(row["regex"], ln.strip()):
                return re.split(r"[,\s]+", m.group(1).strip())
    return None


def _before(ends, use, covered, platforms, network):
    """Add to each end what a plan has to look at first (plancheck._Check reads it)."""
    for e in ends:
        d = covered[e["device"]]
        saved = next((x for x in network.of(e["device"]) if x["tunnel"] == e["tunnel"]), None)
        platform = platforms[d["platform"]]
        e["ikev2_fragmentation"] = _fragmentation(d, saved, platform) if use == "vpn" else None
        e["before_upgrade"] = beforeupgrade.read(d, platform)
        e["ssh_methods_today"] = _ssh_today(d, platform) if use == "ssh" else None


# ---------- whether the report still holds ----------
def _moved(ends, rep, covered, ages):
    """What changed in the saved output since the report, in words."""
    out = []
    for e in ends:
        name, d = e["device"], covered.get(e["device"])
        if d is None:
            out.append(f"{name} is no longer a device this audit covers")
            continue
        if rep["snapshot"]["devices"].get(name) != ages["devices"].get(name) and name in rep["snapshot"]["devices"]:
            out.append(f"{name} has another snapshot than the report used")
        elif e["release"] and not releases.same(e["release"], d["release"]):
            out.append(f"{name} runs {d['release']}, and the report judged {e['release']}")
        elif any(not _still_there(d, r) for r in e["evidence"] if "taken" not in r):
            out.append(f"a line the report quotes from {name} is no longer in its saved output")
    return out


def _still_there(device, row):
    path = Path(device["folder"]) / row["file"]
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if is_current(path) else []
    return row["line"] <= len(lines) and mask(lines[row["line"] - 1].strip(), prose="config" not in row["file"]) == row["text"]


def _age_warnings(ends, rep, ages, now):
    out, names = [], [e["device"] for e in ends]
    days = (now.date() - dt.date.fromisoformat(rep["date"])).days
    if days > OLD_DAYS:
        out.append(f"The audit behind this plan is {days} days old. Vendors may have published since.")
    times = [dt.datetime.fromisoformat(t) for n, t in ages["devices"].items() if n in names and t]
    if times and (now - min(times)).days > OLD_DAYS:
        out.append(f"The snapshot behind this plan is {(now - min(times)).days} days old. Take a new one before the change.")
    if lost := [n for n in names if n in ages["no_time_recorded"]]:
        out.append(f"The age of the saved output is not known for {', '.join(lost)}. Take a new snapshot before the change.")
    return out


# ---------- the command ----------
def _choose(rep, wanted):
    """(the finding, None), or (None, the answer that lists what can be picked)."""
    titles = rep["use_titles"]
    items = [{"key": key(f), "item": title(f, titles), "status": f["status"]} for f in rep["findings"]
             if f["status"] not in NO_PLAN]
    f = next((f for f in rep["findings"] if wanted and wanted in (key(f), (f.get("vpn") or {}).get("id"))), None)
    if f and f["status"] not in NO_PLAN:
        return f, None
    problem = None if not wanted else "this item needs no change, so there is nothing to plan" if f else \
        "the last report has no such item"
    return None, {"status": "pick", "problem": problem, "report_date": rep["date"], "items": items,
                  "how": PICK if items else "Nothing in the last report asks for a change. Tell the user so."}


def run(repo, inventory, folder, wanted, written, now):
    """One pass. Returns (JSON document, exit code). Raises ValueError to stop."""
    uses, platforms = catalog.load_uses(), catalog.load_platforms()
    rep = _report(folder)
    f, ask = _choose(rep, wanted)
    if ask:
        return ask, 1 if ask["problem"] else 0
    network = vpnpairs.read(repo, inventory, platforms)
    ends = _ends(f, network)
    names = {e["device"] for e in ends}
    covered = {d["name"]: {**d, "live_files": {}} for d in pqcdevices.read(repo, inventory, platforms)[0] if d["name"] in names}
    ages = pqcdevices.snapshot_age(repo, list(covered.values()), now)
    if moved := _moved(ends, rep, covered, ages):
        return {"status": "stale", "item": key(f), "changed": moved, "how": STALE}, 1
    methods, worth = _methods(f, ends)
    head = {"key": key(f), "title": title(f, rep["use_titles"]), "use": f["use"], "status": f["status"],
            "far_end": ((f.get("vpn") or {}).get("far_end") or {}).get("address"),
            "date": now.date().isoformat(), "report_date": rep["date"], "warnings": _age_warnings(ends, rep, ages, now)}
    if unused := (f.get("vpn") or {}).get("no_policy"):
        head["warnings"].append(vpnpolicy.text([(e["device"], e["tunnel"]) for e in unused]))
    if not methods:
        body = _no_plan(f, ends, worth)
        path = planpage.write(folder / PLANS, head, planpage.no_plan(head, body))
        return {"status": "done", "item": head["key"], "planned": False, "why": body["kind"], "plan": path,
                "rows": body["rows"], "known": body["known"], "warnings": head["warnings"], "how": DONE}, 0
    if pages := nextstep.unopened(f):
        head["warnings"].append(f"The script could not open the vendor's page behind this plan. Open {' and '.join(pages)} and compare "
                                "the quote in the audit's report before the change.")
    if (f.get("vpn") or {}).get("mismatch"):
        head["warnings"].append(f"The saved settings of the two ends do not match: {f['vpn']['mismatch']}")
    if f.get("vpn"):
        head["warnings"] += [f"{e['device']} uses IKEv1 for this VPN. Post-quantum keys need IKEv2, so the plan has to move "
                             "both ends to IKEv2." for e in ends if e["ike_version"] == 1]
        if f["vpn"]["may_fall_back"]:
            head["warnings"].append("The settings today let the VPN fall back to older encryption.")
    _before(ends, f["use"], covered, platforms, network)
    pages = vendorpages.Pages(folder, [x for p in platforms.values() for x in p["vendor_domains"]], now.date())
    file, here = folder / PLAN, {covered[n]["platform"] for n in names}
    if not written:
        return {"status": "write", "how": WRITE, "item": head,
                "methods": [{"method": m, "ends": [
                    {"device": e["device"], "tunnel": e["tunnel"], "release": e["release"], "can": e["can"][m][0],
                     "why": e["can"][m][1], "upgrade_to_at_least": e["can"][m][2], "already_set": e["set"][m],
                     "before_upgrade": beforeupgrade.text([e["before_upgrade"]])
                     if e["can"][m][2] and e["before_upgrade"] else None,
                     **({"data_tunnel_needs_its_own_line": not e["data_tunnel_set"],
                         "ikev2_fragmentation": e["ikev2_fragmentation"]} if m == DIRECT and f.get("vpn") else {}),
                     **({"ssh_methods_today": e["ssh_methods_today"]} if f["use"] == "ssh" else {})} for e in ends]}
                    for m in methods],
                "prove_with": {n: plancheck.proof_commands(platforms[covered[n]["platform"]], f["use"]) for n in sorted(names)},
                "must_have": plancheck.must_have(f["use"], ends, DIRECT in methods, head["far_end"]), "length_limit": plancheck.limit_text(ends, head["far_end"]),
                "platforms": {p: {"notes": catalog.notes_path(platforms[p]), "vendor_domains": platforms[p]["vendor_domains"]}
                              for p in sorted(here)},
                "folders": {n: covered[n]["folder"] for n in sorted(names)}, "vendor_pages": pages.saved(),
                "plan_file": str(file), "plan_format": str(FORMAT)}, 0
    try:
        doc = json.loads(file.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        doc, problems = None, [f"there is no plan file at {file}: write it first"]
    except (OSError, ValueError) as e:
        doc, problems = None, [f"the plan file could not be read ({type(e).__name__}: {e})"]
    unopened = {}
    if doc is not None:
        def vendor(name):
            return fd._Vendor(pages, platforms[covered[name]["platform"]], unopened, covered[name], "change plan")
        plan, problems = plancheck.check(doc, head, methods, ends, covered, platforms, vendor)
    if problems:
        return {"status": "rejected", "item": head["key"], "rejected": problems, "how": AGAIN, "plan_file": str(file),
                "plan_format": str(FORMAT)}, 1
    path = planpage.write(folder / PLANS, head, planpage.plan(head, plan, uses[f["use"]]["title"]))
    return {"status": "done", "item": head["key"], "planned": True, "method": plan["method"], "plan": path,
            "upgrades": plan["upgrades"], "unverified": plan["unverified"], "warnings": head["warnings"],
            "pages_not_opened": list(unopened.values()), "notes": pages.notes, "how": DONE}, 0
