#!/usr/bin/env python3
# ============================================================
# Script:       readiness.py
# Purpose:      Post-quantum readiness audit from saved snapshot output. The first pass lists the
#               devices and the uses of encryption to answer for; the model reads the saved output and
#               the vendor's pages and writes a findings file; the second pass (--judged) checks that
#               file and writes the report (ADR 0004: the model judges, the script checks).
# Usage:        python readiness.py run [--repo DIR | --network NAME] [--site S | --device D]
#                                       [--folder DIR]   (the answer to the first-run question)
#                                       [--judged]       (second pass, after the findings are written)
#                                       [--run-missing | --skip-missing]   (the answer to the
#                                       missing-output question)
#                                       [--private-yes N.. --private-no N.. --private-not-sure N..
#                                       | --skip-privacy] [--save-privacy | --no-save-privacy]
#                                       [--change-privacy]   (the privacy question, vpnprivacy.py)
#               python readiness.py plan [--repo DIR | --network NAME] [--item KEY] [--written]
#                                       (a change plan for one finding of the last report)
# Output:       One JSON document on stdout. status: question, judge, rejected or done (plan: see
#               changeplan.py). judge and done print a short version: the whole of it is in the file first_pass
#               names, and in report.json (shorter).
#               Exit code: 0; 1 findings rejected; 2 bad arguments, inventory or folder; 3 a
#               missing prerequisite (packages, snapshot repo, inventory, a first snapshot), with one JSON
#               line on stderr (lib/prereq).
# Dependencies: Python 3.9+, pyyaml; openpyxl optional (the workbook; without it, CSV files);
#               cryptography optional (reads certificates). The second pass needs HTTPS to the vendors'
#               sites; without it the run uses saved pages, and what rested on any other page is unconfirmed.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Never contacts a network device itself. When an answer needs output the snapshot lacks,
#               the second pass asks; on a yes network-snapshot runs the commands the question showed
#               and the first pass comes again. Files: catalog.py the skill's settings,
#               pqcdevices.py devices and snapshot age, findings.py the checks and statuses,
#               vendorpages.py the only internet access, savedpages.py pages saved for when it is
#               blocked, pagetext.py a page's words, missingcommands.py the missing-output
#               question, vpnpairs.py which VPN ends belong together, vpnproof.py live VPN output,
#               vpnjudge.py one finding per VPN, vpnreport.py its part of the report,
#               vpnprivacy.py how long a VPN's data must stay private, pqcrank.py the order,
#               beforeupgrade.py what an upgrade can take away, pqcfolder.py the data folder,
#               pqcsummary.py the verdict and what to do next,
#               tlsinspection.py whether a firewall opens TLS traffic,
#               vpnpolicy.py a FortiGate VPN that no firewall policy uses,
#               seenneighbors.py neighbors outside the inventory, pqcreport.py the page and the other
#               report files, pqcworkbook.py the workbook,
#               changeplan.py, plancheck.py and planpage.py the change plan for one finding.
# ============================================================
import argparse
import datetime as dt
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pluginlib  # noqa: E402,F401  (puts the network-ops lib on the path)
import prereq  # noqa: E402  (what this skill needs, and how it stops when something is missing)
prereq.require_packages("network-pqc-readiness")    # before the first import that needs one

import yaml  # noqa: E402

import beforeupgrade  # noqa: E402
import catalog  # noqa: E402
import changeplan  # noqa: E402
import classic  # noqa: E402
import findings  # noqa: E402
import missingcommands  # noqa: E402
import nextstep  # noqa: E402
import pqcdevices  # noqa: E402
import pqcfolder  # noqa: E402
import pqcrank  # noqa: E402
import pqcreport  # noqa: E402
import pqcsummary  # noqa: E402
import seenneighbors  # noqa: E402
import vendorpages  # noqa: E402
import vpnjudge  # noqa: E402
import vpnpairs  # noqa: E402
import vpnprivacy  # noqa: E402
import vpnproof  # noqa: E402
import unprotected  # noqa: E402
import snapshotrepo  # noqa: E402  (after pluginlib, which puts it on the path)

FORMAT = HERE.parent / "references" / "findings-file.md"
HOW = ("Read findings_format and each platform's notes. devices is a short list: first_pass has the whole record of each, under "
       "devices, with its VPN ends, management, certificates, live output, by_script (what the script read by itself: an answer has "
       "to agree with it) and controller_mode. Read that a few devices at a time. For every device "
       "answer every use in its platform's look_in from the saved files in its folder, and every device with check_release true its model and release. Write them all to "
       "findings_file, replacing any older one, then run the same command with --judged added.")
HOW_AGAIN = ("Nothing was reported. Correct each rejected answer in the findings file from the saved output or the "
             "vendor's page, or answer unconfirmed when nothing settles it. Then run the same command again.")
HOW_NEW = ("The commands the user said yes to were run. Read each device's asked_output as well as its other saved files, "
           "judge every answer that output bears on again, and take those commands out of the findings file. Then run the "
           "same command with --judged and without --run-missing. missing_output lists what was refused or did not run.")


def _now():
    return dt.datetime.now()


def load_inventory(repo):
    """The inventory as a mapping. Raises ValueError with the reason in words."""
    path = Path(repo) / "inventory.yaml"
    try:
        inv = prereq.read_inventory("network-pqc-readiness", path)      # stops here when there is none
    except (OSError, yaml.YAMLError) as e:
        raise ValueError(f"the inventory {path} could not be read ({type(e).__name__})")
    if not prereq.has_snapshot(repo):
        prereq.stop("network-pqc-readiness", "no_snapshot", repo=str(repo))
    return inv


def add_live(covered, platforms, repo, folder, now, network):
    """Give each covered device its live VPN output (vpnproof): live_files, live_commands and supply."""
    for d in covered:
        cfg = platforms[d["platform"]]["uses"].get("vpn") or {}
        d["live_files"], d["supply"] = vpnproof.live_files(
            d, cfg, repo, folder, now, [e["tunnel"] for e in network.of(d["name"])])
        d["live_commands"] = cfg.get("live_commands") or []


def load_findings(path):
    """(document, None), or (None, why it could not be read)."""
    try:
        return json.loads(path.read_text(encoding="utf-8-sig")), None
    except FileNotFoundError:
        return None, f"there is no findings file at {path}: write it first"
    except (OSError, ValueError) as e:
        return None, f"the findings file {path} could not be read ({type(e).__name__}: {e})"


def run(args, loc):
    """One pass. Returns (JSON document, exit code). Raises ValueError or FolderError to stop."""
    repo = loc["path"]
    inventory = load_inventory(repo)
    uses, platforms = catalog.load_uses(), catalog.load_platforms()
    covered, others = pqcdevices.read(repo, inventory, platforms, args.site, args.device)
    folder, ask = pqcfolder.settle(repo, inventory, args.folder)
    if ask:
        return ask, 0
    now = _now()
    audit, notes = missingcommands.Audit(folder["path"], repo), []
    privacy = vpnprivacy.Privacy(folder["path"], Path(repo) / "inventory.yaml")
    judged, new_output = args.judged or args.skip_missing or vpnprivacy.answered(args), False
    if args.run_missing:
        ran = audit.run(covered)
        new_output = any(r["result"] == missingcommands.SAVED for r in ran)
        judged = judged or bool(ran)        # nothing new to read: straight on to the report
        if new_output:
            judged = False
            covered, others = pqcdevices.read(repo, inventory, platforms, args.site, args.device)
        elif not ran:
            notes.append(f"{missingcommands.YES}: no question about these devices was open, so nothing ran")
    elif args.skip_missing and not audit.decline():
        notes.append(f"{missingcommands.NO}: no question about missing output was open")
    if covered and not judged and not new_output:
        audit.begin()
        privacy.begin()
    network = vpnpairs.read(repo, inventory, platforms)
    add_live(covered, platforms, repo, folder["path"], now, network)
    here = {d["platform"]: platforms[d["platform"]] for d in covered}
    pages = vendorpages.Pages(folder["path"], [x for p in platforms.values() for x in p["vendor_domains"]], now.date())
    findings_file = folder["path"] / pqcfolder.FINDINGS
    said = {}                               # the same note on many devices is said once
    for d in covered:
        for n in d["notes"]:
            said.setdefault(n, []).append(d["name"])
    common = {**snapshotrepo.report_fields(loc), "folder": str(folder["path"]), "folder_chosen_by": folder["chosen_by"],
              "snapshot": pqcdevices.snapshot_age(repo, covered + others, now), "not_covered": others,
              "uses_not_covered": {p["name"]: [u for u in uses if u not in p["uses"]] for p in here.values()},
              "missing_output": audit.report(covered),
              "notes": folder["notes"] + notes + [f"{nextstep.names(on, 5)}: {n}" for n, on in said.items()]
              + [f"{d['name']}: {d['supply']['problem']}" for d in covered if d["supply"] and d["supply"]["problem"]]}
    if covered and not judged:
        for d in covered:
            if d["supply"] and network.of(d["name"]):       # where the engineer saves what only they may run
                Path(d["supply"]["save_as"]).parent.mkdir(parents=True, exist_ok=True)
        return {"status": "judge", "how": HOW_NEW if new_output else HOW,
                "findings_file": str(findings_file), "findings_format": str(FORMAT),
                "platforms": {k: {"name": p["name"], "notes": catalog.notes_path(p), "vendor_domains": p["vendor_domains"],
                                  "announced_on": p.get("announced_on") or []}
                              for k, p in here.items()},
                "uses": {u: {"title": uses[u]["title"], "what": uses[u]["what"]}
                         for u in uses if any(u in p["uses"] for p in here.values())},
                "devices": [{**d, "vpns": vpnjudge.first_pass(network, d), "asked_output": audit.output_of(d)}
                            for d in covered],
                "privacy_saved": privacy.list_saved(), "vendor_pages": pages.saved(), **common}, 0
    result = {"rejected": [], "findings": [], "wrong_pairs": [], "pages_not_opened": []}
    vpns = vpnjudge.Vpns(network, covered)
    if covered:
        doc, problem = load_findings(findings_file)
        if problem:
            return {"status": "rejected", "problem": problem, "how": HOW, "rejected": [
                {"device": d["name"], "use": a["use"], "reason": "no answer: the findings file could not be read"}
                for d in covered for a in d["answer_for"]], "findings_file": str(findings_file)}, 1
        # every other inventory device: why it can't be answered for, or "" when it is only out of this run's scope
        no_answer = {d["name"]: "" for d in inventory.get("devices") or [] if isinstance(d, dict) and d.get("name")}
        no_answer.update({d["name"]: d["why"] for d in others})
        result = findings.check(doc, covered, uses, platforms, no_answer, pages, vpns)
        ask, problems = audit.plan(doc, covered)
        result["rejected"] += problems
        if result["rejected"]:
            return {"status": "rejected", "how": HOW_AGAIN, "rejected": result["rejected"],
                    "findings_file": str(findings_file), "findings_format": str(FORMAT)}, 1
        if ask:
            return audit.question(ask), 0
        ask = privacy.settle(result["findings"], args)
        if ask:
            return ask, 0
        at_risk = {d["name"]: beforeupgrade.read(d, platforms[d["platform"]]) for d in covered}
        by_name = {d["name"]: d for d in covered}
        for f in result["findings"]:
            f["unprotected"] = unprotected.read(f, by_name[f["device"]], platforms[by_name[f["device"]]["platform"]])
            d = by_name[f["device"]]
            f["classical"] = classic.of(f, d["certificates"], classic.ssh_lines(d, platforms[d["platform"]]) if f["use"] == "ssh" else ())
            f["when"], f["next_step"] = nextstep.of(f)
            f["before_upgrade"] = [at_risk[n] for n in nextstep.upgrades(f) if at_risk.get(n)]
        result["findings"] = pqcrank.rank(result["findings"], uses)
        common["notes"] += pages.notes + privacy.notes
    for f in result["findings"]:
        f["key"] = changeplan.key(f)
    near, neighbors = seenneighbors.read(repo, inventory, covered + others)
    seen, scope = vpns.seen + near, {"site": args.site, "device": args.device}
    any_peer = any((f.get("vpn") or {}).get("takes_any_peer") for f in result["findings"])
    gaps = bool(others or seen or any_peer or any(scope.values()) or any(common["uses_not_covered"].values())
                or any(common["missing_output"][k] for k in ("declined", "refused", "not_run")))
    plain = pqcsummary.plain_tunnels(network, {d["name"] for d in covered})
    rep = {"date": now.date().isoformat(), "verdict": pqcsummary.verdict(result["findings"], covered, gaps, plain), "scope": scope,
           "plain_tunnels": plain, **common,
           "use_titles": {u: v["title"] for u, v in uses.items()},
           "feature_titles": {u: v.get("feature", v["title"]) for u, v in uses.items()},
           "numbering": [platforms[k]["numbering"] for k in dict.fromkeys(d["platform"] for d in covered) if "numbering" in platforms[k]],
           "virtual_images": [{"device": d["name"], "image": d["virtual_image"]} for d in covered if d["virtual_image"]],
           "certificates": [{"device": d["name"], **c} for d in covered for c in d["certificates"]],
           "seen_not_audited": seen, "neighbors": neighbors, "privacy": privacy.report(result["findings"]),
           **{k: result[k] for k in ("wrong_pairs", "findings", "pages_not_opened")},
           "saved_pages_not_used": pages.not_used()}
    rep["vpns"], rep["to_collect"] = (pqcsummary.vpn_table(rep["findings"]), pqcsummary.to_collect(rep["findings"], rep["use_titles"]))
    rep["unprotected"] = unprotected.table(rep["findings"])
    files = pqcreport.write(rep, folder["path"] / pqcfolder.REPORTS)
    if covered:
        audit.finish()
        privacy.finish()
    todo = [{k: v for k, v in i.items() if k != "findings"} for i in pqcsummary.top_items(
        result["findings"], result["wrong_pairs"], rep["use_titles"], plain)]
    return {"status": "done", "report": files, "verdict": rep["verdict"], "top_five": todo[:pqcsummary.TOP],
            "after_those": todo[pqcsummary.TOP:], "more_to_do": len(todo[pqcsummary.TOP:]), **{k: v for k, v in rep.items() if k not in ("use_titles", "feature_titles", "numbering")}}, 0


def shorter(doc):
    """What is printed: tools cut long output off, and forty devices make 200 KB. The first pass is kept whole in first_pass
    and prints one row per device; the last pass is whole in report.json and prints everything but each finding and certificate."""
    if doc["status"] == "judge":
        whole = Path(doc["folder"]) / pqcfolder.FIRST_PASS
        whole.parent.mkdir(parents=True, exist_ok=True)
        whole.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        look_in, rows = {}, []
        for d in doc["devices"]:
            files = [x for a in d["answer_for"] for x in a["look_in"]]
            look_in[d["platform"]] = {a["use"]: {x["command"]: x["file"] for x in a["look_in"]} for a in d["answer_for"]}
            rows.append({**{k: d[k] for k in ("name", "platform", "model", "release", "check_release", "folder")},
                         "vpns": len(d["vpns"]), **({"asked_output": d["asked_output"]} if d["asked_output"] else {}),
                         "not_saved": list(dict.fromkeys(x["command"] for x in files if not x["saved"]))})
        return {"status": "judge", "how": doc["how"], "first_pass": str(whole), **{k: v for k, v in doc.items() if k != "how"},
                "platforms": {k: {**p, "look_in": look_in.get(k, {})} for k, p in doc["platforms"].items()}, "devices": rows,
                "snapshot": {k: v for k, v in doc["snapshot"].items() if k != "devices"}}
    if doc["status"] == "done":
        return {k: v for k, v in doc.items() if k not in ("findings", "certificates")}
    return doc


def _shown(doc):
    """JSON with one line for each row of a list, so a person can still read it."""
    def value(v):
        if isinstance(v, list) and any(isinstance(x, dict) for x in v):
            return "[\n  " + ",\n  ".join(json.dumps(x) for x in v) + "\n ]"
        if isinstance(v, dict) and any(isinstance(x, dict) for x in v.values()):
            return "{\n  " + ",\n  ".join(f"{json.dumps(k)}: {json.dumps(x)}" for k, x in v.items()) + "\n }"
        return json.dumps(v)
    return "{\n " + ",\n ".join(f"{json.dumps(k)}: {value(v)}" for k, v in doc.items()) + "\n}"


def plan(args, loc):
    """One pass of the change plan for one finding. Returns (JSON document, exit code)."""
    inventory = load_inventory(loc["path"])
    folder, ask = pqcfolder.settle(loc["path"], inventory, args.folder)
    if ask:
        raise ValueError("there is no audit of this network yet: run the audit first")
    return changeplan.run(loc["path"], inventory, folder["path"], args.item, args.written, _now())


def main():
    ap = argparse.ArgumentParser(description="Post-quantum readiness audit from saved snapshot output (read-only).")
    ap.add_argument("action", choices=["run", "plan"], help="run: the audit. plan: a change plan for one finding")
    ap.add_argument("--repo", help="the snapshot repo; default: the one chosen on first use (lib/snapshotrepo)")
    ap.add_argument("--network", help="use this network's snapshot repo from the network-ops settings file")
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument("--site", help="audit one site")
    scope.add_argument("--device", help="audit one device")
    ap.add_argument("--folder", help="the user's answer to the first-run question: keep this network's findings and "
                                     "reports in this folder from now on (saved in the inventory)")
    ap.add_argument("--judged", action="store_true", help="second pass: check the findings file and write the report")
    missing = ap.add_mutually_exclusive_group()
    missing.add_argument(missingcommands.YES, action="store_true",
                         help="the user said yes to the missing-output question: network-snapshot runs the commands it "
                              "showed, and the first pass comes again with their output")
    missing.add_argument(missingcommands.NO, action="store_true",
                         help="the user said no to the missing-output question: nothing runs and the audit finishes")
    vpnprivacy.add_flags(ap)
    of_plan = ap.add_argument_group("plan")
    of_plan.add_argument("--item", metavar="KEY", help="the finding to plan; without it, the ones to pick from are listed")
    of_plan.add_argument("--written", action="store_true", help="second pass: check the plan file and write the plan")
    args = ap.parse_args()
    if args.action == "run" and (args.item or args.written):
        ap.error("--item and --written belong to plan")
    if args.action == "plan" and (args.site or args.device or args.judged or args.run_missing or args.skip_missing
                                  or vpnprivacy.answered(args)):
        ap.error("plan takes only --item and --written, beside the repo and folder")
    if args.written and not args.item:
        ap.error("--written needs --item")
    try:
        loc = snapshotrepo.resolve(repo=args.repo, network=args.network)
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e, "network-pqc-readiness")
    snapshotrepo.announce(loc)
    try:
        doc, code = (plan if args.action == "plan" else run)(args, loc)
    except (ValueError, pqcfolder.FolderError) as e:
        ap.exit(2, f"readiness.py {args.action}: {e}\n")
    print(_shown(shorter(doc)))
    return code


if __name__ == "__main__":
    sys.exit(main())
