#!/usr/bin/env python3
# ============================================================
# Script:       grade_key.py
# Purpose:      Grade one answer-key eval run of network-vuln-scan (issue #61): the report JSON the
#               skill wrote on the lab snapshot against the hidden answer key (answer-key.yaml, the
#               41 advisories that were once hand-mapped in the skill). No model: a script only.
# Usage:        python grade_key.py --report last-report.json [--key answer-key.yaml]
#                                   [--cache DIR] [--snapshot DIR] [--json OUT] [--markdown OUT]
#               --cache: the recorded advisory cache the run used (default fixtures/eval-lab/advisories)
#               --snapshot: the lab snapshot the run scanned (default fixtures/lab-v2)
# Exit:         0 the gate passed, 1 it failed, 2 the inputs could not be read.
# Gate:         - zero wrong not-affected calls (not affected, ruled out by version or dropped where the
#                 key says affected: each hides a real vulnerability);
#               - every affected or not-affected call has verified proof: accepted by the scan's
#                 quote check, and checked again here word for word against the recorded advisory
#                 text and the saved lab files;
#               - every difference from the key listed (in the output, with what the key says);
#               - the run judged at all (a report with no accepted model call proves nothing).
# Author:       G Talks Tech
# Dependencies: Python 3.9+, pyyaml; the skill's scripts (modelcalls.quote_source, the mask)
# ============================================================
import argparse
import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PLUGIN = REPO / "plugins" / "network-ops"
SKILL = PLUGIN / "skills" / "network-vuln-scan"
sys.path.insert(0, str(SKILL / "scripts"))
import modelcalls  # noqa: E402
from devicefacts.mask import mask  # noqa: E402  (modelcalls put the network-ops lib on the path)

KEY = HERE / "answer-key.yaml"
CACHE = SKILL / "tests" / "fixtures" / "eval-lab" / "advisories"
SNAPSHOT = SKILL / "tests" / "fixtures" / "lab-v2"
SECTIONS = ("findings", "unconfirmed", "not_affected")
SECTION_STATUS = {"findings": modelcalls.AFFECTED, "unconfirmed": modelcalls.UNCONFIRMED,
                  "not_affected": modelcalls.NOT_AFFECTED}
DECIDED = (modelcalls.AFFECTED, modelcalls.NOT_AFFECTED)
NO_CALL, BY_VERSION = "no call", "ruled out by version"


def report_calls(rep):
    """{(cve, device): device entry} for every CVE call in the report (a CVE split by priority
    keeps one entry per device). The status is the one the report files it under: a call listed
    among the findings is graded as affected whatever its entry says."""
    out = {}
    for sec in SECTIONS:
        for f in rep.get(sec) or []:
            if f.get("type", "cve") != "cve":
                continue
            for x in f.get("devices") or []:
                out[(f["id"], x["device"])] = {**x, "status": SECTION_STATUS[sec]}
    return out


def by_version(rep):
    return {(c["id"], d["device"]) for d in rep.get("not_affected_by_version") or [] for c in d.get("cves") or []}


def _line(snapshot, device, file, line):
    try:
        lines = (Path(snapshot) / device / file).read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[int(line) - 1] if 0 < int(line) <= len(lines) else None
    except (OSError, ValueError, TypeError):
        return None


def proof_problems(cve, device, x, cache, snapshot):
    """Why an affected or not-affected call's proof is not verified ([] when it is): the scan's own
    check must have accepted it, and its vendor sentence and saved lines must check out again here."""
    out = []
    p = x.get("proof") or {}
    if (x.get("model_call") or {}).get("state") != modelcalls.ACCEPTED or p.get("basis") != modelcalls.BASIS:
        return [f"not a model call the scan's quote check accepted (basis: {p.get('basis')!r})"]
    quote = (p.get("vendor_quote") or {}).get("text")
    try:
        rec = json.loads((Path(cache) / "cve" / f"{cve}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        rec = {}
    adv = rec.get("advisory") or {}
    if not quote:
        out.append("no vendor sentence quoted")
    elif not modelcalls.quote_source(quote, adv):
        out.append(f"the vendor sentence is not in the recorded advisory text: \"{quote[:150]}\"")
    for e in p.get("evidence") or []:
        actual = _line(snapshot, device, e.get("file"), e.get("line"))
        if actual is None or " ".join(str(e.get("text")).split()) not in (" ".join(actual.split()),
                                                                           " ".join(mask(actual).split())):
            out.append(f"{e.get('file')} line {e.get('line')} does not read \"{str(e.get('text'))[:150]}\"")
    for c in p.get("checks") or []:
        for e in c.get("lines") or []:
            actual = _line(snapshot, device, c.get("file"), e.get("line"))
            if actual is None or " ".join(str(e.get("text")).split()) not in (" ".join(actual.split()),
                                                                               " ".join(mask(actual).split())):
                out.append(f"'{c.get('command')}' line {e.get('line')} of {c.get('file')} is not in the saved file")
    if x["status"] == modelcalls.AFFECTED and not p.get("no_condition") and not (
            p.get("evidence") or any(c.get("lines") for c in p.get("checks") or [])):
        out.append("an affected call on a condition shows no saved line")
    if x["status"] == modelcalls.NOT_AFFECTED and not p.get("checks"):
        out.append("a not-affected call names no check command the script ran")
    return out


def grade(rep, key, cache=CACHE, snapshot=SNAPSHOT):
    """The grade of one report: {passed, gate: {...}, counts, wrong_not_affected, unverified,
    differences, matched}."""
    calls, ruled = report_calls(rep), by_version(rep)
    expected = {(e["cve"], e["device"]): e for e in key.get("expected") or []}
    for r in key.get("ruled_out_by_version") or []:
        for d in r["devices"]:
            expected.setdefault((r["cve"], d), {"cve": r["cve"], "device": d, "call": BY_VERSION,
                                                "why": "no lab release in the affected range"})
    wrong, diffs, matched = [], [], 0
    for k, e in sorted(expected.items()):
        x = calls.get(k)
        got = x["status"] if x else (BY_VERSION if k in ruled else NO_CALL)
        if got == e["call"]:
            matched += 1
            continue
        row = {"cve": k[0], "device": k[1], "key": e["call"], "report": got, "key_why": e.get("why")}
        if x:
            row["report_why"] = (x.get("reason") or {}).get("text") or (x.get("proof") or {}).get("condition")
        if e["call"] == modelcalls.AFFECTED and got in (modelcalls.NOT_AFFECTED, BY_VERSION, NO_CALL):
            wrong.append(row)
        elif got == modelcalls.NOT_AFFECTED and e["call"] == modelcalls.UNCONFIRMED:
            row["review"] = "not affected where the key could not decide from the saved output: check the proof"
        diffs.append(row)
    for k, x in sorted(calls.items()):     # calls on matches the key does not hold
        if k not in expected:
            diffs.append({"cve": k[0], "device": k[1], "key": "not in the key", "report": x["status"]})
    unverified = []
    for (cve, dev), x in sorted(calls.items()):
        if x["status"] in DECIDED:
            probs = proof_problems(cve, dev, x, cache, snapshot)
            if probs:
                unverified.append({"cve": cve, "device": dev, "status": x["status"], "problems": probs})
    accepted = (rep.get("model_calls") or {}).get("accepted") or 0
    gate = {"no wrong not-affected call": not wrong, "every decided call has verified proof": not unverified,
            "the model judged the run": accepted > 0, "every difference listed": True}
    counts = {"key matches": len(expected), "matched": matched, "differences": len(diffs),
              "wrong not affected": len(wrong), "unverified": len(unverified), "accepted model calls": accepted,
              **{s: sum(1 for x in calls.values() if x["status"] == s)
                 for s in (modelcalls.AFFECTED, modelcalls.UNCONFIRMED, modelcalls.NOT_AFFECTED)}}
    g = {"gate": gate, "counts": counts, "wrong_not_affected": wrong, "unverified": unverified, "differences": diffs}
    md = markdown({**g, "passed": False})      # the summary must name every difference
    gate["every difference listed"] = all(f"- {d['cve']} on {d['device']}: report {d['report']}" in md for d in diffs)
    return {"passed": all(gate.values()), **g}


def markdown(g):
    L = [f"## network-vuln-scan answer-key eval: {'PASSED' if g['passed'] else 'FAILED'}", "",
         "| Gate | Result |", "|---|---|"]
    L += [f"| {k} | {'pass' if v else '**FAIL**'} |" for k, v in g["gate"].items()]
    L += ["", "| Count | |", "|---|---|"] + [f"| {k} | {v} |" for k, v in g["counts"].items()]
    if g["wrong_not_affected"]:
        L += ["", "### Wrong not-affected calls (the gate fails)", ""]
        L += [f"- {r['cve']} on {r['device']}: key {r['key']} ({r.get('key_why')})" for r in g["wrong_not_affected"]]
    if g["unverified"]:
        L += ["", "### Decided calls without verified proof (the gate fails)", ""]
        L += [f"- {r['cve']} on {r['device']} ({r['status']}): {'; '.join(r['problems'])}" for r in g["unverified"]]
    L += ["", f"### Every difference from the key ({len(g['differences'])})", ""]
    L += [f"- {r['cve']} on {r['device']}: report {r['report']}, key {r['key']}"
          + (f" (key: {r['key_why']})" if r.get("key_why") else "")
          + (f"; report: {r['report_why']}" if r.get("report_why") else "")
          + (f". {r['review']}" if r.get("review") else "") for r in g["differences"]] or ["- none"]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report", required=True)
    ap.add_argument("--key", default=str(KEY))
    ap.add_argument("--cache", default=str(CACHE))
    ap.add_argument("--snapshot", default=str(SNAPSHOT))
    ap.add_argument("--json")
    ap.add_argument("--markdown")
    a = ap.parse_args(argv)
    try:
        rep = json.loads(Path(a.report).read_text(encoding="utf-8"))
        key = yaml.safe_load(Path(a.key).read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"cannot read the inputs: {e}", file=sys.stderr)
        return 2
    g = grade(rep, key, a.cache, a.snapshot)
    if a.json:
        Path(a.json).write_text(json.dumps(g, indent=1), encoding="utf-8")
    md = markdown(g)
    if a.markdown:
        Path(a.markdown).write_text(md, encoding="utf-8")
    sys.stdout.write(md)
    return 0 if g["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
