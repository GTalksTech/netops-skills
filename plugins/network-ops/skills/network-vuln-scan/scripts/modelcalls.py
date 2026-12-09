# ============================================================
# Script:       modelcalls.py
# Purpose:      The run-time path of ADR 0002 for one version-matched CVE on one device: gather
#               the evidence (the vendor's check commands run against the saved snapshot output,
#               evidence.py), hand it with the vendor's full condition text to the model running
#               the skill, and accept the model's call only when every quote in it exists word
#               for word: the vendor's sentence in the advisory text, each line in the saved file
#               at the line number given.
# Files:        <out>/calls/to-judge.json   written by 'run': the advisories and the evidence of
#                                           every match that waits for a call
#               <out>/calls/calls.json      written by the model: its calls (references/judging-calls.md)
# Author:       G Talks Tech
# Notes:        Reads nothing per CVE from the skill's settings: the condition, the check commands
#               and the workaround all come from the advisory fetched for this run. Which platforms
#               are on this path is a platform setting (calls: model in settings/platforms.yaml).
#               A call that is missing, was made on other evidence, or fails the check is never
#               counted: the match keeps the call it had (applicability.py) and is listed again
#               in to-judge.json with what was wrong.
# ============================================================
import hashlib
import json
import os
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import advisories
import evidence
from applicability import AFFECTED, CVE_RECORD, NOT_AFFECTED, UNCONFIRMED, named_features
from devicefacts import ON
from devicefacts.mask import mask

FOLDER = "calls"
TO_JUDGE, CALLS = "to-judge.json", "calls.json"
WAITING, STALE, REJECTED, ACCEPTED = "waiting", "stale", "rejected", "accepted"
STATUSES = (AFFECTED, UNCONFIRMED, NOT_AFFECTED)
BASIS = "model call on the vendor's advisory text; every quote checked word for word by the script (ADR 0002)"
MIN_QUOTE_WORDS = 4     # a vendor quote shorter than this proves nothing ("is enabled")
_SENTENCE_END = ".!?:"
HOW = ("For each entry of to_judge: read its advisory's condition text (advisories, by the entry's advisory id) "
       "with the entry's evidence, then add one call to the calls file, as references/judging-calls.md says. "
       "Then run the same command again with --judged added.")
HOW_AGAIN = ("These calls failed the quote check (rejected_calls, each with its problems). Correct each once in the "
             "calls file, then run the same command with --judged again. That pass ends the run: a call rejected "
             "again is reported as it is.")


def _squeeze(text):
    return " ".join(str(text or "").split())


def on_path(pcfg, rec):
    """Whether this match is judged on the run-time path: the platform (for this device's OS) is
    set to it, and the advisory's own condition text reached the cache."""
    adv = rec.get("advisory") or {}
    return (pcfg or {}).get("calls") == "model" and bool((adv.get("condition") or {}).get("text"))


def paths(out_dir):
    d = Path(out_dir).expanduser() / FOLDER
    return d / TO_JUDGE, d / CALLS


def load_calls(path):
    """({(cve, device): call}, problems) from the calls file: a JSON list of calls, or {"calls":
    [...]}. The last call for a CVE and device wins. A file that is not there is no calls."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, []
    except (OSError, ValueError) as e:
        return {}, [f"the model's calls file {path} could not be read ({type(e).__name__}: {e}): no call in it "
                    "was used"]
    items = raw.get("calls") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return {}, [f"the model's calls file {path} is not a list of calls: no call in it was used"]
    out, bad = {}, 0
    for c in items:
        if isinstance(c, dict) and isinstance(c.get("cve"), str) and isinstance(c.get("device"), str):
            out[(c["cve"].upper(), c["device"])] = c
        else:
            bad += 1
    return out, ([f"{bad} entr{'y' if bad == 1 else 'ies'} in the model's calls file {path} name no cve and device: "
                  "skipped"] if bad else [])


def _whole_sentences(q, line):
    """Whether q sits in this line of vendor text as whole sentences: it starts where a sentence
    starts and ends where one ends, so a quote can never drop the 'If ... is not enabled,' or the
    'not' that a sentence opens or closes with."""
    start = line.find(q)
    while start >= 0:
        end = start + len(q)
        opens = start == 0 or (line[start - 1] == " " and line[start - 2:start - 1] in tuple(_SENTENCE_END))
        closes = end == len(line) or (q[-1] in _SENTENCE_END and line[end] == " ")
        if opens and closes:
            return True
        start = line.find(q, start + 1)
    return False


def quote_source(quote, adv):
    """The advisory field (condition or workaround, with its source) that holds the quote word for
    word as one or more whole sentences of one paragraph, runs of spaces aside. None when no field
    does, or the quote is too short."""
    q = _squeeze(quote)
    if len(q.split()) < MIN_QUOTE_WORDS:
        return None
    for key in ("condition", "workaround"):
        field = adv.get(key) or {}
        if any(_whole_sentences(q, _squeeze(ln)) for ln in str(field.get("text") or "").split("\n")):
            return {"field": key, "source": field.get("source"), "url": field.get("url")}
    return None


def evidence_id(adv, version_line, results):
    """A short ID of everything a call rests on: the advisory's revision and text, the device's
    version line and what each check command printed. A call made on other evidence carries
    another ID and is not used."""
    body = [adv.get("id"), adv.get("revision"), (adv.get("condition") or {}).get("text"),
            (adv.get("workaround") or {}).get("text"), version_line,
            [[r["command"], r["status"], r["file"], r["matched"], [[x["line"], x["text"]] for x in r["lines"]]]
             for r in results]]
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def check(call, req, adv, folder, cache=None):
    """Check one model call against its request. Returns (problems, proof parts): problems is []
    only when the status is one of the three calls, the vendor's sentence is in the advisory text
    word for word, every quoted line is in the saved file at that line number, every command
    named is one the script ran, and the call rests on what its status needs."""
    problems = []
    status = call.get("status")
    if status not in STATUSES:
        problems.append(f"status {status!r} is not one of: {', '.join(STATUSES)}")
    quote = str(call.get("vendor_quote") or "")
    src = quote_source(quote, adv) if quote else None
    if quote and not src:
        problems.append("the vendor sentence is not in the advisory's condition or workaround text word for word"
                        f" as a whole sentence (or is under {MIN_QUOTE_WORDS} words): \"{_squeeze(quote)[:200]}\"")
    elif not quote and status != UNCONFIRMED:
        problems.append("no vendor sentence quoted (vendor_quote)")
    lines = []
    quoted = call.get("evidence") or []
    for item in quoted if isinstance(quoted, list) else [None]:
        if not isinstance(item, dict):
            problems.append("evidence must be a list of {file, line, text}")
            continue
        actual = evidence.line_at(folder, item.get("file"), item.get("line"), cache)
        want = _squeeze(item.get("text"))
        if actual is None:
            problems.append(f"no line {item.get('line')!r} in a saved file named {item.get('file')!r} for this device")
        elif not want or want not in (_squeeze(actual), _squeeze(mask(actual))):
            problems.append(f"{item.get('file')} line {item.get('line')} does not read \"{want[:200]}\"")
        else:
            lines.append({"file": item["file"], "line": int(item["line"]), "text": mask(actual.rstrip())})
    ran = {evidence.norm(r["command"]): r for r in req["evidence"]}
    commands = []
    named = call.get("commands") or []
    for c in named if isinstance(named, list) else [None]:
        r = ran.get(evidence.norm(c)) if isinstance(c, str) else None
        if r is None:
            problems.append(f"{c!r} is not a check command the script ran for this call")
        elif r["status"] != evidence.RAN:
            problems.append(f"'{r['command']}' gives no evidence: {r['note']}")
        else:
            commands.append(r)
    no_condition = call.get("no_condition") is True
    shown = bool(lines) or any(r["lines"] for r in commands)
    if status == AFFECTED and not no_condition and not shown:
        problems.append("an affected call on a condition must quote at least one saved line that shows the "
                        "condition (evidence), or name a check command that printed one (commands); set "
                        "no_condition only when the vendor names no condition")
    if status == NOT_AFFECTED and no_condition:
        problems.append("a not-affected call cannot say the vendor names no condition")
    if status == NOT_AFFECTED:
        # A wrong not affected hides a real vulnerability: it must rest on the vendor's own check,
        # on all of its output, and leave out nothing a check command printed.
        if not commands:
            problems.append("a not-affected call must name at least one of the vendor's check commands the "
                            "script ran (commands); with none, the call is unconfirmed")
        problems += [f"'{r['command']}' printed more lines than the script records: it cannot show that "
                     "something is absent" for r in commands if r["truncated"]]
        quoted_at = {(x["file"], x["line"]) for x in lines}
        for r in req["evidence"]:
            if r["status"] == evidence.RAN and r["lines"] and r not in commands \
                    and not any((r["file"], x["line"]) in quoted_at for x in r["lines"]):
                problems.append(f"'{r['command']}' printed lines this not-affected call does not account for: "
                                "name the command or quote its lines")
    if status == UNCONFIRMED and not _squeeze(call.get("reasoning")):
        problems.append("an unconfirmed call must say in reasoning what is missing")
    return problems, {"vendor": src, "lines": lines, "commands": commands, "no_condition": no_condition}


def exposure_features(rec, dev, pcfg):
    """The general features (web UI, SNMP: the platform's keywords, never a per-CVE entry) the CVE
    text names that are on in the saved config: the priority's exposure input reads whether those
    face the internet. [] when none is on: exposure is then the device's, the worst case."""
    feats = dev.get("features") or {}
    named = named_features(rec, pcfg)
    return named if any((feats.get(f) or {}).get("state") == ON for f in named) else []


def accepted_call(call, req, adv, parts, pcfg, named=()):
    """The scan's call entry (the shape applicability.call returns) for a model call that passed
    the check, with its proof and where each field came from. named: exposure_features."""
    status = call["status"]
    vendor = pcfg.get("vendor") or "the vendor"
    quote = _squeeze(call.get("vendor_quote"))
    src = parts["vendor"] or {}
    cmd_src = {c["command"]: c.get("source") for c in adv.get("check_commands") or []}
    checks = [{"command": r["command"], "source": cmd_src.get(r["command"]), "file": r["file"],
               "matched": r["matched"], "lines": r["lines"], "truncated": r["truncated"]} for r in parts["commands"]]
    flat = list(dict.fromkeys([x["text"] for x in parts["lines"]] + [x["text"] for r in parts["commands"]
                                                                    for x in r["lines"]]))
    cond = f'{vendor}: "{quote}"' if quote else "the model could not decide from the saved output"
    if parts["no_condition"]:
        cond += " (the advisory names no configuration condition: the version decides)"
    elif status == NOT_AFFECTED and not flat:
        cond += " (" + "; ".join(f"'{r['command']}' prints nothing" for r in parts["commands"]) + ")"
    proof = {"version": req["version"]["text"], "version_match": req["version"]["match"], "condition": cond,
             "basis": BASIS, "lines": flat,
             "vendor_quote": {"text": quote, **src} if quote else None,
             "evidence": parts["lines"], "checks": checks, "no_condition": parts["no_condition"],
             "reasoning": _squeeze(call.get("reasoning")) or None,
             "advisory": {k: adv.get(k) for k in ("id", "revision", "updated", "url")},
             "evidence_id": req["evidence_id"],
             "sources": {"status": "the model running the skill", "reasoning": "the model running the skill",
                         "version": "the device's saved show output (snapshot)",
                         "version_match": req["version"]["matched_by"],
                         "vendor_quote": src.get("source"),
                         "evidence": "the device's saved snapshot files, each line checked by the script",
                         "checks": "the vendor's check commands, run on the saved snapshot files by the script",
                         "exposure": "the general features the CVE text names that are on in the saved config "
                                     "(settings/platforms.yaml keywords), else the device's own exposure"}}
    out = {"status": status, "named": list(named), "proof": proof,
           "links": {"cve": CVE_RECORD.format(req["cve"]), "advisory": adv.get("url")}}
    if status == UNCONFIRMED:
        out.update({"unknown": [], "conditions": (adv.get("condition") or {}).get("text"),
                    "workaround": _squeeze((adv.get("workaround") or {}).get("text"))
                    or "see the workarounds section of the advisory",
                    "check_commands": [c["command"] for c in adv.get("check_commands") or []]})
    return out


class Session:
    """One run's model calls: the saved calls read once, each match on the run-time path decided
    (decide), and the matches still waiting for a call collected for to-judge.json (document)."""

    def __init__(self, repo, out_dir):
        self.repo = Path(repo)
        self.to_judge_path, self.calls_path = paths(out_dir)
        self.saved, self.problems = load_calls(self.calls_path)
        self.advisories, self.requests, self.accepted = {}, [], 0
        self._files = {}

    def request(self, hit, dev, pcfg):
        """The evidence for one match: the advisory's check commands run on the device's saved files."""
        rec = hit["record"]
        adv = rec["advisory"]
        folder = self.repo / str(dev.get("site")) / str(dev["name"])
        config = (pcfg.get("config") or {}).get("file")
        results = [evidence.run(c["command"], folder, config, self._files) for c in adv.get("check_commands") or []]
        return {"cve": rec["id"], "device": dev["name"], "title": rec.get("title"), "advisory": adv["id"],
                "evidence_id": evidence_id(adv, dev.get("version_evidence"), results),
                "version": {"text": dev.get("version_evidence"), "matched_by": hit["matched_by"],
                            "match": f"{dev.get('version')} is listed as affected ({hit['matched_by']})"},
                "folder": str(folder), "evidence": results}, folder

    def decide(self, hit, dev, pcfg, call):
        """The call for one version match. call: what the table path decided (applicability.call).
        Off the run-time path: that call, untouched. On it: the model's call when one was made on
        this evidence and passes the check; else the table path's call with 'model_call' saying
        why the model's is not used (waiting, stale or rejected)."""
        pcfg = advisories.for_device(pcfg, dev)
        rec = hit["record"]
        if not on_path(pcfg, rec):
            return call
        adv = rec["advisory"]
        req, folder = self.request(hit, dev, pcfg)
        self.advisories[adv["id"]] = adv
        saved = self.saved.get((rec["id"].upper(), dev["name"]))
        if saved is None:
            state, problems = WAITING, []
        elif saved.get("evidence_id") != req["evidence_id"]:
            state, problems = STALE, ["the advisory or the saved output changed since this call was made "
                                      "(its evidence_id is not this entry's): judge it again"]
        else:
            problems, parts = check(saved, req, adv, folder, self._files)
            state = REJECTED if problems else ACCEPTED
        if state == ACCEPTED:
            self.accepted += 1
            return {**accepted_call(saved, req, adv, parts, pcfg, exposure_features(rec, dev, pcfg)),
                    "model_call": {"state": ACCEPTED}}
        note = {"state": state, **({"problems": problems} if problems else {})}
        if state == REJECTED:
            note.update(status=saved.get("status"), reasoning=_squeeze(saved.get("reasoning")) or None)
        self.requests.append({**req, **note})
        if state == REJECTED and call["status"] == NOT_AFFECTED and saved.get("status") != NOT_AFFECTED:
            # The model read the advisory another way and its proof did not check out: the table
            # path's not affected no longer stands on its own. Unconfirmed, the model's call a lead.
            call = {**call, "status": UNCONFIRMED, "lead": saved.get("status") if saved.get("status") in STATUSES
                    else None, "unknown": [], "conditions": (adv.get("condition") or {}).get("text"),
                    "workaround": _squeeze((adv.get("workaround") or {}).get("text"))
                    or "see the workarounds section of the advisory",
                    "check_commands": [c["command"] for c in adv.get("check_commands") or []],
                    "proof": {**call["proof"], "condition": "the model's call on the vendor's advisory could not be "
                              f"verified ({'; '.join(problems)}); before it: {call['proof']['condition']}"}}
        return {**call, "model_call": note}

    def summary(self):
        """What the report says about the run-time path: how many calls were accepted and how many
        matches wait, with the calls the check refused and why."""
        by = {s: sum(1 for r in self.requests if r["state"] == s) for s in (WAITING, STALE, REJECTED)}
        return {"accepted": self.accepted, **by, "to_judge": len(self.requests),
                "rejected_calls": [{k: r.get(k) for k in ("cve", "device", "status", "problems")}
                                   for r in self.requests if r["state"] == REJECTED],
                "to_judge_file": str(self.to_judge_path), "calls_file": str(self.calls_path),
                "problems": self.problems}

    def document(self):
        """to-judge.json: the advisories (each once) and one entry per match waiting for a call."""
        used = {r["advisory"] for r in self.requests}
        return {"version": 1, "how": HOW, "calls_file": str(self.calls_path),
                "advisories": {a: self.advisories[a] for a in sorted(used)}, "to_judge": self.requests}


def write(doc, out_dir, run=None):
    """Write to-judge.json (after the scan). run: what the second pass needs from the first."""
    path, _ = paths(out_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".writing")
    tmp.write_text(json.dumps({**doc, "run": run or {}}, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return path


def load_run(out_dir):
    """What the first pass of this run kept for the second (write's run), or {}."""
    try:
        doc = json.loads(paths(out_dir)[0].read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc.get("run") or {} if isinstance(doc, dict) else {}
