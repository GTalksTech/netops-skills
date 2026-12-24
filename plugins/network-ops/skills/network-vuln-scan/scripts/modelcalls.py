# ============================================================
# Script:       modelcalls.py
# Purpose:      The run-time path of ADR 0004 for one version-matched CVE on one device: gather
#               the evidence (the vendor's check commands run against the saved snapshot output,
#               evidence.py), hand it with the vendor's full condition text to the model running
#               the skill, and accept the model's call only when every quote in it exists word
#               for word: the vendor's sentence in the advisory text, each line in the saved file
#               at the line number given.
# Files:        <out>/calls/to-judge.json   written by 'run': the advisories and the evidence of
#                                           every match that waits for a call
#               <out>/calls/calls.json      written by the model: its calls (references/judging-calls.md)
#               <out>/calls/saved-calls.json  written by the script: the calls that passed the check,
#                                           reused by later runs while their evidence is unchanged
# Author:       G Talks Tech
# Notes:        Reads nothing per CVE from the skill's settings: the condition, the check commands
#               and the workaround all come from the advisory fetched for this run. Every version
#               match on every platform is judged here: the hand-mapped table and its keyword path
#               are gone (issue #61). The vendor's text comes from its own source, else the vendor's
#               CVE.org record, as settings/sources.yaml says. FortiOS (issue #59) is
#               read from the FortiGuard advisory page and checked with FortiOS show and grep.
#               The only per-platform settings read here are the general features (web UI, SNMP,
#               IKE, SSL VPN, Smart Install) in settings/platforms.yaml: the words that name each
#               in a CVE's text (for the priority's exposure input), its generic check command and
#               its off switch, shown on an unconfirmed call whose advisory gives neither.
#               A cache record that holds neither the vendor's text nor why it is missing was
#               cached before the scan kept the text: it is treated as a source not fetched.
#               A call that is missing, was made on other evidence, or fails the check is never
#               counted and never dropped (issue #58): the match is unconfirmed at its worst-case
#               priority, with one reason and what closes it (reason), and is listed again in
#               to-judge.json with what was wrong. The five reasons on this path: not judged by
#               the model yet, the saved output lacks what the condition needs, the advisory source
#               could not be fetched, the proof could not be verified, and (issue #60) a
#               not-affected call on a platform that is not lab-tested (profile_status in
#               settings/platforms.yaml): held as unconfirmed with its checked proof and the lead
#               'looks not affected'. Affected calls stand on every platform.
#               What the model said without a verified source is shown as a lead, never counted.
# ============================================================
import hashlib
import json
import os
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import advisories
import evidence
from devicefacts import ON
from devicefacts.mask import mask
from snapshotfiles import slug

AFFECTED, UNCONFIRMED, NOT_AFFECTED = "affected", "unconfirmed", "not affected"
CVE_RECORD = "https://www.cve.org/CVERecord?id={}"
# a cache record with neither the vendor's text nor why it is missing (cached before the scan kept it)
CACHED_BEFORE_TEXT = "the advisory cache was written before the scan kept the vendor's text: run the scan online " \
                     "so the fetch reads it again"
FOLDER = "calls"
TO_JUDGE, CALLS = "to-judge.json", "calls.json"
# <out>/calls/saved-calls.json, written by the script (issue #65): every call that passed the check,
# with the advisory revision and the evidence_id it rests on. A later run, a scheduled one too, reuses
# it while both are unchanged, even when the model's calls file no longer holds it.
SAVED = "saved-calls.json"
WAITING, STALE, REJECTED, ACCEPTED, HELD = "waiting", "stale", "rejected", "accepted", "held"
UNFETCHED, LEAD_ONLY = "source not fetched", "lead only"    # the script could not fetch the advisory text
# Why a call is unconfirmed: one reason per call (reason.code), each with what closes it.
NOT_JUDGED, OUTPUT_MISSING, SOURCE_UNFETCHED, PROOF_UNVERIFIED, NOT_LAB_TESTED = (
    "not judged", "output missing", "source not fetched", "proof not verified", "not lab-tested")
REASONS = (NOT_JUDGED, OUTPUT_MISSING, SOURCE_UNFETCHED, PROOF_UNVERIFIED, NOT_LAB_TESTED)
LEAD_UNVERIFIED = "the model's reasoning, with no verified source"
LEAD_UNSETTLED = "the model's reasoning: the saved output does not settle the vendor's condition"
LEAD_HELD = "the model's not-affected call, its proof checked word for word: held because the platform is not lab-tested"
REPORT_WRONG_CALL = ("run scripts/sanitize.py --cve <CVE> --device <device> --expected "
                     "\"<what the call should be, and why>\" --model \"<model>\" --harness \"<harness>\" and file the "
                     "GitHub issue it writes (references/bug-report.md)")
LEADS = (AFFECTED, NOT_AFFECTED)
UNSETTLED = "version match; the vendor's condition is not settled (ADR 0004)"
STATUSES = (AFFECTED, UNCONFIRMED, NOT_AFFECTED)
BASIS = "model call on the vendor's advisory text; every quote checked word for word by the script (ADR 0004)"
BASIS_HELD = BASIS + "; a not-affected call, held as unconfirmed: the platform is not lab-tested (issue #60)"
MIN_QUOTE_WORDS = 4     # a vendor quote shorter than this proves nothing ("is enabled")
_SENTENCE_END = ".!?:"
HOW = ("For each entry of to_judge: read its advisory's condition text (advisories, by the entry's advisory id) "
       "with the entry's evidence, then add one call to the calls file, as references/judging-calls.md says. "
       "An entry with 'fetch' has no advisory text: the script could not fetch it. Open fetch.url with your web "
       "fetch and add a call with source_url; the script cannot check it, so it is shown as a lead only. "
       "Then run the same command again with --judged added.")
HOW_AGAIN = ("These calls failed the quote check (rejected_calls, each with its problems). Correct each once in the "
             "calls file, then run the same command with --judged again. That pass ends the run: a call rejected "
             "again is reported as it is.")


def _squeeze(text):
    return " ".join(str(text or "").split())


def general_features(pcfg):
    """{feature: {match, check, off}} of a platform (features in settings/platforms.yaml): the
    general features only, each with the words that name it in a CVE's text, its generic check
    commands and its off switch."""
    out = {}
    for name, spec in ((pcfg or {}).get("features") or {}).items():
        out[name] = {"match": spec.get("match") or "", "check": list(spec.get("check") or []),
                     "off": spec.get("turn_off")}
    return out


def named_features(rec, pcfg):
    """The general features a CVE's title, description or short condition names (their match words
    in settings/platforms.yaml). Never a call: the priority's exposure input reads whether a named
    feature that is on faces the internet, and an unconfirmed call shows their generic checks."""
    text = f"{rec.get('title', '')} {rec.get('description', '')} {rec.get('configurations', '')}"
    return [f for f, spec in general_features(pcfg).items() if spec["match"] and re.search(spec["match"], text, re.I)]


def advisory_link(rec, pcfg):
    """The vendor advisory: the first CVE reference on the vendor's advisory site (advisory_ref in
    platforms.yaml), else the first https reference, else the vendor's advisory page."""
    refs = [r for r in rec.get("refs") or [] if str(r).startswith("https://")]
    rx = (pcfg or {}).get("advisory_ref")
    vendor = [r for r in refs if rx and re.search(rx, r)]
    return (vendor or refs or [(pcfg or {}).get("psirt")])[0]


def links(rec, pcfg):
    """The CVE record and the vendor advisory: the advisory the fetch read, else advisory_link."""
    adv = rec.get("advisory") or {}
    return {"cve": CVE_RECORD.format(rec["id"]), "advisory": adv.get("url") or advisory_link(rec, pcfg)}


def has_text(rec):
    """Whether the vendor's own condition text reached this cache record (advisories.fetch)."""
    return bool((((rec or {}).get("advisory") or {}).get("condition") or {}).get("text"))


def paths(out_dir):
    d = Path(out_dir).expanduser() / FOLDER
    return d / TO_JUDGE, d / CALLS


def load_calls(path, what="the model's calls file"):
    """({(cve, device): call}, problems) from the calls file: a JSON list of calls, or {"calls":
    [...]}. The last call for a CVE and device wins. A file that is not there is no calls."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, []
    except (OSError, ValueError) as e:
        return {}, [f"{what} {path} could not be read ({type(e).__name__}: {e}): no call in it was used"]
    items = raw.get("calls") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return {}, [f"{what} {path} is not a list of calls: no call in it was used"]
    out, bad = {}, 0
    for c in items:
        if isinstance(c, dict) and isinstance(c.get("cve"), str) and isinstance(c.get("device"), str):
            out[(c["cve"].upper(), c["device"])] = c
        else:
            bad += 1
    return out, ([f"{bad} entr{'y' if bad == 1 else 'ies'} in {what} {path} name no cve and device: "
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
             # FortiOS: where the setting is at its default is evidence too (kept out when absent,
             # so an IOS call's ID is what it was)
             + ([[x["line"] for x in r["unset"]]] if "unset" in r else []) for r in results]]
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
        # FortiOS 'show' prints only what is set: nothing printed means the setting is at its
        # default, which can be 'on'.
        problems += [f"'{r['command']}' reads a FortiOS 'show', which prints only what is set, and prints "
                     "nothing: that shows the setting is at its default, not that the feature is off. Rest the "
                     "call on a command that printed lines, or call it unconfirmed"
                     for r in commands if not r["lines"] and r.get("defaults_hidden")]
        quoted_at = {(x["file"], x["line"]) for x in lines}
        for r in req["evidence"]:
            if r["status"] == evidence.RAN and r["lines"] and r not in commands \
                    and not any((r["file"], x["line"]) in quoted_at for x in r["lines"]):
                problems.append(f"'{r['command']}' printed lines this not-affected call does not account for: "
                                "name the command or quote its lines")
    if status == UNCONFIRMED and not _squeeze(call.get("reasoning")):
        problems.append("an unconfirmed call must say in reasoning what is missing")
    if call.get("lead") is not None and (status != UNCONFIRMED or call["lead"] not in LEADS):
        problems.append(f"lead is only for an unconfirmed call and is one of: {', '.join(LEADS)}")
    return problems, {"vendor": src, "lines": lines, "commands": commands, "no_condition": no_condition}


def exposure_features(rec, dev, pcfg):
    """The general features (web UI, SNMP: the platform's keywords, never a per-CVE entry) the CVE
    text names that are on in the saved config: the priority's exposure input reads whether those
    face the internet. [] when none is on: exposure is then the device's, the worst case."""
    feats = dev.get("features") or {}
    named = named_features(rec, pcfg)
    return named if any((feats.get(f) or {}).get("state") == ON for f in named) else []


def accepted_call(call, req, adv, parts, pcfg, named=(), links=None, rec=None):
    """The scan's call entry for a model call that passed the check, with its proof and where each
    field came from. named: exposure_features. links: the match's (links()), for an advisory link
    when the text came from the CVE record (CVE.org). rec: the cache record."""
    status = call["status"]
    vendor = pcfg.get("vendor") or "the vendor"
    quote = _squeeze(call.get("vendor_quote"))
    src = parts["vendor"] or {}
    cmd_src = {c["command"]: c.get("source") for c in adv.get("check_commands") or []}
    checks = [{"command": r["command"], "source": cmd_src.get(r["command"]), "file": r["file"],
               "matched": r["matched"], "lines": r["lines"], "truncated": r["truncated"],
               **({"unset": r["unset"], "unset_count": r["unset_count"]} if "unset" in r else {})}
              for r in parts["commands"]]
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
                         "checks": "the advisory's check commands (each with its own source), run on the saved snapshot "
                                   "files by the script",
                         "exposure": "the general features the CVE text names that are on in the saved config "
                                     "(settings/platforms.yaml keywords), else the device's own exposure"}}
    out = {"status": status, "named": list(named), "proof": proof,
           "links": {"cve": CVE_RECORD.format(req["cve"]),
                     "advisory": adv.get("url") or (links or {}).get("advisory")}}
    if status == UNCONFIRMED:
        out.update({**by_hand(adv, rec, pcfg), "reason": reason(OUTPUT_MISSING, req),
                    **lead(call.get("lead"), call.get("reasoning"), LEAD_UNSETTLED)})
    return out


def by_hand(adv, rec=None, pcfg=None):
    """What every unconfirmed call carries to settle it by hand: the vendor's condition, its
    workaround and its check commands. adv: None when the advisory text could not be fetched.
    Where the advisory gives no check command or no workaround, the general features its CVE text
    names give their generic check commands and off switches (settings/platforms.yaml), said so
    in by_hand_source."""
    adv, rec = adv or {}, rec or {}
    feats = general_features(pcfg)
    named = [feats[f] for f in named_features(rec, pcfg)] if rec else []
    checks = [c["command"] for c in adv.get("check_commands") or []]
    work = _squeeze((adv.get("workaround") or {}).get("text")) or rec.get("workarounds")
    generic = {}
    if not checks and named:
        checks = list(dict.fromkeys(c for f in named for c in f["check"]))
        generic["check_commands"] = "the general feature checks the CVE text names (settings/platforms.yaml)"
    if not work and any(f["off"] for f in named):
        work = " ".join(dict.fromkeys(f["off"] for f in named if f["off"]))
        generic["workaround"] = "the general feature off switches the CVE text names (settings/platforms.yaml)"
    return {"unknown": [],
            "conditions": (adv.get("condition") or {}).get("text") or rec.get("configurations")
            or "see the vulnerable products section of the advisory",
            "workaround": work or "see the workarounds section of the advisory",
            "check_commands": checks, **({"by_hand_source": generic} if generic else {})}


def _quoted(commands):
    """Commands as the reader types them, each in quotes."""
    return ", ".join(f"'{c}'" for c in commands)


def reason(code, req, detail=None, url=None):
    """Why a call is unconfirmed and what closes it: {code, text, closes}. One reason per call.
    output missing also has commands: the vendor's check commands the snapshot holds no output of.
    detail (the fetch error, the check's problems) can quote saved lines: its secrets are hidden."""
    detail = mask(detail) if detail else None
    checks = [r["command"] for r in req.get("evidence") or []]
    hand = (f"until then, check {req['device']} by hand with {_quoted(checks)}" if checks else
            f"until then, compare {req['device']} with the vulnerable products section of the vendor advisory")
    if code == NOT_JUDGED:
        return {"code": code, "text": "not judged by the model yet" + (f": {detail}" if detail else ""),
                "closes": "run the scan in an AI harness without --unattended: the model reads the vendor's "
                          f"condition with the evidence the script gathered and makes the call; {hand}"}
    if code == OUTPUT_MISSING:
        ran = {r["command"] for r in req.get("evidence") or [] if r["status"] == evidence.RAN}
        # "use A or B": with one of them saved, the other is not missing
        missing = [r["command"] for r in req.get("evidence") or []
                   if r["status"] == evidence.MISSING and not ran & set(r.get("instead") or [])]
        return {"code": code, "text": "the saved output lacks what the condition needs", "commands": missing,
                "closes": (f"add {_quoted(missing)} to the snapshot (network-snapshot, after the user approves "
                           "it) and run the scan again" if missing else
                           "get the output the model's reasoning names into the snapshot and run the scan again")
                + f"; {hand}"}
    if code == SOURCE_UNFETCHED:
        return {"code": code, "text": "the advisory source could not be fetched" + (f" ({detail})" if detail else ""),
                "closes": "run the scan again once the script can read the vendor's advisory text"
                          + (f" ({url})" if url else "") + f"; {hand}"}
    if code == NOT_LAB_TESTED:
        return {"code": code, "text": f"looks not affected on {detail or 'this platform'}, which is not lab-tested yet: "
                                      "the model's not-affected call is held, its proof is shown",
                "closes": "read the proof (the vendor's sentence and the saved lines, each checked word for word) and "
                          f"check it by hand; {hand}. The call stands once the platform is lab-tested. If it is "
                          f"wrong, report it: {REPORT_WRONG_CALL}"}
    return {"code": code, "text": "the proof could not be verified" + (f": {detail}" if detail else ""),
            "closes": "run the scan again in an AI harness: the model judges it again and copies each quote word "
                      f"for word from the advisory text and the saved files; {hand}"}


def lead(call, reasoning, basis):
    """The lead fields of an unconfirmed call: what the model's reasoning suggests (lead: affected
    or not affected, None when it suggests neither), the reasoning itself and what it rests on.
    Never counted as the call. {} when the model said nothing."""
    reasoning = mask(_squeeze(reasoning)) or None
    call = call if call in LEADS else None
    return {"lead": call, "lead_reasoning": reasoning, "lead_basis": basis} if call or reasoning else {}


def unconfirmed_call(req, rec, adv, links, why, lead_fields=None, pcfg=None):
    """The scan's call entry for a match on the run-time path with no accepted call: unconfirmed,
    with its one reason (why: reason()) and, when the model said something, its lead."""
    return {"status": UNCONFIRMED, "named": [], "links": links, **by_hand(adv, rec, pcfg), "reason": why,
            **(lead_fields or {}),
            "proof": {"version": req["version"]["text"], "version_match": req["version"]["match"],
                      "condition": f"unconfirmed: {why['text']}", "basis": UNSETTLED, "lines": []}}


def held_call(call, req, adv, parts, pcfg, dev, links=None, rec=None):
    """A not-affected call that passed the check on a platform that is not lab-tested (issue #60):
    unconfirmed, with its reason (not lab-tested, and how to report a wrong call), the lead 'looks
    not affected' and the call's own proof, checked word for word. Scored as if affected."""
    out = accepted_call(call, req, adv, parts, pcfg, (), links, rec)
    out["proof"] = {**out["proof"], "basis": BASIS_HELD}
    out.update({"status": UNCONFIRMED, **by_hand(adv, rec, pcfg),
                "reason": reason(NOT_LAB_TESTED, req, advisories.platform_label(pcfg, dev)),
                **lead(NOT_AFFECTED, call.get("reasoning"), LEAD_HELD), "model_call": {"state": HELD}})
    return out


class Session:
    """One run's model calls: the saved calls read once, each match on the run-time path decided
    (decide), and the matches still waiting for a call collected for to-judge.json (document)."""

    def __init__(self, repo, out_dir, refused=None):
        """refused: {device: the commands it refused in the last snapshot} (coverage.refused_commands)."""
        self.repo = Path(repo)
        self.refused = {n: {slug(c) for c in cmds} for n, cmds in (refused or {}).items()}
        self.to_judge_path, self.calls_path = paths(out_dir)
        self.saved, self.problems = load_calls(self.calls_path)
        # the calls earlier runs accepted (saved-calls.json), and this run's changes to them
        self.saved_path = self.calls_path.with_name(SAVED)
        self.kept, kept_problems = load_calls(self.saved_path, "the saved calls file")
        self.problems += kept_problems
        self.kept_unreadable = bool(kept_problems)      # then never overwritten: it may hold calls
        self.keep = {}
        self.advisories, self.requests, self.accepted, self.leads, self.held = {}, [], 0, 0, 0
        self._files = {}

    def _calls(self, key, evidence_id):
        """The calls for one match, the one that counts first: those made on this evidence (the
        model's newest, calls.json, then the saved one); with none, the model's or the saved call
        made on other evidence (it is then stale). [] when there is no call."""
        mine, kept = self.saved.get(key), self.kept.get(key)
        same = [c for c in (mine, kept) if c and c.get("evidence_id") == evidence_id]
        return same or [c for c in (mine or kept,) if c]

    def _remember(self, key, call, adv):
        """Save a call that passed the check, with the advisory revision it rests on."""
        self.keep[key] = {**call, "advisory": {k: adv.get(k) for k in ("id", "revision")}}

    def save(self):
        """Write saved-calls.json: the calls saved before, with this run's accepted calls added and
        the ones made on evidence that has since changed, or that failed the check, removed. A call
        for a device or CVE this run did not scan stays. Returns the path, or None when unchanged."""
        if not self.keep or self.kept_unreadable:
            return None
        calls = {**self.kept}
        for key, call in self.keep.items():
            if call is None:
                calls.pop(key, None)
            else:
                calls[key] = call
        self.saved_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.saved_path.with_name(SAVED + ".writing")
        tmp.write_text(json.dumps({"version": 1, "about": "written by the scan: every call that passed the quote "
                                   "check, reused while its evidence_id (the advisory revision and text, the "
                                   "version line, the check output) is unchanged. Do not edit.",
                                   "calls": sorted(calls.values(), key=lambda c: (c["cve"], c["device"]))},
                                  indent=1), encoding="utf-8")
        os.replace(tmp, self.saved_path)
        return self.saved_path

    def request(self, hit, dev, pcfg, url=None):
        """The evidence for one match: the advisory's check commands run on the device's saved
        files. Without the advisory text (url: where the vendor publishes it): no evidence, and
        the ID is of the CVE, that URL and the version line."""
        rec = hit["record"]
        adv = rec["advisory"] if has_text(rec) else {"id": None, "url": url}
        folder = self.repo / str(dev.get("site")) / str(dev["name"])
        config = pcfg.get("config") or {}
        # whose CLI the device speaks: an advisory can give the checks of several
        syntax = config.get("parser") if config.get("parser") in (evidence.IOS, evidence.ASA, evidence.FORTIOS) else None
        results = [{**evidence.run(c["command"], folder, config.get("file"), self._files, syntax,
                                   self.refused.get(dev["name"], ())),
                    **({"instead": c["instead"]} if c.get("instead") else {})}
                   for c in adv.get("check_commands") or []]
        ident = adv if adv["id"] else {"id": f"{rec['id']} {url}"}
        return {"cve": rec["id"], "device": dev["name"], "title": rec.get("title"), "advisory": adv["id"],
                "evidence_id": evidence_id(ident, dev.get("version_evidence"), results),
                "version": {"text": dev.get("version_evidence"), "matched_by": hit["matched_by"],
                            "match": f"{dev.get('version')} is listed as affected ({hit['matched_by']})"},
                "folder": str(folder), "evidence": results}, folder

    def decide(self, hit, dev, pcfg):
        """The call for one version match: the model's call when one was made on this evidence and
        passes the check; else unconfirmed, with the one reason why and what closes it,
        'model_call' saying where the model's call stands (waiting, stale, rejected, source not
        fetched, lead only) and, when the model said something, its lead. Returns {status, named,
        proof, links, model_call, and for an unconfirmed call: reason, conditions, workaround,
        check_commands}."""
        pcfg = advisories.for_device(pcfg, dev)
        rec = hit["record"]
        lk = links(rec, pcfg)
        if not has_text(rec):
            return self._unfetched(hit, dev, pcfg, lk)
        adv = rec["advisory"]
        req, folder = self.request(hit, dev, pcfg)
        self.advisories[adv["id"]] = adv
        key = (rec["id"].upper(), dev["name"])
        saved = next(iter(self._calls(key, req["evidence_id"])), None)
        if saved is None:
            state, problems = WAITING, []
        elif saved.get("evidence_id") != req["evidence_id"]:
            state, problems = STALE, ["the advisory or the saved output changed since this call was made "
                                      "(its evidence_id is not this entry's): judge it again"]
        else:
            problems, parts = check(saved, req, adv, folder, self._files)
            state = REJECTED if problems else ACCEPTED
        if state == ACCEPTED:
            self._remember(key, saved, adv)
        elif state == STALE or saved is self.kept.get(key):
            # no longer reused. A rejected new call of the model's is reported and asked to be
            # corrected, but never removes a saved call that still rests on this evidence.
            self.keep[key] = None
        if state == ACCEPTED and saved["status"] == NOT_AFFECTED and not advisories.lab_tested(pcfg):
            # Not lab-tested (issue #60): the call passed the check, but a wrong not affected hides
            # a real vulnerability. Held as unconfirmed at its worst-case priority, with its proof.
            self.held += 1
            return held_call(saved, req, adv, parts, pcfg, dev, lk, rec)
        if state == ACCEPTED:
            self.accepted += 1
            # an unconfirmed call is scored on the device's own exposure: the worst case
            named = [] if saved["status"] == UNCONFIRMED else exposure_features(rec, dev, pcfg)
            return {**accepted_call(saved, req, adv, parts, pcfg, named, lk, rec),
                    "model_call": {"state": ACCEPTED}}
        note = {"state": state, **({"problems": problems} if problems else {})}
        if state == REJECTED:
            # Never dropped, never counted (ADR 0004): what the model said is a lead with no
            # verified source. Its not affected never takes the CVE off the list.
            note.update(status=saved.get("status"), reasoning=_squeeze(saved.get("reasoning")) or None)
            why = reason(PROOF_UNVERIFIED, req, "; ".join(problems))
            said = lead(saved.get("lead") if saved.get("status") == UNCONFIRMED else saved.get("status"),
                        saved.get("reasoning"), LEAD_UNVERIFIED)
        else:
            why = reason(NOT_JUDGED, req, "the advisory or the saved output changed since the model's call"
                         if state == STALE else None)
            said = {}
        self.requests.append({**req, **note})
        return {**unconfirmed_call(req, rec, adv, lk, why, said, pcfg), "model_call": note}

    def _unfetched(self, hit, dev, pcfg, lk):
        """A match whose advisory text the script could not fetch: handed to the model's web fetch
        (a to-judge entry with 'fetch'). The script cannot check a quote from a page it never
        read, so the model's call is only ever a lead; with no call from the model either, the
        source is a coverage gap (reason.gap). lk: the match's links (links())."""
        rec = hit["record"]
        url = lk["advisory"]
        req, _ = self.request(hit, dev, pcfg, url)
        saved = self.saved.get((rec["id"].upper(), dev["name"]))
        problems = []
        if saved is not None:
            problems = [p for p, bad in (
                ("its evidence_id is not this entry's: read the advisory again",
                 saved.get("evidence_id") != req["evidence_id"]),
                (f"status is not one of: {', '.join(STATUSES)}", saved.get("status") not in STATUSES),
                ("it must say in reasoning what the advisory says and what the saved output shows",
                 not _squeeze(saved.get("reasoning"))),
                ("it must give the https page it read (source_url)",
                 not str(saved.get("source_url") or "").startswith("https://"))) if bad]
        unread = rec.get("advisory_unread") or CACHED_BEFORE_TEXT
        why = reason(SOURCE_UNFETCHED, req, unread, url)
        if saved is not None and not problems:
            self.leads += 1
            note = {"state": LEAD_ONLY, "status": saved["status"], "source_url": saved["source_url"]}
            said = lead(saved["status"], saved["reasoning"], LEAD_UNVERIFIED)
            why["gap"] = False
        else:
            note = {"state": UNFETCHED, **({"problems": problems} if problems else {})}
            said = {}
            why["gap"] = True       # neither the script nor the model read the source: a coverage gap
            self.requests.append({**req, **note, "fetch": {
                "url": url, "why": unread,
                "how": "Open url with your web fetch and read the advisory's vulnerable products text. Add a "
                       "call with cve, device, evidence_id, status, reasoning and source_url (the page you "
                       "read). The script cannot check it: it is shown as a lead on an unconfirmed call. If "
                       "you cannot open the page, add no call: the source is then a coverage gap."}})
        return {**unconfirmed_call(req, rec, None, lk, why, said, pcfg), "model_call": note}

    def summary(self):
        """What the report says about the run-time path: how many calls were accepted and how many
        matches wait, with the calls the check refused and why."""
        by = {s: sum(1 for r in self.requests if r["state"] == s) for s in (WAITING, STALE, REJECTED)}
        by["unfetched"] = sum(1 for r in self.requests if r["state"] == UNFETCHED)
        return {"accepted": self.accepted, "held": self.held, **by, "leads_only": self.leads,
                "to_judge": len(self.requests),
                "rejected_calls": [{k: r.get(k) for k in ("cve", "device", "status", "problems")}
                                   for r in self.requests if r["state"] == REJECTED],
                "to_judge_file": str(self.to_judge_path), "calls_file": str(self.calls_path),
                "saved_calls_file": str(self.saved_path), "problems": self.problems}

    def document(self):
        """to-judge.json: the advisories (each once) and one entry per match waiting for a call."""
        used = {r["advisory"] for r in self.requests if r["advisory"]}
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
