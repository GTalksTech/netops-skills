# ============================================================
# Script:       fixoptions.py
# Purpose:      Fix options per finding and the upgrade-path note per device (issue #63, spec #16
#               stories 32 and 34). Each CVE finding lists the vendor's workaround (when one
#               exists) beside the fixed release, each with one line on its security trade-off,
#               written by the model running the skill from the advisory and cited: the quote is
#               checked word for word against the advisory text, like the model's calls
#               (modelcalls.quote_source). When the advisory gives no workaround, or the vendor
#               says there is none, the finding says plainly that patching is the only fix.
#               For each device's upgrade target the model reads the vendor's upgrade-path page
#               (upgrade_path.vendor_page in settings/platforms.yaml) and notes whether a step
#               upgrade or hotfix is needed, with its source; otherwise the note says to check
#               the vendor's upgrade guide. No upgrade procedure, and no upgrade table ships.
# Files:        <out>/calls/trade-offs.json     written by the model: one entry per CVE
#               <out>/calls/upgrade-paths.json  written by the model: one entry per platform,
#                                               running release and target
#               <out>/calls/saved-trade-offs.json, saved-upgrade-paths.json  written by the script:
#                                               the entries that passed the check, reused by later
#                                               runs (a scheduled one too) like the calls (issue #65)
# Author:       G Talks Tech
# Notes:        Read-only. Same pattern as support.py (#62) for the vendor page the script cannot
#               parse: the model reads it and records the page, its words and the day it read
#               them; a read older than MODEL_MAX_AGE_DAYS is asked again. A trade-off entry is
#               keyed by the advisory text it was written from (text_id): a changed advisory
#               asks again. references/judging-calls.md says how the model writes both files.
# ============================================================
import datetime as dt
import hashlib
import json
import os
from pathlib import Path

import modelcalls

TRADE_OFFS_FILE = "trade-offs.json"
PATHS_FILE = "upgrade-paths.json"
SAVED_TRADE_OFFS, SAVED_PATHS = "saved-trade-offs.json", "saved-upgrade-paths.json"   # written by the script
MODEL_MAX_AGE_DAYS = 180
KINDS = ("workaround", "mitigation")
PATHS = ("direct", "step", "hotfix", "not stated")
WAITING, STALE, REJECTED, ACCEPTED = modelcalls.WAITING, modelcalls.STALE, modelcalls.REJECTED, modelcalls.ACCEPTED
NO_TEXT = "source not fetched"
TRADE_OFFS_HOW = ("For each entry of to_write: read its advisory's workaround and condition text (advisories, by the "
                  "entry's advisory id) and add one entry to trade_offs_file, as references/judging-calls.md says "
                  "(Fix options): whether the workaround text gives a workaround, and one line on the security "
                  "trade-off of the workaround and of the fixed release, each with the vendor's sentence it rests "
                  "on, copied whole. Then run the same command again with --judged added.")
PATHS_HOW = ("For each entry of to_read: open vendor_page with your web fetch and find whether moving from 'from' "
             "to 'to' needs a step upgrade (intermediate releases) or a hotfix first. Add one entry to "
             "paths_file, as references/judging-calls.md says (Upgrade path). If the page does not say, add it "
             "with path 'not stated'; if you cannot open the page, add nothing: the report then says to check "
             "the vendor's upgrade guide. Never write an upgrade procedure. Then run the same command again "
             "with --judged added.")


def _squeeze(text):
    return " ".join(str(text or "").split())


def _date(v):
    try:
        return dt.date.fromisoformat(str(v)[:10])
    except (TypeError, ValueError):
        return None


def text_id(adv):
    """A short ID of the advisory text a trade-off is written from: its ID, revision, condition
    and workaround text. A trade-off written from other text carries another ID and is not used."""
    body = [adv.get("id"), adv.get("revision"), (adv.get("condition") or {}).get("text"),
            (adv.get("workaround") or {}).get("text")]
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _load_list(path, key, what):
    """(items, problems) from a JSON list (or {key: [...]}) the model wrote. No file: no items."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], []
    except (OSError, ValueError) as e:
        return [], [f"the model's {what} file {path} could not be read ({type(e).__name__}): none of it was used"]
    items = raw.get(key) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return [], [f"the model's {what} file {path} is not a list: none of it was used"]
    return items, []


def _save_list(path, key, items, what):
    """Write a file of saved entries (written by the script, never by the model)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".writing")
    tmp.write_text(json.dumps({"version": 1, "about": f"written by the scan: the model's {what} that passed the "
                               "check, reused by later runs while what they rest on is unchanged. Do not edit.",
                               key: items}, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _by_cve(items, path, problems):
    out = {}
    for e in items:
        if isinstance(e, dict) and isinstance(e.get("cve"), str):
            out[e["cve"].upper()] = e
        else:
            problems.append(f"an entry in the trade-offs file {path} names no cve: skipped")
    return out


# ---------- trade-offs (one entry per CVE) ----------
def _cited(part, adv, field=None):
    """(the quote's source, problems) for one {trade_off, quote}: the quote must be whole sentences
    of the advisory text (field: only that one, condition or workaround)."""
    quote = _squeeze((part or {}).get("quote"))
    src = modelcalls.quote_source(quote, adv) if quote else None
    if src and field and src["field"] != field:
        src = None
    if src:
        return {"text": quote, **src}, []
    where = f"the advisory's {field} text" if field else "the advisory's condition or workaround text"
    return None, [f"the quote is not in {where} word for word as whole sentences (or is under "
                  f"{modelcalls.MIN_QUOTE_WORDS} words): \"{quote[:200]}\""]


def _line(part, what):
    line = str((part or {}).get("trade_off") or "")
    if not line.strip():
        return None, [f"{what}.trade_off must be one line on its security trade-off"]
    if "\n" in line.strip():
        return None, [f"{what}.trade_off must be one line"]
    return _squeeze(line), []


def check_trade_off(entry, adv):
    """Check one trade-off entry against the advisory. Returns (problems, parts): parts holds the
    accepted workaround {exists, kind, trade_off, quote} (None when the advisory has no workaround
    text) and fixed_release {trade_off, quote}."""
    problems, parts = [], {"workaround": None, "fixed_release": None}
    fr = entry.get("fixed_release")
    if not isinstance(fr, dict):
        problems.append("fixed_release must be {trade_off, quote}")
    else:
        line, bad = _line(fr, "fixed_release")
        quote, bad2 = _cited(fr, adv)
        problems += bad + [f"fixed_release: {p}" for p in bad2]
        parts["fixed_release"] = {"trade_off": line, "quote": quote}
    has_text = bool(((adv.get("workaround") or {}).get("text") or "").strip())
    w = entry.get("workaround")
    if not has_text:
        if isinstance(w, dict) and w.get("exists") is True:
            problems.append("workaround.exists is true, but the advisory has no workaround text to rest it on")
        return problems, parts
    if not isinstance(w, dict) or not isinstance(w.get("exists"), bool):
        problems.append("workaround must say exists: true or false (the advisory has workaround text)")
        return problems, parts
    if w["exists"]:
        kind = w.get("kind") or "workaround"
        if kind not in KINDS:
            problems.append(f"workaround.kind must be one of: {', '.join(KINDS)}")
        line, bad = _line(w, "workaround")
        quote, bad2 = _cited(w, adv, "workaround")     # a workaround rests on the vendor's workaround text
        problems += bad + [f"workaround: {p}" for p in bad2]
        parts["workaround"] = {"exists": True, "kind": kind, "trade_off": line, "quote": quote}
    else:
        # the vendor's own words that there is none: from its workaround text
        quote, bad = _cited(w, adv, "workaround")
        problems += [f"workaround: {p}" for p in bad]
        parts["workaround"] = {"exists": False, "kind": None, "trade_off": None, "quote": quote}
    return problems, parts


class TradeOffs:
    """One run's fix options: the model's trade-off entries read once, each CVE's options built
    (options) and the CVEs still waiting for an entry collected for to-judge.json (document)."""

    def __init__(self, out_dir):
        """out_dir: the scan's --out (None: nothing saved, every trade-off waits)."""
        self.path = Path(out_dir).expanduser() / modelcalls.FOLDER / TRADE_OFFS_FILE if out_dir else None
        items, self.problems = _load_list(self.path, "trade_offs", "trade-offs") if self.path else ([], [])
        self.saved = _by_cve(items, self.path, self.problems)
        # the entries earlier runs accepted (issue #65), and this run's changes to them
        self.kept_path = self.path.with_name(SAVED_TRADE_OFFS) if self.path else None
        kept, kept_problems = _load_list(self.kept_path, "trade_offs", "saved trade-offs") if self.path else ([], [])
        self.kept = _by_cve(kept, self.kept_path, kept_problems)
        self.kept_unreadable, self.keep = bool(kept_problems), {}
        self.problems += kept_problems
        self.asks, self.advisories, self.accepted, self._done = {}, {}, 0, {}

    def save(self):
        """Write saved-trade-offs.json: the accepted entries, over the earlier ones; stale ones and
        a saved entry that fails the check are removed. Never over a saved file that could not be read."""
        if not self.keep or self.kept_unreadable:
            return None
        kept = {**self.kept}
        for cve, e in self.keep.items():
            if e is None:
                kept.pop(cve, None)
            else:
                kept[cve] = e
        _save_list(self.kept_path, "trade_offs", [kept[c] for c in sorted(kept)], "trade-offs")
        return self.kept_path

    def judge(self, cve, rec):
        """(state, problems, parts, adv) for one CVE, decided once per run."""
        if cve in self._done:
            return self._done[cve]
        adv = (rec or {}).get("advisory") if modelcalls.has_text(rec) else None
        if adv is None:
            got = (NO_TEXT, [], None, None)
        else:
            tid = text_id(adv)
            mine, kept = self.saved.get(cve.upper()), self.kept.get(cve.upper())
            # the model's newest entry on this advisory text, else the saved one, else either (stale)
            e = next((x for x in (mine, kept) if x and x.get("text_id") == tid), mine or kept)
            if e is None:
                state, problems, parts = WAITING, [], None
            elif e.get("text_id") != tid:
                state, problems, parts = STALE, ["the advisory changed since this entry was written (its text_id is "
                                                 "not this entry's): write it again"], None
            else:
                problems, parts = check_trade_off(e, adv)
                state = REJECTED if problems else ACCEPTED
            if state == ACCEPTED:
                self.keep[cve.upper()] = e
            elif state == STALE or (e is not None and e is kept):
                self.keep[cve.upper()] = None
            if state == ACCEPTED:
                self.accepted += 1
            elif self.path:
                self.advisories[adv["id"]] = adv
                self.asks[cve] = {"cve": cve, "advisory": adv["id"], "text_id": tid,
                                  "has_workaround_text": bool(((adv.get("workaround") or {}).get("text") or "").strip()),
                                  "state": state, **({"problems": problems} if problems else {})}
            got = (state, problems, parts if state == ACCEPTED else None, adv)
        self._done[cve] = got
        return got

    def options(self, finding, rec):
        """The fix options of one CVE finding: the workaround and the fixed release side by side,
        each with its trade-off when the model's entry passed the check, and the plain statement
        when patching is the only fix."""
        cve = finding["id"]
        state, problems, parts, adv = self.judge(cve, rec)
        link = (finding.get("links") or {}).get("advisory")
        releases = {x["device"]: x.get("fixed_releases") or [] for x in finding.get("devices") or []}
        fixed = {"releases": releases, "available": any(releases.values()),
                 "source": "the advisory's fixed-release data for each device's version (each device's matched_by)",
                 "advisory": link, "trade_off": None}
        wtext = ((adv or {}).get("workaround") or {})
        work = {"exists": None, "kind": None, "text": wtext.get("text") or None, "source": wtext.get("source"),
                "url": wtext.get("url") or link, "trade_off": None}
        if parts:
            fr = parts["fixed_release"]
            fixed["trade_off"] = {"line": fr["trade_off"], "quote": fr["quote"]}
            w = parts["workaround"]
            if w:
                work.update(exists=w["exists"], kind=w["kind"])
                if w["exists"]:
                    work["trade_off"] = {"line": w["trade_off"], "quote": w["quote"]}
                else:
                    work["vendor_says_none"] = w["quote"]
        if adv is not None and not work["text"]:
            work["exists"] = False          # the advisory text the scan read gives no workaround
        patch_only = work["exists"] is False
        out = {"workaround": work, "fixed_release": fixed, "patch_only": patch_only if work["exists"] is not None
               else None, "statement": _statement(work, fixed, adv, link),
               "model_call": {"state": state, **({"problems": problems} if problems else {})}}
        if state != ACCEPTED:
            out["model_call"]["note"] = ("the advisory text could not be read: no trade-off can be cited"
                                         if state == NO_TEXT else
                                         "the trade-offs are not written yet: they wait for the model")
        return out

    def summary(self):
        by = {s: sum(1 for a in self.asks.values() if a["state"] == s) for s in (WAITING, STALE, REJECTED)}
        return {"trade_offs_accepted": self.accepted, "trade_offs_to_write": len(self.asks),
                "trade_offs_rejected": [{"cve": a["cve"], "problems": a["problems"]}
                                        for a in self.asks.values() if a["state"] == REJECTED],
                "trade_offs_waiting": by[WAITING] + by[STALE],
                "trade_offs_file": str(self.path) if self.path else None}

    def document(self):
        if not self.asks:
            return None
        return {"how": TRADE_OFFS_HOW, "trade_offs_file": str(self.path), "to_write": list(self.asks.values())}


def _statement(work, fixed, adv, link):
    """One plain line: which fix options the finding has."""
    fix = "a fixed release" if fixed["available"] else "no fixed release in the advisory data"
    if adv is None:
        return (f"The advisory text could not be read: see its fixed releases and workarounds"
                + (f" at {link}" if link else "") + ".")
    if work["exists"] is True:
        what = "mitigation" if work["kind"] == "mitigation" else "workaround"
        return f"Two options: the vendor's {what} or {fix}; see the trade-off of each."
    if work["exists"] is False:
        if work.get("vendor_says_none"):
            q = work["vendor_says_none"]
            head = f"Patching is the only fix: {q['source'] or 'the advisory'} says \"{q['text']}\""
        else:
            head = (f"Patching is the only fix: the advisory text the scan read "
                    f"({(adv.get('condition') or {}).get('source') or adv.get('id')}) gives no workaround")
        return head + ("." if fixed["available"] else f"; {fix}: check the vendor advisory.")
    return (f"The advisory has workaround text; whether it is a workaround waits for the model's read. Options: "
            f"that text or {fix}.")


def attach(findings, records, trade_offs):
    """Add fix_options to every CVE finding (findings: lists of findings, each changed in place).
    records: the advisory cache's records by CVE."""
    for lst in findings:
        for f in lst:
            if f.get("type") == "cve":
                f["fix_options"] = trade_offs.options(f, (records or {}).get(f["id"]))


# ---------- the upgrade-path note (one per platform, running release and target) ----------
def page(pcfg):
    """The vendor's upgrade-path page for a platform (after by_os), or None."""
    return ((pcfg or {}).get("upgrade_path") or {}).get("vendor_page")


def path_problems(e, today):
    """Why one of the model's upgrade-path entries cannot be used (none: it can)."""
    if not isinstance(e, dict):
        return ["it is not an object"]
    bad = []
    if not e.get("platform") or not e.get("from") or not e.get("to"):
        bad.append("it needs platform, from and to, copied from the to_read entry")
    if e.get("path") not in PATHS:
        bad.append(f"path must be one of: {', '.join(PATHS)}")
    if e.get("path") == "step" and not (isinstance(e.get("via"), list) and e["via"]
                                         and all(isinstance(v, str) and v.strip() for v in e["via"])):
        bad.append("a step upgrade lists the releases in between, in order (via)")
    if e.get("path") in ("step", "hotfix") and not _squeeze(e.get("note")):
        bad.append("note must say in one line what the page says is needed")
    if e.get("path") != "not stated" and not _squeeze(e.get("quote")):
        bad.append("quote must hold the page's words the path rests on")
    if not str(e.get("source_url") or "").startswith("https://"):
        bad.append("source_url must be the https page you read")
    read = _date(e.get("read"))
    if read is None or read > today:
        bad.append("read must be the day you read the page, YYYY-MM-DD")
    return bad


class UpgradePaths:
    """One run's upgrade-path notes: the model's reads of the vendor's upgrade-path pages, the
    pages still to read (document) and, without a read, the plain notice to check the vendor's
    upgrade guide."""

    def __init__(self, out_dir, today):
        self.today = today
        self.path = Path(out_dir).expanduser() / modelcalls.FOLDER / PATHS_FILE if out_dir else None
        self.problems = []
        self.saved = {}
        if self.path:
            # the reads earlier runs saved (issue #65), with the model's file over them
            kept_path = self.path.with_name(SAVED_PATHS)
            kept_items, kept_problems = _load_list(kept_path, "paths", "saved upgrade-paths")
            items, self.problems = _load_list(self.path, "paths", "upgrade-paths")
            kept = self._valid(kept_items, today)
            self.saved = {**kept, **self._valid(items, today)}
            self.problems = kept_problems + self.problems
            if not kept_problems and self.saved != kept:
                _save_list(kept_path, "paths", list(self.saved.values()), "upgrade-path reads")
        self.asks = {}

    def _valid(self, items, today):
        """{(platform, from, to): entry} of the usable reads, each one not usable said in problems."""
        out = {}
        for e in items:
            bad = path_problems(e, today)
            if bad:
                who = f"{e.get('platform')} {e.get('from')} to {e.get('to')}" if isinstance(e, dict) else "an entry"
                self.problems.append(f"upgrade path for {who} not used: {'; '.join(bad)}")
                continue
            if (today - _date(e["read"])).days > MODEL_MAX_AGE_DAYS:
                continue
            out[(str(e["platform"]), str(e["from"]).strip(), str(e["to"]).strip())] = e
        return out

    def note(self, pcfg, label, device, version, target):
        """The upgrade-path note for one device's move to its target, or None with no target."""
        if not target:
            return None
        vendor = (pcfg or {}).get("vendor") or label
        url = page(pcfg)
        key = (label, str(version).strip(), str(target).strip())
        e = self.saved.get(key)
        if e is not None and e["path"] != "not stated":
            via = [str(v) for v in e.get("via") or []]
            what = {"direct": f"direct upgrade from {version} to {target}: the page names no release in between",
                    "step": f"step upgrade: {' -> '.join([str(version)] + via + [str(target)])}",
                    "hotfix": f"a hotfix is needed for the move from {version} to {target}"}[e["path"]]
            note = _squeeze(e.get("note"))
            line = (f"Upgrade path: {what}" + (f" ({note})" if note else "")
                    + f"; {vendor}'s upgrade-path page, read by the model on {str(e['read'])[:10]}")
            return {"path": e["path"], "via": via, "note": note or None, "line": line, "source": e["source_url"],
                    "quote": _squeeze(e.get("quote")), "read": str(e["read"])[:10],
                    "via_model": "the vendor's page, read by the model"}
        if e is None and url and self.path:
            a = self.asks.setdefault(key, {"platform": label, "from": str(version).strip(),
                                           "to": str(target).strip(), "vendor_page": url, "devices": []})
            a["devices"].append(device)
        why = (f"the page ({e['source_url']}) does not say, read by the model on {str(e['read'])[:10]}" if e else
               f"its upgrade-path page ({url}) has not been read for this move" if url else
               f"no upgrade-path page is set for {label}")
        return {"path": None, "via": [], "note": None, "source": (e or {}).get("source_url") or url,
                "line": f"Upgrade path: check {vendor}'s upgrade guide for a step upgrade or hotfix before moving "
                        f"{version} to {target}" + (f" ({url})" if url else "") + f": {why}",
                "why": why}

    def summary(self):
        return {"upgrade_paths_to_read": len(self.asks), "upgrade_paths_file": str(self.path) if self.path else None}

    def document(self):
        if not self.asks:
            return None
        return {"how": PATHS_HOW, "paths_file": str(self.path), "to_read": list(self.asks.values())}
