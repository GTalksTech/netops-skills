# ============================================================
# Script:       findings.py
# Purpose:      Check the findings file the model wrote (format: references/findings-file.md) and
#               give each finding its status. Nothing is taken on trust: every device and use needs
#               an answer, every quoted line must be in the saved output, every vendor quote must be
#               on the page it names, and the status is worked out here, never read from the file.
# Usage:        result = findings.check(doc, devices, uses, platforms, other_devices, pages, vpns)
#               result["rejected"]    # [{device, use, reason}]: any entry means no report
# Author:       G Talks Tech
# Notes:        A finding is checked in two halves, which vpnjudge.py reuses for each end of a VPN: the
#               saved output that proves the use (_evidence) and the support answer (_support). Both
#               take a device and a part of the file, and return their result and add problems.
#               A page that can't be opened never rejects anything, unless the vendor's own site says that the
#               address does not exist (HTTP 404 or 410) and no copy of the page is saved. A quote found on a
#               saved copy counts, with who saved it and when. Otherwise the model's answer stands with its
#               quote and link, and the report says that the script could not open that page (nextstep.unopened).
#               It was unconfirmed at first: that hid the answer from the engineer behind "open this link".
# ============================================================
import datetime as dt
import functools
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import releases
from devicefacts.mask import mask
from pagetext import address, is_front_page, plain
from snapshotfiles import is_current, slug  # noqa: F401  (vpnjudge uses it from here)
from vendorpages import MIN_QUOTE_WORDS, is_gone, on_vendor_site
from vpnproof import hide_keys

CONFIRMED, CONFIGURED, SUPPORTED, NOT_SUPPORTED, UNCONFIRMED, NO_CHANGE = STATUSES = (
    "Confirmed in use", "Configured, not confirmed", "Supported, not configured", "Not supported here",
    "Unconfirmed", "No change needed")
FOUND, NOT_IN_USE, NOT_SETTLED = ANSWERS = ("found", "not in use", "unconfirmed")
IN_USE, SET, NOT_SET, NOT_NEEDED = POST_QUANTUM = ("in use", "configured", "not configured", "not needed")
NOTHING = "nothing found"
RUNNING = ("yes", "no", NOTHING)
PARTS = {"running": "whether the running release supports it", "first_release": "the first release that adds it",
         "planned": "what the vendor has planned"}
MAX_HOW = 400                           # characters: a page to read, not a change plan
NO_OUTPUT = "(no output)"               # what network-snapshot saves when a device printed nothing
FIX_PAIR = "Correct this device's model or release first (see Check the inventory), then run again."
MODEL_CHECK = "model and release"       # what a rejection names when it is about the pair, not a use


def _text(v):
    return " ".join(v.split()) if isinstance(v, str) else ""


def _short(v, prose=True):
    s = hide_keys(mask(_text(v) or repr(v), prose=prose))
    return s if len(s) <= 160 else s[:157] + "..."


def _clean(v):
    """The model's own words for the report, with anything that looks like a secret hidden."""
    return hide_keys(mask(_text(v), prose=True))


def _dicts(v):
    """The value as a list of mappings; anything else in it comes back as an empty mapping."""
    return [x if isinstance(x, dict) else {} for x in v] if isinstance(v, list) else []


def _entries(v):
    """[(the entry's name in a rejection, entry)] of a list in the findings file. An entry with a devices list is
    one answer for each of them, checked on each one's own saved files."""
    out = []
    for x in _dicts(v):
        many = x.get("devices")
        many = [n for n in many if isinstance(n, str)] if isinstance(many, list) and "device" not in x else []
        out += [(n, {**x, "device": n}) for n in many] or [(x.get("device") if isinstance(x.get("device"), str) else None, x)]
    return out


# ---------- saved output ----------
def _saved_lines(device, name):
    """The lines of one saved file of a device, or None. Only a plain file name in its folder, or the
    name of its live output (vpnproof.live_files) while that is usable."""
    if not isinstance(name, str) or not name or Path(name).name != name or "\\" in name or name in (".", ".."):
        return None
    live = device["live_files"].get(name)
    if live and live["why_not"]:
        return None
    path = Path(live["path"]) if live else Path(device["folder"]) / name
    there = path.is_file() if live else is_current(path)
    return path.read_text(encoding="utf-8-sig" if live else "utf-8", errors="replace").splitlines() if there else None


def _evidence(device, items, problems):
    """The quoted lines that are in the device's saved output, with their line numbers. A line must
    be quoted whole, so a quote can't drop the 'no ' it starts with. A line that is there more than
    once is the one after the line quoted before it, so a quoted "edit" line picks the entry."""
    out, last = [], {}
    for e in _dicts(items):
        want, lines = _text(e.get("text")), _saved_lines(device, e.get("file"))
        if lines is None:
            live = device["live_files"].get(e.get("file")) if isinstance(e.get("file"), str) else None
            problems.append(f"{e['file']} can't be used: {live['why_not']}" if live else
                            f"no saved file named {_short(e.get('file'))} for this device")
            continue
        found = [n for n, ln in enumerate(lines, 1) if want and want in (_text(ln), _text(mask(ln)))]
        at = next((n for n in found if n > last.get(e["file"], 0)), found[0] if found else None)
        if at is None:
            problems.append(f"this config quote is not a whole line of the saved {e['file']}: "
                            f"\"{_short(want, prose=False)}\"")
        else:
            last[e["file"]] = at
            row, live = lines[at - 1].strip(), device["live_files"].get(e["file"])
            out.append({"file": e["file"], "line": at, "text": mask(row, prose="config" not in e["file"])})
            if live:
                out[-1].update(text=hide_keys(out[-1]["text"]), taken=live["taken"], supplied_by_engineer=live["supplied"])
    return out


def _cut_short(device, look_in, platform):
    """The saved files that don't end the way the platform ends that output (ends_with): the rest may
    be missing, so a missing line there never means off."""
    out = []
    for x in look_in:
        rx = next((v for k, v in (platform.get("ends_with") or {}).items() if x["command"].startswith(k)), None)
        lines = [ln for ln in _saved_lines(device, x["file"]) or [] if ln.strip()] if rx else []
        if lines and _text(lines[0]) != NO_OUTPUT and not re.search(rx, lines[-1]):
            out.append(x["file"])
    return out


def _absent(device, items, files, hiding, cut, problems):
    """The searched-for words that are not in the saved files this use rests on. hiding: the files
    that leave out settings at their default, where a missing line proves nothing. cut: the files that
    may be cut short, where it proves nothing either."""
    out = []
    for e in _dicts(items):
        want, name = _text(e.get("text")), e.get("file")
        lines = _saved_lines(device, name) if name in files else None
        if name in hiding:
            problems.append(f"{name} leaves out every setting at its default, so a missing line there never means off"
                            + (f" (search one of: {', '.join(files)})" if files else ": answer unconfirmed"))
        elif name not in files:
            problems.append(f"{_short(name)} can't show that this use is off (use one of: {', '.join(files)})")
        elif not lines or not any(ln.strip() for ln in lines) or (hiding and _text(lines[0]) == NO_OUTPUT):
            problems.append(f"{name} is not saved for this device, so it can't show that this use is off")
        elif name in cut:
            problems.append(f"the saved {name} does not end the way it should, so it may be cut short and a missing line "
                            "there never means off: answer unconfirmed, or take a new snapshot")
        elif len(want) < 3:
            problems.append("absent needs the words you searched for in text")
        elif any(want.lower() in _text(ln).lower() for ln in lines):
            problems.append(f"\"{_short(want)}\" is in the saved {name}, so it is not absent")
        else:
            out.append({"file": name, "text": want})
    return out


def _entries_of(device, command):
    """The names of the entries of a saved FortiOS table, or None when the table is not saved whole."""
    lines = [ln.strip() for ln in _saved_lines(device, slug(command)) or [] if ln.strip()]
    if not lines or not lines[0].startswith("config ") or lines[-1] != "end":
        return None
    return [ln[5:].strip().strip('"') for ln in lines if ln.startswith("edit ")]


def _still_there(device, cfg, problems):
    """Add why "not in use" can't hold where the use has entries that may be at work (entries in the platform file)."""
    tables = cfg.get("entries")
    names = _entries_of(device, tables["of"]) if tables else None
    if names and _entries_of(device, tables["work_through"]) != []:
        problems.append(f"{slug(tables['of'])} has {_short(', '.join(names))}, and nothing saved shows that it is unused "
                        f"({slug(tables['work_through'])} would have to be saved with no entry): judge each one, or answer "
                        "unconfirmed")


def shown_on(device, cfg, problems, what="this use", look=True):
    """Add why "not in use" can't hold for a use whose platform file says which lines turn it on (proves_on): one of those
    files is not saved, or it holds such a line. look False: only whether they are saved. A command with no lines ([]) is
    only checked for that too."""
    for command, wanted in (cfg.get("proves_on") or {}).items():
        name = slug(command)
        lines = _saved_lines(device, name)
        if not lines or not any(ln.strip() for ln in lines) or _text(lines[0]) == NO_OUTPUT:
            problems.append(f"{name} is not saved for this device, so it can't show that this use is off: {what} can also be "
                            "set up there. Answer unconfirmed")
        elif look and wanted:
            hits = [next((ln for ln in lines if re.search(rx, ln)), None) for rx in wanted]
            if all(hits):
                problems.append(f"{name} turns {what} on: \"{_short(hits[-1], prose=False)}\"")


def _controllers(device, use, items, files, problems):
    """(items, files) to search for a use that is answered "not in use", on a device that takes its config from controllers:
    its saved config may not hold every line, so the words are searched for in the rest of it too."""
    mode = device["controller_mode"]
    if mode and use in mode["turns_on"]:
        problems.append(f"this device is in controller mode (\"{mode['sign']}\"), which rests on these connections: answer "
                        f"\"{FOUND}\" with the line that shows it, or unconfirmed, settled by {mode['command']}")
    elif mode and use in mode["hides"]:
        if not mode["saved"]:
            problems.append(f"this device is in controller mode (\"{mode['sign']}\"), so its saved running config may not hold "
                            f"every line and a missing one never means off: answer unconfirmed, settled by {mode['command']}")
        else:
            files = files + [mode["file"]]
            words = list(dict.fromkeys(_text(e.get("text")) for e in _dicts(items)))
            if not words:
                problems.append(f"this device is in controller mode: search {' and '.join(files)} for the words of this use (absent)")
            return [{"file": n, "text": w} for w in words for n in files], files
    return items, files


def _by_script(device, use, out, problems):
    """An answer has to agree with what the script read by itself (by_script): on, off or unknown, with the lines."""
    got = device["by_script"].get(use)
    if not got or out["answer"] == NOT_SETTLED:
        return
    if out["answer"] == NOT_IN_USE and got["state"] != "off":
        x = got["lines"][0] if got["lines"] else None
        problems.append(f"{got['why']}: " + (f"{x['file']} line {x['line']}: \"{x['text']}\"" if x else "answer unconfirmed"))
    elif out["answer"] == FOUND and got["state"] != "on":
        problems.append(f"{got['why']}: answer " + (f"\"{NOT_IN_USE}\"" if got["state"] == "off" else "unconfirmed"))
    elif out["answer"] == FOUND:
        shown, x = {(x["file"], x["text"]) for x in got["lines"]}, got["lines"][0]
        if not shown & {(e["file"], e["text"]) for e in out["evidence"]}:
            problems.append(f"quote the line that shows it: {x['file']}: \"{x['text']}\"")


def _entry(device, e):
    """The lines of the FortiOS table entry (edit ... next), or section, that a quoted line sits in."""
    lines = _saved_lines(device, e["file"])
    start = end = e["line"] - 1
    while start > 0 and not re.match(r"    edit |config ", lines[start]):
        start -= 1
    while end < len(lines) - 1 and not re.match(r"(    next|end)\s*$", lines[end]):
        end += 1
    return [_text(ln) for ln in lines[start:end + 1]]


def _post_quantum(device, pq, evidence, cfg, platform, look_in, hiding, problems):
    """Check a post_quantum answer against what the platform file says about its lines: which name a
    standardized group (pq_lines), which name an older method that doesn't count (older_methods), and
    which saved files leave out defaults or show them (hides_defaults, defaults_in)."""
    lines = [e["text"] for e in evidence]
    counts = cfg.get("pq_lines")
    if pq in (IN_USE, SET) and "pq_lines" in cfg and not any(counts and re.search(counts, ln, re.I) for ln in lines):
        old = [name for name, rx in (platform.get("older_methods") or {}).items()
               if any(re.search(rx, ln, re.I) for ln in lines)]
        problems.append(f"only standardized ML-KEM groups count, and the quoted lines name only {', '.join(old)}: answer "
                        f"\"{NOT_SET}\"" if old else
                        f"\"{pq}\" needs a quoted line that names a standardized ML-KEM group" +
                        ("" if counts else ", and no saved output names one for this use: answer unconfirmed"))
    if pq != NOT_SET:
        return
    decides, defaults_in = cfg.get("decides"), cfg.get("defaults_in", cfg["commands"])
    full = [x["file"] for x in look_in if x["file"] not in hiding and x["command"] in defaults_in]
    if hiding and full and evidence and not any(
            e["file"] in full or (decides and re.search(decides, e["text"], re.I)) for e in evidence):
        problems.append(f"{', '.join(hiding)} leaves out every setting at its default, so it can't show that "
                        f"post-quantum is \"{NOT_SET}\": quote the setting from {' or '.join(full)}, or answer unconfirmed")
    places = [(e["file"], _entry(device, e)) for e in evidence] if counts else []
    if counts and cfg.get("one_per_device"):
        places = [(x["file"], map(_text, _saved_lines(device, x["file"]) or [])) for x in look_in]
    for name, entry in places:
        for ln in entry:
            if re.search(counts, ln, re.I) and ln not in map(_text, lines):
                problems.append(f"{name} sets a standardized ML-KEM group for this, and the answer leaves it out: "
                                f"\"{_short(ln, prose=False)}\""
                                + ("" if cfg.get("one_per_device") else ". If you mean another entry, quote its edit "
                                   "line first"))
                return


# ---------- vendor pages ----------
OLD_DAYS = 90       # a judgment call: vendors add releases and plans several times a year


ANY_USE = re.compile(r"\b(post ?quantum|quantum|pqc|\w*ml ?kem\w*)\b")      # in a sentence that names no use


@functools.lru_cache(maxsize=4096)
def _flat(text):
    """Text as words are looked for in it: small letters and digits, one space between."""
    return " ".join(re.sub(r"[^a-z0-9]+", " ", plain(text).lower()).split())


def _named(text, uses):
    """The uses that the text names, by their words in settings/uses.yaml. A number or a plural may follow a word."""
    text = _flat(text)
    return {u for u, v in uses.items() if re.search(rf"\b(?:{'|'.join(map(_flat, v['words']))})(?:v?\d+)?s?\b", text)}


def names_use(use, uses, quote, title, url):
    """Whether a vendor quote is about the use it is given for: the sentence, the page's title or its address
    names it. The page's own name counts before the folders it sits in (Cisco keeps its SSH page under
    security-vpn). True when in doubt: words on post-quantum encryption that name no use can be about any."""
    parts = urlsplit(url)
    folders, _, name = unquote(parts.path).rstrip("/").rpartition("/")
    said = f"{quote} {title} {name} {parts.query}"
    named = _named(said, uses)
    return use in named or (not named and (use in _named(folders, uses) or bool(ANY_USE.search(_flat(said)))))


def _built(device, platform):
    """The day the running release was built, as the device itself prints it, or None. It came out on
    that day or later, so a page saved before it can't be about it."""
    cfg = platform.get("release_built")
    m = re.search(cfg["regex"], "\n".join(_saved_lines(device, cfg["file"]) or []), re.M) if cfg else None
    try:
        return dt.datetime.strptime(m.group(1), cfg["format"]).date() if m else None
    except ValueError:
        return None


class _Vendor:
    """One device's vendor sources: its vendor's domains, the run's pages, and the pages that could
    not be opened."""

    def __init__(self, pages, platform, unopened, device, use, running=(), uses=None):
        """running: the releases the network's devices of this platform run, so all of them are out. uses:
        settings/uses.yaml, to note a quote that does not name this use. Without it nothing is noted."""
        self.running, self.use, self.uses = running, use, uses or {}
        self.pages, self.domains, self.unopened = pages, platform["vendor_domains"], unopened
        self.announced_on = platform.get("announced_on") or []
        self.about, self.release, self.built = f"{device['name']}: {use}", device["release"], _built(device, platform)

    def open(self, url, problems):
        """The page, or None with the problem when it is not on the vendor's site or does not exist there."""
        if not on_vendor_site(url, self.domains):
            problems.append(f"{_short(url)} is not an https page on a known vendor site ({', '.join(self.domains)})")
            return None
        page = self.pages.open(url, self.domains)
        if is_gone(page):
            problems.append(f"the vendor's site says there is no page at {url} ({page.blocked}): find the page's new "
                            "address and read it there")
            return None
        if page.blocked:
            row = self.unopened.setdefault(url, {"url": url, "why": page.blocked, "needed_for": [], "copy": page.copy,
                                                 "what_to_do": self.pages.what_to_do(page)})
            if self.about not in row["needed_for"]:
                row["needed_for"].append(self.about)
        return page

    def _copy(self, page):
        """The saved page a quote was checked on, with what its age means for this device, or None."""
        if not page.copy:
            return None
        warnings = []
        if self.built and page.copy["saved"] < self.built.isoformat():
            warnings.append(f"It was saved before release {self.release} was built ({self.built}).")
        if page.copy["age_days"] > OLD_DAYS:
            warnings.append(f"It is over {OLD_DAYS} days old, so the vendor may have changed the page since.")
        return {**page.copy, "warnings": warnings}

    def _announced(self, urls):
        """True when one of the pages read is where this vendor announces what is coming, and not only the
        front page there."""
        read = [address(u).lower() for u in urls]
        return not self.announced_on or any(u.startswith(f"https://{a}/") for u in read for a in self.announced_on)

    def _note(self, quote, page):
        """What to say beside the link of a quote that does not name the use it is given for, or None."""
        if self.use not in self.uses or names_use(self.use, self.uses, quote, page.title, page.url):
            return None
        return (f"Neither this sentence nor the page's {'title or ' if page.title else ''}address names "
                f"{self.uses[self.use]['title']}. Check that it is about that.")

    def answer(self, part, label, problems, release=False, planned=False):
        """One answer that must rest on the vendor's pages: {answer, checked, sources,
        pages_checked}. checked is True when a page holds the quote: the page itself, or the saved one
        used because it did not open (copy says which). release: the answer is a release number, and
        the quote that proves it must name it. planned: the answer is what the vendor has
        announced, so "nothing found" needs a page where it announces things. pages_not_read: the pages the
        model could not read either, so the engineer looks there and is never told that they say nothing."""
        said = part.get("answer")
        out = {"answer": said, "checked": False, "sources": [], "pages_checked": [], "pages_not_read": []}
        mine = []
        if said == NOTHING:
            urls, closed = (v if isinstance(v, list) else [] for v in (part.get("pages_checked"), part.get("pages_not_read")))
            for url in closed:
                if not on_vendor_site(url, self.domains):
                    mine.append(f"{_short(url)} is not an https page on a known vendor site ({', '.join(self.domains)})")
                elif not is_front_page(url):
                    out["pages_not_read"].append(url)
            if not urls and not closed:
                mine.append(f"\"{NOTHING}\" must list the pages checked (pages_checked), or the ones you could not read "
                            "(pages_not_read)")
            elif all(map(is_front_page, urls + closed)):
                mine.append("a site's front page does not count as a page read: list the pages you read on it")
            elif planned and not self._announced(urls + out["pages_not_read"]):
                mine.append(f"\"{NOTHING}\" for what is planned must list a page read on {' or '.join(self.announced_on)} (its front "
                            "page does not count): release notes rarely name a later release")
            for url in urls:
                if on_vendor_site(url, self.domains) and is_front_page(url):
                    continue
                page = self.open(url, mine)
                if page:
                    out["pages_checked"].append({"url": url, "opened": not page.why_not, "copy": self._copy(page)})
            out["checked"] = any(p["opened"] for p in out["pages_checked"])
        else:
            sources = _dicts(part.get("sources"))
            if not sources:
                mine.append("no vendor quote (sources)")
            if release and sources and not any(releases.named_in(said, s.get("quote")) for s in sources):
                mine.append(f"no quote names the release {said}")
            for s in sources:
                quote, page = _text(s.get("quote")), self.open(s.get("url"), mine)
                if page is None:
                    continue
                if len(quote.split()) < MIN_QUOTE_WORDS:
                    mine.append(f"the vendor quote \"{_short(quote)}\" is under {MIN_QUOTE_WORDS} words")
                elif not page.blocked and not page.has(quote):
                    mine.append(f"this vendor quote is not on {page.url} as a whole sentence, heading or table cell: "
                                f"\"{_short(quote)}\"")
                else:
                    # a saved page can be older than the one the model read, so a miss there is no rejection
                    there = page.has(quote)
                    if page.copy and not there:
                        self.unopened[page.url]["what_to_do"] = self.pages.what_to_do(page, missing=True)
                    out["sources"].append({"url": page.url, "quote": quote, "page_date": _text(s.get("page_date")) or None,
                                           "checked": there, "copy": self._copy(page), "note": self._note(quote, page)})
                    if there and (not release or releases.named_in(said, quote)):
                        out["checked"] = True
        problems += [f"{label}: {p}" for p in mine]
        return out


def _support(device, doc, vendor, problems):
    """The three-part support answer for one use on one device."""
    if not isinstance(doc, dict):
        problems.append("no support answer (support)")
        return None
    out = {"release": device["release"]}
    if device["release"] and not releases.same(doc.get("release"), device["release"]):
        problems.append(f"the support answer is for release {_short(doc.get('release'))}, but this device runs "
                        f"{device['release']}")
    for name, means in PARTS.items():
        part = doc.get(name)
        said = part.get("answer") if isinstance(part, dict) else None
        if not _text(said):
            problems.append(f"the support answer is missing one of its three parts: {name} ({means})")
        elif name == "running" and said not in RUNNING:
            problems.append(f"support {name}: answer {_short(said)} is not one of: {', '.join(RUNNING)}")
        elif name == "first_release" and said != NOTHING and not releases.is_release(said):
            problems.append(f"support {name}: answer {_short(said)} is not a release number or \"{NOTHING}\"")
        else:
            out[name] = vendor.answer(part, f"support {name}", problems,
                                      release=name == "first_release" and said != NOTHING, planned=name == "planned")
    if len(out) == 4 and out["running"]["answer"] == "yes" and \
            releases.older(device["release"], out["first_release"]["answer"]):
        problems.append(f"support: the running release {device['release']} can't have it when the first release that "
                        f"adds it is {out['first_release']['answer']}")
    first = (out.get("first_release") or {}).get("answer")
    if len(out) == 4 and first != NOTHING and out["planned"]["answer"] != NOTHING and \
            releases.named_in(first, out["planned"]["answer"]) and any(releases.older(r, first) is False for r in vendor.running):
        problems.append(f"support planned: release {first} is out, a device in this network runs it or a later one. planned is only "
                        f"for what has not come out yet: give that, or \"{NOTHING}\"")
    return out


# ---------- model and release ----------
def _model_releases(doc, devices, vendors, reject):
    """{device: the pair that can't be}, for each device running a release older than the first one
    its vendor lists for the model."""
    given = {}
    for name, e in _entries(doc.get("model_releases")):
        given[name] = e
    out = {}
    for name, d in devices.items():
        if not d["check_release"]:
            continue
        e, problems = given.get(name), []
        if e is None:
            reject(name, MODEL_CHECK, "no answer: give the first release the vendor lists for this model "
                                      "(model_releases)")
            continue
        first = e.get("first_release")
        if first != NOTHING and not releases.is_release(first):
            problems.append(f"first_release {_short(first)} is not a release number or \"{NOTHING}\"")
        else:
            got = vendors(d, MODEL_CHECK).answer({**e, "answer": first}, "first_release", problems,
                                                 release=first != NOTHING)
            if not problems and first != NOTHING and releases.older(d["release"], first):
                out[name] = {"device": name, "model": d["model"], "release": d["release"], "first_release": first,
                             "checked": got["checked"], "sources": got["sources"],
                             "text": f"{name}: {d['model']} is listed on {d['release']}, but the vendor's first release "
                                     f"for that model is {first}. "
                                     + ("Correct the inventory or take a new snapshot first." if got["checked"] else
                                        "The vendor's page could not be opened, so check this first.")}
        for p in problems:
            reject(name, MODEL_CHECK, p)
    return out


# ---------- what a link crosses ----------
def said_crosses(device, c, found, problems):
    """What the model says a link crosses, with the lines it quotes: (answer or None, evidence). found:
    what the saved interfaces show, which a "no" can't overrule."""
    answer = c.get("answer") if isinstance(c, dict) else None
    mine = []
    rows = _evidence(device, c.get("evidence"), mine) if isinstance(c, dict) else []
    if answer not in ("yes", "no", "unknown"):
        mine.append("answer is not one of: yes, no, unknown")
    elif answer != "unknown" and not rows and not mine:
        mine.append("a yes or no needs a saved line (evidence)")
    elif answer == "no" and found["answer"] == "yes":
        mine.append(f"\"no\" does not fit the saved output: {found['why']}")
    problems += [f"crosses: {p}" for p in mine]
    return None if mine else answer, [{"device": device["name"], **r} for r in rows]


def _crosses(device, use, c, rules, problems):
    """Whether this use's traffic crosses the internet or a carrier, for every use but a VPN: what the
    model quoted a line for, else what the saved interfaces show, else what the use is assumed to do (may_cross)."""
    may = rules.get("may_cross") or (device["controller_mode"] or {}).get("turns_on", {}).get(use)
    found = device["management"].get(use) or {
        "answer": "unknown" if may else "no", "why": may or "no saved line shows that it crosses the internet or a carrier",
        "evidence": []}
    if c is None:
        return found
    answer, rows = said_crosses(device, c, found, problems)
    if answer in (None, found["answer"]):
        return found
    return {"answer": answer, "evidence": rows,
            "why": "read from the quoted lines" if rows else "the saved output does not settle what it crosses"}


# ---------- how to fix it ----------
def _with_placeholder(text):
    """The words with secrets hidden, and <NEW-KEY> kept: it says where the engineer types a key of their own."""
    said, shown = _text(text).split(" "), _clean(text).split(" ")
    if len(said) == len(shown):
        shown = [a if re.fullmatch(r"\W*<NEW-KEY>\W*", a) else b for a, b in zip(said, shown)]
    return " ".join(shown)


def _how(f, problems, needed):
    """The model's own words on which setting to change. needed: this answer can't do without them."""
    how = _with_placeholder(f.get("how")) or None
    if how and len(how) > MAX_HOW:
        problems.append(f"how is {len(how)} characters long: keep it to {MAX_HOW}. The change plan holds the full steps")
    if needed and not how:
        problems.append("say how to fix it (how): the setting to change on this device, with the real names from its saved config")
    return how


# ---------- status ----------
def not_said(part):
    """What settles a support answer the vendor's pages did not give."""
    if part["pages_not_read"]:
        return (f"The vendor's page could not be read during this audit. Open {' and '.join(part['pages_not_read'][:2])} and look for "
                "this model and release.")
    return "The vendor's pages checked do not say. Ask the vendor about this model and release."


def _status(post_quantum, support, release, wrong_pair):
    """{status, settled_by, lead} of a use that was found."""
    if post_quantum == NOT_NEEDED:              # rests on no model or release
        return {"status": NO_CHANGE, "settled_by": None, "lead": None}
    if wrong_pair:
        return {"status": UNCONFIRMED, "lead": None, "settled_by": FIX_PAIR}
    if post_quantum in (IN_USE, SET):
        return {"status": {IN_USE: CONFIRMED, SET: CONFIGURED}[post_quantum],
                "settled_by": None, "lead": None}
    running = support["running"]
    if running["answer"] == NOTHING:
        return {"status": UNCONFIRMED, "lead": None, "settled_by": not_said(running)}
    status = SUPPORTED if running["answer"] == "yes" else NOT_SUPPORTED
    if release:
        return {"status": status, "settled_by": None, "lead": None}
    return {"status": UNCONFIRMED, "lead": status,
            "settled_by": "Take a new snapshot: the saved output does not show which release this device runs."}


# ---------- one finding ----------
def _finding(f, device, use, platform, rules, vendor, wrong_pair, problems):
    """One entry of the findings file, checked, as the report shows it. rules: the use in settings/uses.yaml."""
    cfg, look_in = platform["uses"][use], [x for a in device["answer_for"] if a["use"] == use for x in a["look_in"]]
    hiding = [x["file"] for x in look_in if x["command"] in platform.get("hides_defaults", [])]
    files = [x["file"] for x in look_in if x["file"] not in hiding]
    said, why = f.get("answer"), _text(f.get("reasoning"))
    out = {"device": device["name"], "use": use, "name": _text(f.get("name")) or None, "answer": said,
           "status": None, "post_quantum": None, "settled_by": None, "lead": None,
           "evidence": _evidence(device, f.get("evidence"), problems), "absent": [],
           "support": None, "reasoning": _clean(why) or None, "crosses": None, "how": _how(f, problems, False)}
    if said != NOT_IN_USE and use not in ("vpn", "certificates"):
        out["crosses"] = _crosses(device, use, f.get("crosses"), rules, problems)
    _by_script(device, use, out, problems)
    if said not in ANSWERS:
        problems.append(f"answer {_short(said)} is not one of: {', '.join(ANSWERS)}")
    elif not why:
        problems.append("no reasoning")
    elif said == NOT_SETTLED:
        if not _text(f.get("settled_by")):
            problems.append("an unconfirmed answer must say what settles it (settled_by)")
        out.update(status=UNCONFIRMED, settled_by=_clean(f.get("settled_by")), lead=_clean(f.get("lead")) or None)
    elif said == NOT_IN_USE:
        if use != "vpn":                        # vpnjudge does it for a VPN
            shown_on(device, cfg, problems)
            _still_there(device, cfg, problems)
        absent, files = _controllers(device, use, f.get("absent"), files, problems)
        out["absent"] = _absent(device, absent, files, hiding, _cut_short(device, look_in, platform),
                                problems)
        for e in out["evidence"]:
            if e["file"] in hiding and not e["text"].startswith(("set ", "unset ")) or hiding and e["text"].startswith(
                    ("edit ", "config ")):
                problems.append(f"\"{_short(e['text'], prose=False)}\" is not a setting, so it can't turn this use off")
        if not problems and not out["evidence"] and not out["absent"]:
            problems.append("\"not in use\" needs proof: a saved line that turns it off (evidence), or the words you "
                            "searched for and did not find (absent)")
    else:
        pq = out["post_quantum"] = f.get("post_quantum")
        if not out["evidence"] and not problems:
            problems.append("a use that was found needs at least one saved line that shows it (evidence)")
        if pq not in POST_QUANTUM:
            problems.append(f"post_quantum {_short(pq)} is not one of: {', '.join(POST_QUANTUM)}")
            return out
        _post_quantum(device, pq, out["evidence"], cfg, platform, look_in, hiding, problems)
        live = [x["file"] for x in look_in if x["command"] in cfg["live_commands"]]
        if pq == IN_USE and not any(e["file"] in live for e in out["evidence"]):
            problems.append("\"in use\" needs a saved line that shows what a live session negotiated"
                            + (f" (from {', '.join(live)})" if live else ", and no saved output shows that for this use")
                            + ": answer \"configured\" instead")
        if pq == NOT_NEEDED and rules.get("must_change"):
            problems.append("this use agrees keys in a way that has to change, so it can't be \"not needed\"")
        if pq != NOT_NEEDED and not wrong_pair:
            out["support"] = _support(device, f.get("support"), vendor, problems)
            if (pq == NOT_SET and cfg.get("on_by_itself") and not problems
                    and out["support"]["running"]["answer"] == "yes"
                    and not any(cfg.get("decides") and re.search(cfg["decides"], e["text"]) for e in out["evidence"])):
                problems.append(f"{cfg['on_by_itself']}: answer unconfirmed")
        if not problems and pq == NOT_SET and out["support"] and out["support"]["running"]["answer"] == "yes":
            _how(f, problems, True)
        if not problems:
            out.update(_status(pq, out["support"], device["release"], wrong_pair))
    return out


def check(doc, devices, uses, platforms, others, pages, vpns):
    """Check a findings file against this run. devices: the covered devices (pqcdevices.read); others:
    {name: why it needs no answer} for every other inventory device. vpns: vpnjudge.Vpns, which joins
    the two ends of each VPN. Returns {rejected, findings, wrong_pairs, pages_not_opened}."""
    ends = []                               # the VPN answers, one per end: judged together below
    rejected, findings, unopened, answered = [], [], {}, {}
    by_name = {d["name"]: d for d in devices}

    def reject(device, use, reason):
        rejected.append({"device": device, "use": use, "reason": reason})

    def vendors(d, use):
        return _Vendor(pages, platforms[d["platform"]], unopened, d, use,
                       [x["release"] for x in devices if x["platform"] == d["platform"] and x["release"]], uses)

    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        doc = {"findings": []} if not isinstance(doc, dict) else {**doc, "findings": []}
        reject(None, None, "the findings file must be a mapping with a findings list (references/findings-file.md)")
    wrong = _model_releases(doc, by_name, vendors, reject)
    for name, f in _entries(doc["findings"]):
        use = f.get("use") if isinstance(f.get("use"), str) else None
        d = by_name.get(name)
        if d is None:
            if others.get(name) != "":              # "" = in the inventory, but not in this run's scope
                reject(name, use, others.get(name) or "no device of this name is in the inventory")
            continue
        if use not in [a["use"] for a in d["answer_for"]]:
            reject(name, use, f"{_short(use)} is not a use this device answers for")
            continue
        if use == "vpn":
            answered[name, use] = []
            ends.append((d, f))
            continue
        problems = []
        got = _finding(f, d, use, platforms[d["platform"]], uses[use],
                       vendors(d, use), wrong.get(name), problems)
        before = answered.setdefault((name, use), [])
        if got["name"] in [b["name"] for b in before]:
            problems.append("answered twice: give each finding of the same use its own name")
        elif before and NOT_IN_USE in [got["answer"]] + [b["answer"] for b in before]:
            problems.append("answered both \"not in use\" and something else")
        before.append(got)
        for p in problems:
            reject(name, use, p)
        findings.append(got)
    findings += vpns.judge(ends, uses, platforms, vendors, wrong, reject)
    for d in devices:
        for a in d["answer_for"]:
            if (d["name"], a["use"]) not in answered:
                reject(d["name"], a["use"], "no answer: say found, not in use or unconfirmed")
    order = {(d["name"], a["use"]): i for i, (d, a) in enumerate((d, a) for d in devices for a in d["answer_for"])}
    findings.sort(key=lambda f: (order[(f["device"], f["use"])], f["name"] or ""))
    return {"rejected": rejected, "findings": findings, "wrong_pairs": list(wrong.values()),
            "pages_not_opened": list(unopened.values())}
