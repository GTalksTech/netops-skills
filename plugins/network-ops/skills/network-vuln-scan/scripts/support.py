# ============================================================
# Script:       support.py
# Purpose:      End of security support, looked up at run time (issue #62, spec #16 story 35). The
#               skill ships no release dates: for each platform, settings/platforms.yaml says which
#               endoflife.date product it is and which of that product's dates ends security fixes
#               (end_of_support). The advisory refresh saves endoflife.date's answer with the day it
#               was read; a release train endoflife.date has no date for goes to the model, which
#               reads the vendor's support-dates page (references/judging-calls.md); when neither
#               gives a date, it is a coverage gap. Never a guess. A note can name two dates (FortiOS):
#               end of engineering support (a warning) and end of support (critical: no more security
#               fixes). Standard support only: extended support contracts are not counted.
# Author:       G Talks Tech
# Notes:        Read-only. Only the endoflife.date product name is sent, never a device name or
#               address. The model's reads live in <out>/calls/support-dates.json, next to its CVE
#               calls; the valid ones are also saved by the script (saved-support-dates.json) and
#               reused by later runs (issue #65); one older than MODEL_MAX_AGE_DAYS is asked again.
# ============================================================
import datetime as dt
import json
import os
import re
from pathlib import Path

import advisories

ENDOFLIFE_API = "https://endoflife.date/api/v1/products/{product}"
ENDOFLIFE_PAGE = "https://endoflife.date/{product}"
FOLDER = "endoflife"                    # <out>/advisories/endoflife/<product>.json
DATES_FILE = "support-dates.json"       # <out>/calls/, written by the model
SAVED_DATES_FILE = "saved-support-dates.json"   # <out>/calls/, written by the script: the model's valid reads
MODEL_MAX_AGE_DAYS = 180
ENDOFLIFE_STALE_DAYS = 30               # an endoflife.date answer older than this gets a report note
# Which endoflife.date release date (settings: end_of_support.date) and its "is it past" flag
FIELDS = {"eol": ("eolFrom", "isEol"), "eoas": ("eoasFrom", "isEoas"), "eoes": ("eoesFrom", "isEoes")}
DEFAULT_LABEL = "end of security support"
CRITICAL_LABEL = "end of support"      # the second date of a two-date note: no more security fixes
HOW = ("For each entry of to_read: open vendor_page with your web fetch and find the date the release train "
       "stops getting security fixes (standard support; extended support contracts are not counted). When the "
       "page also names an earlier end of engineering support, give that as end and the end of security fixes "
       "as critical_end. Add one entry per train to dates_file, as references/judging-calls.md "
       "says (End of security support): the train asked about and every other train the page dates (the "
       "upgrade target avoids trains past their end). Then run the same command again with --judged added. "
       "If the page names no date for the train, add it with end: null; if you cannot open the page, add "
       "nothing: the device is then a coverage gap.")


def train(version):
    """First two numbers of a version: 17.09.04a -> '17.9', v7.4.2 -> '7.4', 21.4R3-S5 -> '21.4',
    9.18(3)56 -> '9.18', R82 Take 126 -> 'R82', R82.10 Take 44 -> 'R82.10'. Junos special trains
    (15.1X49) return None: no vendor lists them by train."""
    v = str(version or "").strip()
    m = re.match(r"^(R\d+(?:\.\d+)?)\b", v, re.I)
    if m:
        return "R" + m.group(1)[1:]
    if re.search(r"^\D*\d+\.\d+X\d", v, re.I):
        return None
    nums = re.findall(r"\d+", v)
    return f"{int(nums[0])}.{int(nums[1])}" if len(nums) >= 2 else None


def setting(pcfg):
    """The platform's end_of_support note (after by_os): {endoflife, date, label, critical_date,
    critical_label, vendor_page, caveat}. With critical_date the note names two dates: date, the
    end of engineering support (no new releases: a warning), and critical_date, the end of
    support (no more security fixes: critical). Standard support only; extended support
    contracts are not counted."""
    return (pcfg or {}).get("end_of_support") or {}


def products(platforms, used):
    """The endoflife.date products of the platforms in use, with the OS variants of each (by_os)."""
    out = set()
    for p in used:
        cfg = platforms.get(p) or {}
        for over in [{}] + list((cfg.get("by_os") or {}).values()):
            prod = setting({**cfg, **over}).get("endoflife")
            if prod:
                out.add(prod)
    return sorted(out)


def _date(v):
    try:
        return dt.date.fromisoformat(str(v)[:10])
    except (TypeError, ValueError):
        return None


# ---------- endoflife.date (the advisory refresh) ----------
def _get(url):
    return advisories.http_json(url, tries=2)


def fetch(platforms, used, adv_dir, log=print, get=None, today=None):
    """Read endoflife.date for every product in use and save each answer with the day it was read
    (<adv_dir>/endoflife/<product>.json). A failed read keeps the last answer and records the
    error. Returns {product: None or the error}."""
    get = get or _get
    folder = Path(adv_dir) / FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    day = (today or dt.date.today()).isoformat()
    out = {}
    for prod in products(platforms, used):
        if not re.match(r"^[a-z0-9-]+$", prod):
            out[prod] = f"'{prod}' is not an endoflife.date product name"
            continue
        url = ENDOFLIFE_API.format(product=prod)
        f = folder / f"{prod}.json"
        log(f"endoflife.date: {prod} ...")
        try:
            body = get(url)
            err = None if isinstance(body, dict) and isinstance(body.get("result"), dict) else \
                "endoflife.date has no such product" if body is None else "the answer has no result"
        except (OSError, RuntimeError, ValueError) as e:
            body, err = None, f"{type(e).__name__}: {e}"[:200]
        if err:
            old = load_one(f) or {}
            f.write_text(json.dumps({**old, "product": prod, "url": url, "error": err, "error_on": day}),
                         encoding="utf-8")
        else:
            f.write_text(json.dumps({"product": prod, "url": url, "looked_up": day, "response": body}),
                         encoding="utf-8")
        out[prod] = err
    return out


def load_one(path):
    try:
        saved = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return saved if isinstance(saved, dict) else None


def load(adv_dir):
    """{product: saved answer} from the advisory cache (fetch)."""
    folder = Path(adv_dir) / FOLDER
    return {f.stem: s for f in sorted(folder.glob("*.json")) for s in [load_one(f)] if s}


def from_endoflife(saved, cfg, tr, key="date"):
    """(end, supported, why) for a train from endoflife.date's saved answer: end, the date (or None);
    supported, True when endoflife.date names no date yet but says the train is not past it (a
    current release); why, the reason when it gives neither (end and supported both None).
    key: the note's setting that names the date, date (the first) or critical_date."""
    result = (saved or {}).get("response", {}).get("result") if isinstance((saved or {}).get("response"), dict) \
        else None
    if not result:
        why = (saved or {}).get("error") or "never read"
        return None, None, f"endoflife.date could not be read ({why})"
    field = cfg.get(key)
    if field not in FIELDS or not (result.get("labels") or {}).get(field):
        return None, None, f"endoflife.date publishes no '{field}' date for {saved['product']}"
    rel = next((r for r in result.get("releases") or [] if str(r.get("name")) == tr), None)
    if rel is None:
        return None, None, f"endoflife.date lists no release {tr} for {saved['product']}"
    end_key, past_key = FIELDS[field]
    end = _date(rel.get(end_key))
    if end:
        return end, None, None
    if rel.get(past_key) is False:
        return None, True, None
    return None, None, f"endoflife.date gives no date for {saved['product']} {tr}"


# ---------- the model's reads of vendor pages ----------
def dates_path(out_dir):
    return Path(out_dir).expanduser() / "calls" / DATES_FILE


def entry_problems(e, today):
    """Why one of the model's entries cannot be used, as strings (none: it can)."""
    bad = []
    if not isinstance(e, dict):
        return ["it is not an object"]
    if not e.get("platform") or not e.get("train"):
        bad.append("it needs platform and train, copied from the to_read entry")
    if e.get("end") is not None and _date(e.get("end")) is None:
        bad.append("end must be YYYY-MM-DD, or null when the page names no date for the train")
    if e.get("end") is not None and not str(e.get("quote") or "").strip():
        bad.append("quote must hold the page's words that give the date")
    # optional second date: the end of security fixes when end is the end of engineering support
    if e.get("critical_end") is not None:
        crit = _date(e.get("critical_end"))
        if crit is None:
            bad.append("critical_end must be YYYY-MM-DD, or left out when the page names one date")
        elif _date(e.get("end")) and crit < _date(e.get("end")):
            bad.append("critical_end must not be before end")
        if not str(e.get("critical_quote") or "").strip():
            bad.append("critical_quote must hold the page's words that give critical_end")
    if not str(e.get("source_url") or "").startswith("https://"):
        bad.append("source_url must be the https page you read")
    read = _date(e.get("read"))
    if read is None or read > today:
        bad.append("read must be the day you read the page, YYYY-MM-DD")
    return bad


def saved_dates_path(out_dir):
    return Path(out_dir).expanduser() / "calls" / SAVED_DATES_FILE


def _read_dates(path, what, today):
    """({(platform label, train): entry}, problems, readable) from one dates file. An entry read
    more than MODEL_MAX_AGE_DAYS ago is left out, so the model reads the page again."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, [], True
    except (OSError, ValueError) as e:
        return {}, [f"{what} {path} could not be read ({type(e).__name__}): none of it was used"], False
    items = raw.get("dates") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return {}, [f"{what} {path} is not a list: none of it was used"], False
    out, problems = {}, []
    for e in items:
        bad = entry_problems(e, today)
        if bad:
            who = f"{e.get('platform')} {e.get('train')}" if isinstance(e, dict) else "an entry"
            problems.append(f"end-of-support date for {who} not used: {'; '.join(bad)}")
            continue
        if (today - _date(e["read"])).days > MODEL_MAX_AGE_DAYS:
            continue
        out[(str(e["platform"]), str(e["train"]))] = e
    return out, problems, True


def load_model_dates(out_dir, today):
    """({(platform label, train): entry}, problems): the model's reads of vendor pages, from the
    dates the script saved (saved-support-dates.json) with the model's dates file over them. The
    valid ones are saved again (issue #65), so a later run, a scheduled one too, reuses them even
    when the model's file no longer holds them, until they are MODEL_MAX_AGE_DAYS old."""
    kept, kept_problems, readable = _read_dates(saved_dates_path(out_dir), "the saved end-of-support dates file",
                                                today)
    mine, problems, _ = _read_dates(dates_path(out_dir), "the model's end-of-support dates file", today)
    out = {**kept, **mine}
    if readable and out != kept:        # never overwrite a saved file that could not be read
        path = saved_dates_path(out_dir)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".writing")
        tmp.write_text(json.dumps({"version": 1, "about": "written by the scan: the model's reads of vendor "
                                   "support-dates pages that passed the check, reused until they are "
                                   f"{MODEL_MAX_AGE_DAYS} days old. Do not edit.",
                                   "dates": [out[k] for k in sorted(out)]}, indent=1), encoding="utf-8")
        os.replace(tmp, path)
    return out, kept_problems + problems


# ---------- the lookup ----------
class Lookup:
    """One run's end-of-support lookups: endoflife.date's saved answers, then the model's reads of
    vendor pages. Collects the trains still to read (document) and the devices left with no date
    (gaps)."""

    def __init__(self, out_dir, today):
        """out_dir: the scan's --out (None: no saved lookups, every date unknown)."""
        self.today = today
        if out_dir is None:
            self.saved, self.model, self.problems, self.path = {}, {}, [], None
        else:
            out_dir = Path(out_dir).expanduser()
            self.saved = load(out_dir / "advisories")
            self.model, self.problems = load_model_dates(out_dir, today)
            self.path = dates_path(out_dir)
        self.asks, self.unknown, self.devices, self.aged = {}, [], {}, set()

    def find(self, pcfg, version, name):
        """{name, train, end, label, past, source, looked_up, via} for a release, or (None, why).
        pcfg: the platform settings after by_os (advisories.for_device); name: its label."""
        tr = train(version)
        if not tr:
            return None, f"the release train of {version} is not recognized"
        cfg = setting(pcfg)
        why = []
        if cfg.get("endoflife"):
            saved = self.saved.get(cfg["endoflife"])
            end, supported, w = from_endoflife(saved, cfg, tr)
            if end or supported:
                self._age_note(saved)
                crit = from_endoflife(saved, cfg, tr, "critical_date")[0] if cfg.get("critical_date") else None
                return self._found(name, tr, end, cfg.get("label") or DEFAULT_LABEL,
                                   ENDOFLIFE_PAGE.format(product=cfg["endoflife"]), saved["looked_up"],
                                   "endoflife.date", cfg.get("caveat"), two=bool(cfg.get("critical_date")),
                                   crit=crit, crit_label=cfg.get("critical_label") or CRITICAL_LABEL), None
            why.append(w)
        else:
            why.append(f"endoflife.date does not cover {name}")
        e = self.model.get((name, tr))
        if e is not None:
            if e.get("end"):
                return self._found(name, tr, _date(e["end"]), e.get("label") or DEFAULT_LABEL, e["source_url"],
                                   str(e["read"])[:10], "the vendor's page, read by the model",
                                   cfg.get("caveat"), two=e.get("critical_end") is not None,
                                   crit=_date(e.get("critical_end")),
                                   crit_label=e.get("critical_label") or CRITICAL_LABEL), None
            why.append(f"the vendor's page ({e['source_url']}) names no date for {tr}, read by the model on "
                       f"{str(e['read'])[:10]}")
        elif cfg.get("vendor_page"):
            why.append(f"its support-dates page ({cfg['vendor_page']}) has not been read for {tr}")
        else:
            why.append(f"no support-dates page is set for {name}")
        return None, "; ".join(why)

    def _age_note(self, saved):
        """Once per product: a note when the answer in use was read long ago (refreshes failed)."""
        prod, read = saved.get("product"), _date(saved.get("looked_up"))
        if prod in self.aged or read is None or (self.today - read).days <= ENDOFLIFE_STALE_DAYS:
            return
        self.aged.add(prod)
        why = f" (last refresh: {saved['error']})" if saved.get("error") else ""
        self.problems.append(f"end-of-support dates for {prod} were read from endoflife.date {(self.today - read).days} "
                             f"days ago, on {read.isoformat()}{why}: run the scan online to read them again")

    def _found(self, name, tr, end, label, source, looked_up, via, caveat, two=False, crit=None, crit_label=None):
        """past: past the first date (the upgrade target avoids the train). With two dates (two):
        critical_end, the end of security fixes, and level 'warning' between the dates, 'critical'
        after the second. With one date: level 'warning' once past it."""
        past_crit = bool(crit and crit < self.today)
        past = bool(end and end < self.today) or past_crit
        level = ("critical" if past_crit else "warning" if past else None) if two else \
            ("warning" if past else None)
        return {"name": name, "train": tr, "end": end.isoformat() if end else None, "label": label,
                "past": past, "level": level, "fixes_ended": past_crit if two else past,
                **({"critical_end": crit.isoformat() if crit else None, "critical_label": crit_label} if two else {}),
                "source": source, "looked_up": looked_up, "via": via,
                **({"caveat": caveat} if caveat else {})}

    def state(self, pcfg, version, name):
        """'past', 'supported' or None (no date): for the upgrade target's train choice."""
        s, _ = self.find(pcfg, version, name)
        return None if s is None else "past" if s["past"] else "supported"

    def device(self, d, pcfg, name):
        """The lookup for a device's running release. With no date: a vendor page to hand to the
        model (unless it already read it), else a coverage gap. Looked up once per device."""
        if d["name"] in self.devices:
            return self.devices[d["name"]]
        s, why = self.find(pcfg, d.get("version"), name)
        self.devices[d["name"]] = s
        if s is not None:
            return s
        tr, page = train(d.get("version")), setting(pcfg).get("vendor_page")
        if tr and page and self.path and (name, tr) not in self.model:
            a = self.asks.setdefault((name, tr), {"platform": name, "train": tr, "vendor_page": page,
                                                  "why": why, "devices": []})
            a["devices"].append(d["name"])
        self.unknown.append({"device": d["name"], "platform": name, "train": tr, "version": d.get("version"),
                             "vendor_page": page, "why": why})
        return None

    def document(self):
        """The to-judge.json section for the vendor pages the model should read, or None."""
        if not self.asks:
            return None
        return {"how": HOW, "dates_file": str(self.path), "to_read": list(self.asks.values())}


def warning(d, s):
    """The one-line warning (level 'warning') or critical line (level 'critical') for a device's
    release, or None before its first date. One date: a warning once past it. Two dates: a
    warning between the end of engineering support and the end of support, critical after."""
    if not s or not s.get("level"):
        return None
    src = f"{s['via']}, looked up {s['looked_up']}"
    if "critical_end" not in s:            # one date: the end of security fixes
        line = (f"{s['name']} {s['train']} no longer receives security fixes ({s['label']} {s['end']}; "
                f"{src}): no patch will come for {d['version']}; move to a supported release, or replace the "
                "device if it cannot run one")
    elif s["level"] == "critical":
        line = (f"{s['name']} {s['train']}: {s['critical_label']} {s['critical_end']}: no more security fixes "
                f"({src}): no patch will come for {d['version']}; move to a supported release, or replace the "
                "device if it cannot run one")
    else:
        ends = f"security fixes end {s['critical_end']}" if s["critical_end"] else \
            "the end of security fixes is not known"
        line = (f"{s['name']} {s['train']}: {s['label']} {s['end']}: no new releases; {ends} ({src}): plan "
                f"the move to a supported release" + (f" before {s['critical_end']}" if s["critical_end"] else ""))
    if s.get("caveat"):
        line += f" ({s['caveat']})"
    return {**s, "line": line}
