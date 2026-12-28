# ============================================================
# Script:       savedpages.py
# Purpose:      Vendor pages kept in the readiness folder, for when a page can't be opened:
#                 vendor-pages/by-script      the text of each page an earlier run opened
#                 vendor-pages/from-browser   pages the engineer saved from a browser
# Usage:        copies = savedpages.Copies(folder); copies.keep(url, blocks, title, today); copies.get(url)
#               files = savedpages.FromBrowser(folder, domains, today)
#               files.get(url)                  # {blocks, title, saved, file, from} or None
#               files.rejected                  # [{file, why}]
# Author:       G Talks Tech
# Notes:        An engineer's file is matched by the address it holds, never by its name, because a
#               browser names it after the page's title. Chrome and Edge write the address into
#               "Webpage, Complete" (a "saved from url" comment) and "Webpage, Single File" (.mhtml).
#               "HTML Only" is the page as sent, so only the address the page gives for itself is left.
#               That one can name another release: docs.fortinet.com's 8.0.0 guide gives an 8.0.3 page
#               as its canonical address (read 2026-12-23). So it is not used when the title says a
#               different release.
#               Everything here is untrusted text. Copies are kept as words in JSON, not as HTML.
# ============================================================
import datetime as dt
import email
import email.utils
import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from pagetext import ENGINEER, MAX_BYTES, MIN_TEXT, SCRIPT, Page, address, decode, on_vendor_site, read_html

FOLDER, BY_SCRIPT, FROM_BROWSER = "vendor-pages", "by-script", "from-browser"
SAVE_AS = ("in Chrome or Edge, choose Save as, then \"Webpage, Single File\" or \"Webpage, Complete\", and keep any file "
           "name")
_RELEASE = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?![\d.])")


def browser_folder(folder):
    return Path(folder) / FOLDER / FROM_BROWSER


def shown(path):
    """A file's name as a report may show it: one short line."""
    name = "".join(c if c.isprintable() else "?" for c in Path(path).name)
    return name if len(name) <= 160 else name[:157] + "..."


class Copies:
    """The text of each page an earlier run opened: one JSON file per address."""

    def __init__(self, folder):
        self.folder = Path(folder) / FOLDER / BY_SCRIPT

    def _path(self, url):
        host = re.sub(r"[^a-z0-9.-]", "_", urlsplit(address(url)).hostname or "")[:80]
        return self.folder / f"{hashlib.sha256(address(url).encode()).hexdigest()[:16]}-{host}.json"

    def keep(self, url, blocks, title, today):
        """Save the page's text, replacing an older copy only once the new one is whole. Raises OSError."""
        path = self._path(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_suffix(".part")
        part.write_text(json.dumps({"url": address(url), "saved": today.isoformat(), "title": title, "text": blocks},
                                   indent=1), encoding="utf-8")
        os.replace(part, path)

    def _load(self, path):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            saved, blocks, title = dt.date.fromisoformat(doc["saved"]), doc["text"], doc.get("title", "")
            if path != self._path(doc["url"]) or not all(isinstance(b, str) for b in [title, *blocks]):
                return None
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return {"url": doc["url"], "blocks": blocks, "title": title, "saved": saved, "file": str(path), "from": SCRIPT}

    def get(self, url):
        return self._load(self._path(url))

    def all(self):
        return [c for c in map(self._load, sorted(self.folder.glob("*.json"))) if c]


def _mhtml(body):
    """(address the browser wrote, page, date) of a .mhtml file."""
    msg = email.message_from_bytes(body)
    wrote = msg["Snapshot-Content-Location"]
    pages = [p for p in msg.walk() if p.get_content_type() in ("text/html", "application/xhtml+xml")]
    if not pages:
        raise ValueError("it holds no web page")
    main = next((p for p in pages if wrote and address(p["Content-Location"]) == address(wrote)), pages[0])
    try:
        day = email.utils.parsedate_to_datetime(str(msg["Date"]))
        day = (day.astimezone() if day.tzinfo else day).date()
    except (TypeError, ValueError, IndexError, OverflowError, OSError):
        day = None
    page = read_html(decode(main.get_payload(decode=True) or b"", main.get_content_charset()))
    return address(wrote or main["Content-Location"]), page, day


def _html(body):
    """(address the browser wrote or "", page, None) of an .html file."""
    text = decode(body)
    top = re.split(r"<html\b", text[:8192], maxsplit=1, flags=re.I)[0]      # above the page's own text
    wrote = re.search(r"<!--\s*saved from url=\(\d+\)(\S+)\s*-->", top, re.I)
    return address(wrote.group(1)) if wrote else "", read_html(text), None


def _read(path):
    """(addresses, page, date saved) of one saved file. Raises ValueError with why it can't be used."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("it is not a plain file")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("it is too large to read")
    body, kind = path.read_bytes(), path.suffix.lower()
    start = decode(body[:4096]).lstrip().lower()
    if not body.strip():
        raise ValueError("it is empty")
    if body.startswith(b"%PDF"):
        raise ValueError(f"it is a PDF, which the script can't read. Save the page as a web page: {SAVE_AS}")
    if not start.startswith("<") and (kind in (".mhtml", ".mht") or re.search(
            r"^(snapshot-content-location:|content-type:\s*multipart/related)", start, re.M)):
        wrote, page, day = _mhtml(body)
    elif kind in (".html", ".htm", ".xhtml") or "<html" in start or "<!doctype html" in start:
        wrote, page, day = _html(body)
    else:
        raise ValueError(f"it is not a saved web page. Save the page again: {SAVE_AS}")
    if wrote:
        return [wrote], page, day
    named = list(dict.fromkeys(filter(None, (address(n) for n in page.named))))
    if not named:
        raise ValueError(f"it does not hold the address it was saved from. Save the page again: {SAVE_AS}")
    title = set(_RELEASE.findall(page.title))
    sure = [n for n in named if not title or not _RELEASE.findall(n) or title & set(_RELEASE.findall(n))]
    if not sure:
        raise ValueError(f"the only address it holds ({named[0]}) is for another release than its title "
                         f"({', '.join(sorted(title))}). Save the page again: {SAVE_AS}")
    return sure, page, day


class FromBrowser:
    """The pages in the engineer's folder, by address, and the files that can't be used."""

    def __init__(self, folder, domains, today):
        self.folder, self.rejected, self._pages = browser_folder(folder), [], {}
        try:
            paths = sorted(self.folder.iterdir()) if self.folder.is_dir() else []
        except OSError as e:
            self.rejected.append({"file": str(self.folder), "why": f"the folder could not be read ({type(e).__name__})"})
            return
        stems = [p.stem for p in paths if p.is_file()]
        for path in paths:
            if path.name.startswith(".") or path.name.lower() in ("thumbs.db", "desktop.ini"):
                continue
            if path.is_dir() and any(path.name.startswith(s) for s in stems):
                continue                        # the pictures and scripts of a "Webpage, Complete"
            try:
                self._add(path, domains, today)
            except OSError as e:
                self._reject(path, f"it could not be read ({type(e).__name__})")
            except ValueError as e:
                self._reject(path, str(e))

    def _reject(self, path, why):
        self.rejected.append({"file": shown(path), "why": why})

    def _add(self, path, domains, today):
        if path.is_dir():
            raise ValueError("it is a folder. Put the saved page itself here")
        urls, page, day = _read(path)
        there = [u for u in urls if on_vendor_site(u, domains)]
        if not there:
            raise ValueError(f"its address ({urls[0][:200]}) is not on a vendor site this audit uses")
        if len(Page(there[0], page.blocks).text) < MIN_TEXT:
            raise ValueError("it holds almost no text")
        day = min(day or dt.date.fromtimestamp(path.stat().st_mtime), today)
        for url in there:
            if url not in self._pages or self._pages[url]["saved"] <= day:
                self._pages[url] = {"url": url, "blocks": page.blocks, "title": page.title, "saved": day,
                                    "file": str(path), "from": ENGINEER}

    def get(self, url):
        return self._pages.get(address(url))

    def all(self):
        return list(self._pages.values())
