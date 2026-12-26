# ============================================================
# Script:       vendorpages.py
# Purpose:      Open a vendor's page so a quoted sentence can be checked on it. When it can't be
#               opened, use a page the engineer saved from a browser or the copy an earlier run kept,
#               whichever is newer (savedpages.py).
# Usage:        pages = vendorpages.Pages(folder, domains, today)
#               on_vendor_site(url, ["cisco.com"])          # before opening anything
#               page = pages.open(url, ["cisco.com"])       # never raises; a pagetext.Page
#               page.has(quote)
#               pages.saved()                               # what the folder holds already
# Author:       G Talks Tech
# Notes:        A page that can't be opened is an answer, not an error: www.cisco.com can
#               refuse scripts (from one PC it gave HTTP 403 on 2026-12-23 and opened a day later) and a
#               firewall may block the rest. With no saved
#               page either, the caller keeps the model's answer as a lead. A page that opens now
#               always wins over a saved one, and only such a page is ever kept. A page is read once
#               per run. A host that refuses the connection, has no address or times out twice in a row is
#               not waited for again in that run; one timeout or an HTTP error is about one page. HTTP 404 or
#               410 from the vendor's own site says that the page does not exist (is_gone). Nothing about the
#               network is sent: the request holds the page's address only.
# ============================================================
import http.client
import re
import socket
import urllib.request
from urllib.parse import urlsplit

import savedpages
from pagetext import MAX_BYTES, MIN_QUOTE_WORDS, MIN_TEXT, Page, address, decode, on_vendor_site, read_html  # noqa: F401

UA = "Mozilla/5.0 (compatible; netops-skills network-pqc-readiness)"
TIMEOUT = 20
GONE = ("HTTP 404", "HTTP 410")
ELSEWHERE = "it sends the reader to a page outside the vendor's site"
NOT_A_WEB_PAGE = "it is not a web page the script can read"


def http_get(url):
    """(final address, content type, body) of a page. The one place this skill uses the internet."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        body = r.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("the page is too large to read")
        return r.geturl(), r.headers.get("Content-Type") or "", body


def is_gone(page):
    """Whether the vendor's site says there is no such page, and no saved copy of it exists."""
    return page.why_not in GONE


def _timed_out(e):
    late = (TimeoutError, socket.timeout)           # two classes before Python 3.10
    return isinstance(e, late) or isinstance(getattr(e, "reason", None), late)


class Pages:
    """The vendor pages of one run, each opened once. domains: every vendor site the skill knows."""

    def __init__(self, folder, domains, today):
        self.today, self.notes = today, []
        self._copies = savedpages.Copies(folder)
        self._files = savedpages.FromBrowser(folder, domains, today)
        self._seen, self._silent, self._late = {}, set(), set()     # late: hosts whose last page timed out

    def open(self, url, domains):
        if url not in self._seen:
            try:
                blocks, title = self._fetch(url, domains)
            except ValueError as e:
                self._seen[url] = self._instead(url, str(e))
            else:
                self._seen[url] = Page(url, blocks, title=title)
                try:
                    self._copies.keep(url, blocks, title, self.today)
                except OSError as e:
                    self._note(f"no copy of the vendor pages could be kept in {self._copies.folder} ({type(e).__name__})")
        return self._seen[url]

    def _note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    def _fetch(self, url, domains):
        """(text blocks, title) of the page. Raises ValueError with why it can't be read."""
        host = urlsplit(url).hostname
        if host in self._silent:
            raise ValueError(f"not tried: {host} gave no answer earlier in this run")
        late = host in self._late
        self._late.discard(host)
        try:
            final, kind, body = http_get(url)
        except (OSError, http.client.HTTPException) as e:
            code = getattr(e, "code", None)
            if code and not on_vendor_site(getattr(e, "url", None) or url, domains):
                raise ValueError(ELSEWHERE) from None       # a firewall's own page: it says nothing about the vendor's
            if code:
                raise ValueError(f"HTTP {code}") from None
            if _timed_out(e) and not late:
                self._late.add(host)
            elif isinstance(e, OSError):
                self._silent.add(host)
            raise ValueError(f"{type(e).__name__}: {getattr(e, 'reason', None) or e}"[:200]) from None
        if not on_vendor_site(final, domains):
            raise ValueError(ELSEWHERE)
        if not re.match(r"\s*(text/html|application/xhtml\+xml|text/plain)", kind, re.I):
            raise ValueError(f"{NOT_A_WEB_PAGE} ({kind or 'no type given'})")
        charset = re.search(r"charset=[\"']?([\w-]+)", kind, re.I)
        text = decode(body, charset and charset.group(1))
        if re.match(r"\s*text/plain", kind, re.I):
            blocks, title = text.split("\n\n"), ""
        else:
            page = read_html(text)
            blocks, title = page.blocks, page.title
        if len(Page(url, blocks).text) < MIN_TEXT:
            raise ValueError("it holds almost no text without a browser")
        return blocks, title

    def _instead(self, url, why):
        """The newest saved page for an address that did not open, or a page with no text."""
        try:
            self._files.folder.mkdir(parents=True, exist_ok=True)       # so a browser can save into it
        except OSError as e:
            self._note(f"the folder {self._files.folder} could not be made ({type(e).__name__})")
        had = [p for p in (self._copies.get(url), self._files.get(url)) if p]
        if not had:
            return Page(url, why_not=why)
        best = max(reversed(had), key=lambda p: p["saved"])             # the same day: the engineer's
        return Page(url, best["blocks"], blocked=why, title=best["title"], copy={
            "from": best["from"], "saved": best["saved"].isoformat(),
            "age_days": max((self.today - best["saved"]).days, 0), "file": best["file"]})

    def what_to_do(self, page, missing=False):
        """What the engineer can do about a page that did not open. missing: the saved page used
        instead does not hold a quoted sentence."""
        if page.copy and page.blocked in GONE:
            return (f"The site says there is no page at this address any more. The page saved {page.copy['saved']} by "
                    f"{page.copy['from']} was used" + (", and it does not hold a quoted sentence" if missing else "")
                    + ". Look for the page's new address.")
        if page.why_not and page.blocked.startswith(NOT_A_WEB_PAGE):
            return "The script reads web pages only. Open it and check the quoted sentence, or look for a web page that says it."
        save = f"open it in a browser, save it into {self._files.folder} ({savedpages.SAVE_AS}), and run the audit again"
        if missing:
            return f"The page saved {page.copy['saved']} does not hold a quoted sentence. For a newer one, {save}."
        if page.copy:
            return f"The page saved {page.copy['saved']} by {page.copy['from']} was used. For today's page, {save}."
        return f"{save[0].upper()}{save[1:]}."

    def not_used(self):
        """[{file, why}] of the engineer's files this run could not use. One that is a usable page
        nobody linked to is named only when a page of the same site is still missing."""
        asked = {address(u) for u in self._seen}
        lacking = {urlsplit(address(u)).hostname for u, p in self._seen.items() if p.why_not}
        return self._files.rejected + [
            {"file": savedpages.shown(p["file"]), "why": f"it is a copy of {p['url']}, and no answer links to that address"}
            for p in self._files.all() if p["url"] not in asked and urlsplit(p["url"]).hostname in lacking]

    def saved(self):
        """What the folder holds before anything is opened, for whoever writes the answers."""
        return {"save_pages_in": str(self._files.folder), "how": savedpages.SAVE_AS, "not_used": self._files.rejected,
                "pages": [{"url": p["url"], "saved": p["saved"].isoformat(), "from": p["from"], "file": p["file"]}
                          for p in self._files.all() + self._copies.all()]}
