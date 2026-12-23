# ============================================================
# Script:       vendorpages.py
# Purpose:      Open a vendor's page and say whether a quoted sentence is on it, word for word.
# Usage:        pages = vendorpages.Pages()
#               on_vendor_site(url, ["cisco.com"])          # before opening anything
#               page = pages.open(url, ["cisco.com"])       # never raises
#               page.why_not                                # None when it opened, else why not
#               page.has(quote)
# Author:       G Talks Tech
# Notes:        A page that can't be opened is an answer, not an error: www.cisco.com refuses
#               scripts (HTTP 403, tested 2026-12-23) and a firewall may block the rest. The caller
#               keeps the model's answer as a lead. A page is read once per run. Nothing about the
#               network is sent: the request holds the page's address only.
# ============================================================
import http.client
import re
import unicodedata
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urlsplit

UA = "Mozilla/5.0 (compatible; netops-skills network-pqc-readiness)"
TIMEOUT = 20
MAX_BYTES = 20_000_000
MIN_TEXT = 200              # characters: a page with less is an empty shell filled in by a browser
MIN_QUOTE_WORDS = 4         # a shorter quote proves nothing ("is supported")
_END = ".!?"
_INLINE = {"a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "del", "dfn", "em", "font", "i", "img", "ins",
           "kbd", "label", "mark", "q", "s", "samp", "small", "span", "strong", "sub", "sup", "time", "tt", "u",
           "var", "wbr"}
_SAME = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00ad": None, "\u200b": None,
                       "\u200c": None, "\u200d": None, "\u2060": None, "\ufeff": None,
                       **{c: "-" for c in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"}})


def http_get(url):
    """(final address, content type, body) of a page. The one place this skill uses the internet."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        body = r.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("the page is too large to read")
        return r.geturl(), r.headers.get("Content-Type") or "", body


def on_vendor_site(url, domains):
    """Whether the address is an https page on one of the vendor's domains or a site under one."""
    if not isinstance(url, str) or re.search(r"[\s\\@<>\"]", url):
        return False
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return parts.scheme == "https" and any(host == d or host.endswith("." + d) for d in domains)


def plain(text):
    """Text as compared: one form of quote mark, dash and space, so only words can differ."""
    return " ".join(unicodedata.normalize("NFKC", str(text or "")).translate(_SAME).split())


class _Text(HTMLParser):
    """The page's text as blocks (paragraphs, headings, list items, table cells)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self._skip = [""], False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip = True
        if tag not in _INLINE:
            self.blocks.append("")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = False
        if tag not in _INLINE:
            self.blocks.append("")

    def handle_data(self, data):
        if not self._skip:
            self.blocks[-1] += data


class Page:
    """One page as this run saw it: url, why_not (None when it opened) and its text."""

    def __init__(self, url, blocks=(), why_not=None):
        self.url, self.why_not = url, why_not
        self.text, self._starts, self._ends = "", set(), set()
        for b in filter(None, map(plain, blocks)):
            self.text += " " if self.text else ""
            self._starts.add(len(self.text))
            self.text += b
            self._ends.add(len(self.text))

    def has(self, quote):
        """Whether the quote is on the page word for word, as whole sentences or whole blocks (a
        heading, a list item, a table cell). A part of a sentence is not enough: it could drop the
        'not' or the 'only on' the sentence turns on."""
        q = plain(quote)
        if len(q.split()) < MIN_QUOTE_WORDS:
            return False
        at = self.text.find(q)
        while at >= 0:
            if self._opens(at) and self._closes(at + len(q)):
                return True
            at = self.text.find(q, at + 1)
        return False

    def _opens(self, i):
        return i in self._starts or (self.text[i - 1] == " " and self.text[i - 2] in _END)

    def _closes(self, j):
        if j in self._ends:
            return True
        if self.text[j - 1] in _END:
            return self.text[j] == " "
        return self.text[j] in _END and (j + 1 in self._ends or self.text[j + 1] == " ")


class Pages:
    """The vendor pages of one run, each opened once."""

    def __init__(self):
        self._seen = {}

    def open(self, url, domains):
        if url not in self._seen:
            self._seen[url] = self._read(url, domains)
        return self._seen[url]

    def _read(self, url, domains):
        try:
            final, kind, body = http_get(url)
        except (OSError, http.client.HTTPException, ValueError) as e:
            code = getattr(e, "code", None)
            return Page(url, why_not=f"HTTP {code}" if code else
                        f"{type(e).__name__}: {getattr(e, 'reason', None) or e}"[:200])
        if not on_vendor_site(final, domains):
            return Page(url, why_not="it sends the reader to a page outside the vendor's site")
        if not re.match(r"\s*(text/html|application/xhtml\+xml|text/plain)", kind, re.I):
            return Page(url, why_not=f"it is not a web page the script can read ({kind or 'no type given'})")
        charset = re.search(r"charset=[\"']?([\w-]+)", kind, re.I)
        try:
            text = body.decode(charset.group(1) if charset else "utf-8", errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        if re.match(r"\s*text/plain", kind, re.I):
            page = Page(url, text.split("\n\n"))
        else:
            parser = _Text()
            parser.feed(text)
            parser.close()
            page = Page(url, parser.blocks)
        if len(page.text) < MIN_TEXT:
            return Page(url, why_not="it holds almost no text without a browser")
        return page
