# ============================================================
# Script:       pagetext.py
# Purpose:      The text of a web page, and whether a quoted sentence is on it, word for word. Shared
#               by the pages opened now (vendorpages.py) and the saved ones (savedpages.py).
# Author:       G Talks Tech
# Notes:        A page is untrusted text: it is parsed for its words and never run or rendered.
# ============================================================
import re
import unicodedata
from html.parser import HTMLParser
from urllib.parse import urlsplit

SCRIPT, ENGINEER = "an earlier run", "the engineer"      # who saved the copy a quote was checked on
MAX_BYTES = 20_000_000
MIN_TEXT = 200              # characters: a page with less is an empty shell filled in by a browser
MIN_QUOTE_WORDS = 4         # a shorter quote proves nothing ("is supported")
_END = ".!?"
# the text of a glossary pop-up: it sits inside a sentence and shows only under the mouse (MadCap Flare, so Check Point's guides)
_POPUP = re.compile(r"(?<!\S)(MCTextPopupBody|popupBody|MCTextPopupArrow)(?!\S)")
# a full stop that ends no sentence: the words around it can hold the "not" ("Do not ..., e.g. use X")
_ABBREVIATION = re.compile(r"(?<![a-z0-9])(e\. ?g|i\. ?e|eg|ie|vs?|etc|figs?|nos?|cf|approx|incl|ver|inc|ltd)\.$", re.I)
_INLINE = {"a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "del", "dfn", "em", "font", "i", "img", "ins",
           "kbd", "label", "mark", "q", "s", "samp", "small", "span", "strong", "sub", "sup", "time", "tt", "u",
           "var", "wbr"}
_SAME = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00ad": None, "\u200b": None,
                       "\u200c": None, "\u200d": None, "\u2060": None, "\ufeff": None,
                       **{c: "-" for c in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"}})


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


def is_front_page(url):
    """Whether the address is a site's front page: it has no path."""
    whole = address(url)
    return bool(whole) and not urlsplit(whole).path


def address(url):
    """A web address as compared: https, no fragment, tracking words or closing slash, and no needless
    percent codes (Chrome writes a second dash as %2D). "" when it is not a web address."""
    try:
        parts = urlsplit("".join(str(url or "").split()))
        host, port = (parts.hostname or "").lower().rstrip("."), parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not host:
        return ""

    def tidy(m):
        c = chr(int(m.group(1), 16))
        return c if re.match(r"[A-Za-z0-9._~-]", c) else m.group(0).upper()
    path, query = (re.sub(r"%([0-9a-f]{2})", tidy, x, flags=re.I) for x in (parts.path.rstrip("/"), parts.query))
    query = "&".join(q for q in query.split("&") if q and not re.match(r"(utm_\w+|gclid|fbclid|msclkid)=", q, re.I))
    return f"https://{host}" + (f":{port}" if port not in (None, 80, 443) else "") + path + (f"?{query}" if query else "")


def plain(text):
    """Text as compared: one form of quote mark, dash and space, so only words can differ."""
    return " ".join(unicodedata.normalize("NFKC", str(text or "")).translate(_SAME).split())


class _Text(HTMLParser):
    """The page's text as blocks (paragraphs, headings, list items, table cells), its title, and the
    addresses its head gives as its own (named)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.title, self.named, self._skip, self._in, self._body = [""], "", [], False, None, False
        self._popup = []                    # the pop-up's own tag, and each one of the same name open inside it

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        self._in, self._body = tag, self._body or tag == "body"
        if self._popup:
            self._popup += [tag] if tag == self._popup[0] else []
            return
        if _POPUP.search(a.get("class", "")):
            self._popup = [tag]
            return
        if not self._body and tag == "link" and "canonical" in a.get("rel", "").lower().split():
            self.named.append(a.get("href", ""))
        if not self._body and tag == "meta" and a.get("property", "").lower() == "og:url":
            self.named.append(a.get("content", ""))
        if tag in ("script", "style"):
            self._skip = True
        if tag not in _INLINE:
            self.blocks.append("")

    def handle_endtag(self, tag):
        self._in = None
        if self._popup:
            self._popup = self._popup[:-1] if tag == self._popup[0] else self._popup
            return
        if tag in ("script", "style"):
            self._skip = False
        if tag not in _INLINE:
            self.blocks.append("")

    def handle_data(self, data):
        if self._in == "title" and not self._body:
            self.title += data
        if not self._skip and not self._popup:
            self.blocks[-1] += data


def decode(body, charset=None):
    """The text of a page's bytes: by its byte order mark, the charset given, the one the page names,
    else UTF-8."""
    named = re.search(rb"<meta[^>]*charset=[\"']?([\w-]+)", body[:4096], re.I)
    marks = {b"\xef\xbb\xbf": "utf-8-sig", b"\xff\xfe": "utf-16", b"\xfe\xff": "utf-16"}
    for name in ([v for k, v in marks.items() if body.startswith(k)]
                 + [charset, named and named.group(1).decode("ascii", "replace")]):
        try:
            if name:
                return body.decode(name, errors="replace")
        except (LookupError, ValueError):       # ValueError: a codec that is not for text
            continue
    return body.decode("utf-8", errors="replace")


def read_html(text):
    """The parsed page: blocks, title, named. Raises ValueError when it can't be parsed."""
    parser = _Text()
    try:
        parser.feed(text)
        parser.close()
    except AssertionError:
        raise ValueError("its HTML could not be read") from None
    return parser


class Page:
    """One page as this run saw it: url, its text, and
    why_not  why there is no text to check a quote on, or None
    blocked  why the page itself did not open in this run, or None
    copy     None, or the saved page the text comes from instead: {from: SCRIPT or ENGINEER, saved:
             date, age_days, file}
    title    the page's own title, or "" when it has none or nobody saw it"""

    def __init__(self, url, blocks=(), why_not=None, blocked=None, copy=None, title=""):
        self.url, self.why_not, self.blocked, self.copy = url, why_not, blocked or why_not, copy
        self.title = plain(title)
        self.text, self._starts, self._ends = "", set(), set()
        for b in filter(None, map(plain, blocks)):
            self.text += " " if self.text else ""
            self._starts.add(len(self.text))
            self.text += b
            self._ends.add(len(self.text))

    def has(self, quote):
        """Whether the quote is on the page word for word, as whole sentences or whole blocks (a
        heading, a list item, a table cell). A part of a sentence is not enough: it could drop the
        'not' or the 'only on' the sentence turns on. For the same reason an abbreviation ends no sentence."""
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
        return i in self._starts or (self.text[i - 1] == " " and self._stops(i - 1))

    def _closes(self, j):
        if j in self._ends:
            return True
        if self.text[j - 1] in _END:
            return self.text[j] == " " and self._stops(j)
        return self.text[j] in _END and (j + 1 in self._ends or (self.text[j + 1] == " " and self._stops(j + 1)))

    def _stops(self, j):
        """Whether the text up to j ends a sentence."""
        return self.text[j - 1] in _END and not _ABBREVIATION.search(self.text[max(j - 12, 0):j])
