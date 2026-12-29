# ============================================================
# Script:       versions.py
# Purpose:      Compare network OS versions the way vendors write them, and decide whether
#               one version is affected by a CVE record. Handles IOS-XE (17.09.04a),
#               ASA and NX-OS (9.18(3)56), PAN-OS (10.2.7-h3), FortiOS (7.4.2),
#               Junos (21.4R3-S5.4), EOS (4.30.2F), AOS-CX (FL.10.10.1000), ArubaOS-Switch
#               (WC.16.10.0012, with HPE's hardware trains kept apart), ArubaOS (8.10.0.12) and
#               SonicOS (7.0.1-5035, 6.5.4.14-109n).
# Author:       G Talks Tech
# Notes:        Matching follows the CVE JSON 5 "affected" rules (version, lessThan,
#               lessThanOrEqual, changes, defaultStatus). For PAN-OS, Palo Alto's own data
#               is used instead: its list of affected releases (x_affectedList) OR its ranges
#               read per maintenance release (x_per_release). HPE Aruba: x_trains and the End of
#               Maintenance presumption (x_eom_presumed). Prose "X and older versions" entries
#               (SonicWall's CVE.org records) are read as a range. See research/sources.md.
# ============================================================
import re


TRAIN_PREFIX = re.compile(r"^((?:[A-Za-z]{1,3}/)*[A-Za-z]{1,3})\.(?=\d)")
PROSE_OLDER = re.compile(r"^(?:version\s+)?(\d+(?:\.\d+)+(?:-\d+[a-z]?)?)\s+and\s+(?:older|earlier|below|lower|prior)"
                         r"(?:\s+versions?)?\.?$", re.I)
PROSE_CP_LE = re.compile(r"^(R\d+(?:\.\d+)?)\s+(?:with\s+)?(?:Jumbo\s+Hotfix\s+|JHF\s+)?Take\s+(\d+)\s+"
                         r"(?:or|and)\s+(?:below|lower|older|earlier)\.?$", re.I)
PROSE_CP_LT = re.compile(r"^(R\d+(?:\.\d+)?)\s+(?:with\s+)?(?:prior\s+to|below|before)\s+"
                         r"(?:Jumbo\s+Hotfix\s+|JHF\s+)?Take\s+(\d+)\.?$", re.I)
PROSE_CP_NO_JHF = re.compile(r"^(R\d+(?:\.\d+)?)\s+(?:with\s+)?no\s+(?:Jumbo\s+Hotfix|Jumbo|JHF)\.?$", re.I)


def train_prefixes(v):
    """ArubaOS-Switch hardware-train prefixes of a version: 'WC.16.10.0012' -> ['WC'],
    HPE's 'KB/WC/YA.16.11.0012' -> ['KB', 'WC', 'YA']. [] when there is none."""
    m = TRAIN_PREFIX.match(str(v).strip())
    return m.group(1).upper().split("/") if m else []


def tokens(v):
    """Split a version into comparable parts. '17.09.04a' -> (17, 9, 4, 'a')."""
    v = str(v).strip().lower()
    v = TRAIN_PREFIX.sub("", v)                  # platform prefix: FL.10.10.1000, WC.16.10.0012, KB/WC.16.11.0012
    v = re.sub(r"^(pan-os|fortios|junos|eos)\s+", "", v)
    v = re.sub(r"^r(?=\d)", "", v)               # Check Point Gaia: R82 Take 126, R82.10 Take 44
    out = []
    v = re.sub(r"(?<=[a-z])\.(?=[a-z])", "", v)    # IOS-XE 3.x: '03.16.04b.S' is Cisco's '3.16.4bS'
    for t in re.findall(r"\d+|[a-z]+", v):
        out.append(int(t) if t.isdigit() else t)
    return tuple(out)


def _split(v):
    """Leading numbers, then the rest: '4.31.1.1F' -> ((4, 31, 1, 1), ('f',)). Trailing zeros in
    the numeric part are dropped so 7.6 equals 7.6.0."""
    t = tokens(v)
    i = next((n for n, x in enumerate(t) if isinstance(x, str)), len(t))
    num = list(t[:i])
    while len(num) > 1 and num[-1] == 0:
        num.pop()
    return tuple(num), t[i:]


def _key(v):
    # Numbers first (4.31.1.1F > 4.31.1F), then the suffix, where a number sorts before a
    # letter: 17.9.4 < 17.9.4a, 10.2.7 < 10.2.7-h1.
    num, rest = _split(v)
    return (num, tuple((0, x, "") if isinstance(x, int) else (1, 0, x) for x in rest))


def cmp(a, b):
    ka, kb = _key(a), _key(b)
    return (ka > kb) - (ka < kb)


def same(a, b):
    return _split(a) == _split(b)


def _in_train(version, bound):
    """'21.4*' style bound: every release of the 21.4 train."""
    train = tokens(bound.rstrip("*"))
    return tokens(version)[: len(train)] == train


def _open_start(v):
    return str(v).strip() in ("", "0", "*", "n/a", "unspecified")


def _release(v):
    """PAN-OS maintenance release without the hotfix: 10.2.7-h3 -> (10, 2, 7)."""
    t = tokens(v)
    return t[: t.index("h")] if "h" in t else t


def status_per_release(version, entry):
    """Palo Alto's own ranges: {version: 10.2, changes: [{at: 10.2.7-h8, ...}, ...]} list the
    first fixed hotfix of each maintenance release. A version is affected when it is older than
    the fix on its own release, or when its release is older than the newest fixed release
    listed (an older release with no fix of its own never got one).
    Returns None when the entry is for another train."""
    train = tokens(entry.get("version", ""))
    t = tokens(version)
    if not train or t[: len(train)] != train or entry.get("status") != "affected":
        return None
    fixes = [c["at"] for c in entry.get("changes", []) if c.get("status") == "unaffected"]
    if not fixes:
        return "affected"
    rel = _release(version)
    same = [f for f in fixes if _release(f) == rel]
    if same:
        return "affected" if cmp(version, min(same, key=_key)) < 0 else "unaffected"
    newest = max((_release(f) for f in fixes), key=lambda r: _key(".".join(map(str, r))))
    return "affected" if _key(".".join(map(str, rel))) < _key(".".join(map(str, newest))) else "unaffected"


def train(v):
    """The release train: the first two numbers (before a Check Point Jumbo Hotfix take). 'FL.10.13.1090' -> (10, 13),
    '8.10.0.20' -> (8, 10), 'R82 Take 126' -> (82,), 'R82.10 Take 44' -> (82, 10)."""
    t = tokens(v)
    i = t.index("take") if "take" in t else len(t)     # Check Point: the Jumbo Hotfix take is not the train
    return tuple(x for x in t[:i] if isinstance(x, int))[:2]


def from_prose(entry):
    """A CVE 5 entry whose version is prose ('7.0.1-5035 and older versions', SonicWall's CVE.org
    records; 'R82.10 with Jumbo Hotfix Take 43 or below', Check Point's CVE.org records) as a range.
    Other entries are returned as they are."""
    if entry.get("lessThan") or entry.get("lessThanOrEqual"):
        return entry
    raw = str(entry.get("version", "")).strip()
    m = PROSE_OLDER.match(raw)
    if m:
        return {**entry, "version": str(tokens(m.group(1))[0]), "lessThanOrEqual": m.group(1)}
    m = PROSE_CP_LE.match(raw)
    if m:
        rel = "R" + m.group(1)[1:]
        return {**entry, "version": rel, "lessThanOrEqual": f"{rel} Take {int(m.group(2))}"}
    m = PROSE_CP_LT.match(raw)
    if m:
        rel = "R" + m.group(1)[1:]
        return {**entry, "version": rel, "lessThan": f"{rel} Take {int(m.group(2))}"}
    m = PROSE_CP_NO_JHF.match(raw)
    if m:
        rel = "R" + m.group(1)[1:]
        return {**entry, "version": rel, "lessThanOrEqual": f"{rel} Take 0"}
    return entry


def status_in_entry(version, entry):
    """Status ('affected' / 'unaffected') that one CVE 5 versions[] entry gives this version,
    or None when the entry does not cover it. x_trains (ArubaOS-Switch hardware trains, from
    HPE's 'KB/WC/YA.16.11.0012'): a version on another train is not covered."""
    trains = entry.get("x_trains")
    if trains and train_prefixes(version) and not set(train_prefixes(version)) & set(trains):
        return None
    entry = from_prose(entry)
    start = entry.get("version", "")
    upper_lt, upper_le = entry.get("lessThan"), entry.get("lessThanOrEqual")
    status = entry.get("status", "affected")
    if not upper_lt and not upper_le:
        if re.search(r"\.x+$", str(start), re.I):     # Dell style "10.5.6.x": the whole train
            return status if _in_train(version, re.sub(r"\.x+$", "", start, flags=re.I)) else None
        return status if same(version, start) else None
    if not _open_start(start) and cmp(version, start) < 0:
        return None
    for bound, ok in ((upper_lt, lambda c: c < 0), (upper_le, lambda c: c <= 0)):
        if not bound or bound == "*":
            continue
        if bound.endswith("*"):
            if not (_in_train(version, bound) or cmp(version, bound.rstrip("*")) < 0):
                return None
        elif not ok(cmp(version, bound)):
            return None
    for ch in sorted(entry.get("changes", []), key=lambda c: _key(c["at"])):
        if cmp(version, ch["at"]) >= 0:
            status = ch["status"]
    return status


def affected_by(version, affected_blocks, product_regex):
    """Return (state, product) where state is 'affected', 'unaffected' or 'unknown'.
    affected_blocks: the CNA 'affected' list from a CVE 5 record (plus our x_affectedList, and
    x_listed: the releases the vendor's list covers; one it skips, other than a newer one, is 'unknown')."""
    rx = re.compile(product_regex, re.I)
    seen_product, unlisted = None, False
    for blk in affected_blocks:
        if not rx.search(blk.get("product", "")):
            continue
        listed = blk.get("x_affectedList")
        if not (listed or blk.get("x_per_release") or blk.get("defaultStatus")
                or any(_informative(e) for e in blk.get("versions", []))):
            continue    # only placeholders ('n/a', 'unspecified'): says nothing about this version
        seen_product = blk.get("product")
        if listed and any(same(version, x) for x in listed):
            return "affected", seen_product
        if blk.get("x_per_release"):
            st = [status_per_release(version, e) for e in blk.get("versions", [])]
            if "affected" in st:
                return "affected", seen_product
            continue
        if listed:
            continue
        result = None
        for entry in blk.get("versions", []):
            st = status_in_entry(version, entry)
            if st is not None:
                result = st
                if st == "affected":
                    break
        if result == "affected":
            return "affected", seen_product
        if result is None and (blk.get("defaultStatus") == "affected" or eom_presumed(version, blk)):
            return "affected", seen_product
        on = [train(r) for r in blk.get("x_listed") or []]
        if on and result is None and train(version) not in on and train(version) < max(on):
            unlisted = True     # the vendor's list skips this release: it says nothing about it
    if seen_product and not unlisted:
        return "unaffected", seen_product
    return "unknown", None


_PLACEHOLDER = ("", "0", "*", "n/a", "na", "unspecified", "unknown", "-")


def _informative(entry):
    """True when a versions[] entry names a real release or bound. A block of placeholders only
    ('n/a', 'unspecified') must leave the product unknown, never unaffected (review 2026-12-05)."""
    return any(str(entry.get(k, "")).strip().lower() not in _PLACEHOLDER
               for k in ("version", "lessThan", "lessThanOrEqual")) or bool(entry.get("changes"))


def eom_presumed(version, blk):
    """HPE Aruba: 'software versions that have reached End of Maintenance are presumed to be
    affected'. The advisory lists only the trains still maintained (x_maintained); a version on
    another train of the same major version, older than the newest train this CVE affects
    (x_newest_train), is presumed affected. A newer train, or another major version (an AOS-8
    controller for an AOS-10-only CVE), is not."""
    if not blk.get("x_eom_presumed"):
        return False
    t, newest = train(version), tuple(blk.get("x_newest_train") or ())
    listed = {tuple(x) for x in blk.get("x_maintained", [])}
    return len(t) == 2 and len(newest) == 2 and t[0] == newest[0] and t not in listed and t < newest


def affected_only_by_eom(version, affected_blocks, product_regex):
    """True when the affected call on this version rests only on HPE's End of Maintenance
    presumption (eom_presumed), not on a listed range."""
    rx = re.compile(product_regex, re.I)
    blocks = [b for b in affected_blocks if rx.search(b.get("product", ""))]
    if not any(eom_presumed(version, b) for b in blocks):
        return False
    return not any(status_in_entry(version, e) == "affected" for b in blocks for e in b.get("versions", []))


def _entry_text(e):
    """One CVE 5 versions[] entry in words: '17.9.1 to before 17.9.5', '10.5.6.x', 'up to 7.0.1-5035'."""
    e = from_prose(e)
    start, lt, le = str(e.get("version", "")).strip(), e.get("lessThan"), e.get("lessThanOrEqual")
    head = "" if _open_start(start) else start
    if lt and lt != "*":
        txt = f"{head} to before {lt}" if head else f"before {lt}"
    elif le and le != "*":
        txt = f"{head} to {le}" if head else f"up to {le}"
    elif lt or le:
        txt = f"{head} and later" if head else "every release"
    else:
        txt = head or "every release"
    fixed = [c["at"] for c in e.get("changes", []) if c.get("status") == "unaffected" and c.get("at")]
    if fixed:
        txt += f" (fixed in {', '.join(fixed[:3])}{', ...' if len(fixed) > 3 else ''})"
    if e.get("x_trains"):
        txt = f"{'/'.join(e['x_trains'])} {txt}"
    return txt


def _placeholder(e):
    """An entry that names no release ('N/A' with no bounds): it says nothing about a version."""
    return str(e.get("version", "")).strip().lower() in ("n/a", "na", "unspecified", "") \
        and not e.get("lessThan") and not e.get("lessThanOrEqual")


def ranges_text(affected_blocks, product_regex, version=None, limit=6):
    """The affected ranges a record gives the platform's product, in words, for the proof of a
    version rule-out: 'Cisco IOS XE Software: 17.9.1 to before 17.9.5; 17.12.1'. When there are
    more than limit, only those on the running version's train are shown, up to 4 x limit ('182
    affected entries; on the 17.9 train: 17.9.1; ...'): they are what shows the version is left out.
    '' when the record lists none for the product."""
    rx = re.compile(product_regex, re.I)
    mine = train(version) if version else ()
    parts = []
    for blk in affected_blocks or []:
        if not rx.search(blk.get("product", "")):
            continue
        listed = blk.get("x_affectedList")
        rs = [(str(x), str(x)) for x in listed] if listed else \
            [(str(e.get("version", "")), _entry_text(e)) for e in blk.get("versions", [])
             if e.get("status", "affected") == "affected" and not _placeholder(e)]
        rs = list(dict.fromkeys(rs))
        texts = [t for _, t in rs]
        if len(texts) > limit and mine:
            near = [t for s, t in rs if train(s) == mine]
            label = ".".join(map(str, mine))
            cap = limit * 4     # the train's entries are the proof: show most of them
            texts = ([f"{len(rs)} affected entries; on the {label} train: {'; '.join(near[:cap])}"
                      + (f" (+{len(near) - cap} more)" if len(near) > cap else "")] if near else
                     [f"{len(rs)} affected entries, none on the {label} train"])
        elif len(texts) > limit:
            texts = texts[:limit] + [f"(+{len(rs) - limit} more)"]
        if blk.get("defaultStatus") == "affected":
            texts.append("every release not listed as unaffected")
        if texts:
            parts.append(f"{blk.get('product')}: {'; '.join(texts)}")
    return " | ".join(dict.fromkeys(parts))


def cpe_ranges_text(cpe_matches, cpe_prefixes, limit=6):
    """NVD's vulnerable CPE matches for the platform in words: 'from 21.4 to before 21.4R3-S5'."""
    rs = []
    for m in cpe_matches or []:
        parts = m.get("criteria", "").split(":")
        if len(parts) < 6 or f"{parts[3]}:{parts[4]}" not in cpe_prefixes or not m.get("vulnerable", True):
            continue
        lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
        hi_lt, hi_le = m.get("versionEndExcluding"), m.get("versionEndIncluding")
        if not (lo or hi_lt or hi_le):
            rs.append(parts[5] if parts[5] not in ("*", "-") else "every release")
            continue
        txt = f"from {lo}" if lo else ""
        txt += (f" to before {hi_lt}" if hi_lt else f" to {hi_le}" if hi_le else " and later")
        rs.append(txt.strip())
    rs = list(dict.fromkeys(rs))
    if not rs:
        return ""
    more = f" (+{len(rs) - limit} more)" if len(rs) > limit else ""
    return f"NVD CPE: {'; '.join(rs[:limit])}{more}"


def fix_points(affected_blocks, product_regex, cpe_matches=(), cpe_prefixes=()):
    """The releases a record names where an affected range ends: the lessThan bound of an affected
    entry, an 'unaffected' change, NVD's versionEndExcluding. Wildcard bounds (21.1*) name no
    release and are left out; a bound listing several releases gives each. Each is only a
    candidate: whether it really fixes a CVE is asked of that CVE's own version data (the
    caller's job)."""
    rx = re.compile(product_regex, re.I)
    out = []
    for blk in affected_blocks or []:
        if not rx.search(blk.get("product", "")):
            continue
        for e in blk.get("versions", []):
            if e.get("status", "affected") == "affected" and e.get("lessThan") and "*" not in e["lessThan"]:
                out.append(e["lessThan"])
            out += [c["at"] for c in e.get("changes", []) if c.get("status") == "unaffected" and c.get("at")]
    for m in cpe_matches or []:
        parts = m.get("criteria", "").split(":")
        if len(parts) >= 6 and f"{parts[3]}:{parts[4]}" in cpe_prefixes and m.get("versionEndExcluding"):
            out.append(m["versionEndExcluding"])
    # Juniper writes one bound as several releases: "22.4R2-S2, 22.4R3"
    return list(dict.fromkeys(r.strip() for x in out for r in str(x).split(",") if r.strip()))


def first_per_train(releases):
    """The earliest of the releases on each release train, oldest train first."""
    per = {}
    for r in releases:
        t = train(r)
        if t not in per or cmp(r, per[t]) < 0:
            per[t] = r
    return [per[t] for t in sorted(per)]


def fits_hardware(release, running, lock=None, named=()):
    """False when the vendor's version numbers show that release is built for other hardware than the
    device on running. lock is the platform's hardware_lock setting. None: the numbers say nothing about
    hardware. 'major' (SonicOS): each hardware generation has its own major version. 'letters'
    (ArubaOS-Switch): 'WB.16.10.0024' is for WB switches only. A release HPE writes without hardware
    letters ('16.11.0032') fits on the running train, or on a train where another release in named
    lists this device's letters: 16.11 was never built for K, KA or RA switches."""
    if lock == "major":
        return tokens(release)[:1] == tokens(running)[:1]
    mine = set(train_prefixes(running))
    if lock != "letters" or not mine or mine & set(train_prefixes(release)):
        return True
    if train_prefixes(release):
        return False
    return train(release) == train(running) or any(
        train(r) == train(release) and mine & set(train_prefixes(r)) for r in named)


def clears(release, fixed):
    """True when this release is at or past a fixed release on its own train. fixed: one CVE's
    first fixed release per train."""
    return any(train(f) == train(release) and cmp(release, f) >= 0 for f in fixed or [])


def upgrade_target(running, fixed, support=None, cleared=None):
    """One release that fixes every CVE that has a fixed release, never older than the running one.

    fixed: {CVE: its first fixed release per train ([] or None when the advisory data names none)}.
    support: release -> 'supported', 'past' (no more security fixes) or None (not known).
    cleared: optional (cve, release) -> bool, evidence for a candidate release on a train that
    fixed[cve] does not name (never overrides a same-train fixed release).
    The candidates are the fixed releases themselves; the earliest one that clears every CVE wins,
    on a train still receiving security fixes (or the running train, when its end is not known)
    before one not known, before one past its end.
    Returns {target, options (every train's earliest clearing release), no_fix (CVEs with no fixed
    release newer than the running one)}. target is None when no single release clears them all."""
    support = support or (lambda r: None)
    newer = {c: [r for r in (rs or []) if cmp(r, running) > 0] for c, rs in fixed.items()}
    no_fix = sorted(c for c, rs in newer.items() if not rs)
    with_fix = {c: rs for c, rs in newer.items() if rs}
    pool = list(dict.fromkeys(r for rs in with_fix.values() for r in rs))

    def fixes(r, c, rs):
        if any(train(f) == train(r) for f in rs):
            return clears(r, rs)
        return bool(cleared(c, r)) if cleared else False

    options = first_per_train([r for r in pool if all(fixes(r, c, rs) for c, rs in with_fix.items())]) \
        if with_fix else []
    rank = {"supported": 0, None: 1, "past": 2}

    def order(r):
        s = support(r)
        # the running train with no known end is as good as a supported one: no needless train jump
        return (0 if s is None and train(r) == train(running) else rank.get(s, 1), _key(r))
    target = min(options, key=order) if options else None
    return {"target": target, "options": options, "no_fix": no_fix}


def affected_by_cpe(version, cpe_matches, cpe_prefixes):
    """Fallback on NVD configurations when the CNA record has no usable version data.
    cpe_matches: list of NVD cpeMatch dicts (vulnerable=true)."""
    for m in cpe_matches:
        parts = m.get("criteria", "").split(":")
        if len(parts) < 6 or f"{parts[3]}:{parts[4]}" not in cpe_prefixes or not m.get("vulnerable", True):
            continue
        exact = parts[5]
        bounds = [k for k in ("versionStartIncluding", "versionStartExcluding",
                              "versionEndIncluding", "versionEndExcluding") if k in m]
        if exact not in ("*", "-") and not bounds:
            if same(version, exact):
                return "affected"
            continue
        ok = True
        if "versionStartIncluding" in m:
            ok &= cmp(version, m["versionStartIncluding"]) >= 0
        if "versionStartExcluding" in m:
            ok &= cmp(version, m["versionStartExcluding"]) > 0
        if "versionEndIncluding" in m:
            ok &= cmp(version, m["versionEndIncluding"]) <= 0
        if "versionEndExcluding" in m:
            ok &= cmp(version, m["versionEndExcluding"]) < 0
        if ok and bounds:
            return "affected"
    return "unaffected" if cpe_matches else "unknown"
