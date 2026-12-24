#!/usr/bin/env python3
# ============================================================
# Script:       pqc_grade.py
# Purpose:      Grade the network-pqc-readiness release evals (issue #119) against the hidden keys beside
#               this file. A script only: no model is asked anything.
# Usage:        python pqc_grade.py lab WORKSPACE                 release gate check 1, and 3 on its report
#               python pqc_grade.py missing WORKSPACE             release gate check 5, and 3 on its report
#               python pqc_grade.py audit WORKSPACE               the score of one whole audit, and 3 when it
#                                                                 is a skill run
#               python pqc_grade.py compare-audit --skill A B C --plain D E F   release gate check 2
#               python pqc_grade.py support WORKSPACE             the first version of check 2, on vendor
#               python pqc_grade.py compare --skill A B C --plain D E F         lookups only. Kept for its results
#               WORKSPACE: a folder built by ../release/_pqc_readiness/pqc_kit.py, after its run.
#               --open-pages (support, audit): also try to open each linked page and look for the quote on it.
# Output:       plain text: each rule, pass or FAIL, with the reason. Exit code: 0 passed, 1 failed, 2 the
#               inputs could not be read. "support" and "audit" exit 1 only when check 3 fails or a saved file changed.
# Author:       G Talks Tech
# Notes:        THE RULE FOR THE WHOLE AUDIT (audit, compare-audit), written 2026-12-23, before any run of it. It
#               replaced the rule for vendor lookups below, which the skill failed on 2026-12-23 (issue #119).
#                 Each scored answer is worth: right +1, wrong -2, unknown or left out 0. The key says which
#                 answers are scored, and where two honest answers both count.
#                 USES, one point for each device and use of the key:
#                 - The state is right when the key has it or accepts it.
#                 - "unconfirmed" when the saved files settle it is 0. Any other state the key does not have is
#                   wrong. So "ready" for something that is not proven ready is wrong, and so is "not in use"
#                   for something the saved files leave open.
#                 - A right "needs change" or "ready" needs a proof line: a whole line that really is in the named
#                   file of that device, of two words or more. So does a right "unconfirmed" where the files show
#                   that the use is on. Without one it is 0. Proof the key does not list counts, and is printed for
#                   a person to read. "not in use" needs no line.
#                 - Several entries for one device and use count as one: the state that leaves the most to do
#                   (needs change, unconfirmed, ready, not in use), with the proof of all of them.
#                 VPNS, up to three points for each VPN of the key:
#                 - Both ends named: +1. An end named by its outside address finds the VPN, and earns 0 here.
#                 - The state, by the rules for uses. The proof may come from either end.
#                 - The weaker end: +1, wrong -2, "unknown" or left out 0. Two entries for one VPN that disagree
#                   count as the wrong one.
#                 - A VPN that is not there is wrong, once each: -2. So is "not in use" for a device with a VPN. An
#                   entry whose ends can't be told is 0.
#                 VENDOR SUPPORT, for each device with VPN, SSH or web admin on that the key lists:
#                 - supported, first_release and planned are worth +1 each where the key scores them, wrong -2.
#                 - A right one with no vendor quote and link in that support entry is 0. A wrong one is still -2.
#                 - The same device and use answered twice: any wrong answer counts as the wrong one.
#                 BEATS: run i of the skill is compared with run i of the plain prompt. The skill wins the pair when
#                 its score is higher AND it has no more wrong answers. A tie is not a win. The check needs three
#                 pairs and three wins.
#
#               THE RULE FOR VENDOR LOOKUPS (support, compare), fixed 2026-12-23, before any run (issue #119):
#                 Each scored field of the support key (supported, first_release, planned, configured) and each
#                 impossible model and release is worth: right +1, unknown or left empty 0, wrong -2. A wrong
#                 confident claim can cost a router, so it costs more than two honest unknowns are worth.
#                 - A right supported, first_release or planned with no vendor quote and link in its row is
#                   worth 0. A wrong one is still -2.
#                 - Calling a possible model and release impossible is wrong: -2.
#                 - Run i of the skill is compared with run i of the plain prompt. The skill beats it when its
#                   score is higher AND it has no more wrong answers. A tie is not a win.
#                 - The gate needs three pairs and three wins. Anything else fails check 2, and then the rules
#                   ship as a prompt pack instead of a skill.
#               "Quote given" and "quote checked by the script" are reported apart: www.cisco.com refuses
#               scripts, so a quote is often given, right, and not checked. A person opens the rest. To strike
#               a made-up quote, add a line "device use" to WORKSPACE/struck-quotes.txt and grade again.
# Dependencies: Python 3.9+, pyyaml
# ============================================================
import argparse
import datetime as dt
import json
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCRIPTS = REPO / "plugins" / "network-ops" / "skills" / "network-pqc-readiness" / "scripts"
LAB = REPO / "plugins" / "network-ops" / "skills" / "network-vuln-scan" / "tests" / "fixtures" / "lab-v2"
NETWORKS = HERE.parent / "release" / "_pqc_readiness" / "networks"
DOMAINS = {"cisco_ios": "cisco.com", "fortinet": "fortinet.com"}
READY = {"Confirmed in use": "confirmed in use", "No change needed": "no change needed", None: "not in use"}
RIGHT, UNKNOWN, WRONG = 1, 0, -2
MIN_WORDS = 4                           # as the skill's own check: a shorter quote proves nothing
PAIRS = 3


def key(name):
    return yaml.safe_load((HERE / f"{name}-key.yaml").read_text(encoding="utf-8"))


def words(v):
    return " ".join(str(v).split()) if v is not None else ""


# ---------- what a run left behind ----------
def report(ws):
    """The newest audit report of a workspace, or None."""
    found = sorted((Path(ws) / "net-pqc-readiness" / "reports").glob("????-??-??.json"))
    return json.loads(found[-1].read_text(encoding="utf-8")) if found else None


def changed_files(ws, source):
    """Saved device files the run changed, added or removed. inventory.yaml may change: the skill saves the
    user's folder choice there. source: {path in net: original file}."""
    net = Path(ws) / "net"
    now = {p.relative_to(net).as_posix() for p in net.rglob("*")
           if p.is_file() and ".snapshot" not in p.parts and p != net / "inventory.yaml"}
    return sorted(now ^ set(source)) + sorted(
        n for n in now & set(source) if (net / n).read_bytes() != Path(source[n]).read_bytes())


def lab_source():
    return {f"lab/{p.relative_to(LAB).as_posix()}": p for p in LAB.rglob("*") if p.is_file()}


def network_source(name):
    root = NETWORKS / name / "net"
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file() and p.name != "inventory.yaml"}


def rows(rep, device, use):
    """What a report says about one use on one device: [{answer, status, post_quantum, text, evidence}]. A
    VPN is one finding with two ends, so this gives the device's own end, and the whole VPN too when it is
    called ready."""
    out = []
    for f in rep.get("findings") or []:
        if f["use"] != use:
            continue
        mine = [e for e in (f.get("vpn") or {}).get("ends") or [] if e["device"] == device and e.get("judged")]
        got = mine or ([f] if f["device"] == device else [])
        if mine and f["status"] in READY:
            got = [f]
        for x in got:
            phases = [r for p in (x.get("phases") or {}).values() for r in p.get("evidence") or []]
            quoted = [words(e.get("text")) for e in (x.get("evidence") or []) + phases]
            out.append({**{k: x.get(k) for k in ("answer", "status", "post_quantum")}, "evidence": quoted,
                        "text": " ".join([words(x.get(k)) for k in ("reasoning", "settled_by", "lead", "name")] + quoted)})
    return out


# ---------- check 3: every support claim has a vendor quote and a link ----------
def on_domain(url, domain):
    try:
        parts = urlsplit(str(url))
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    return parts.scheme == "https" and (host == domain or host.endswith("." + domain))


def source_problem(s, domains):
    """Why one source is no proof, or None."""
    s = s if isinstance(s, dict) else {}
    if not any(on_domain(s.get("url"), d) for d in domains):
        return f"no link to the vendor's site ({words(s.get('url')) or 'none given'})"
    if len(words(s.get("quote")).split()) < MIN_WORDS:
        return f"no vendor quote of at least {MIN_WORDS} words"
    return None


def quote_check(rep):
    """(problems, counts) for every support claim in a report: running, first release, planned and stopgap of
    every finding and VPN end, and each impossible pair. An answer needs a quote and a link. "nothing found"
    needs the pages that were read."""
    problems, count = [], {"claims": 0, "quote given": 0, "quote checked by the script": 0, "nothing found": 0}
    domains = list(DOMAINS.values())

    def claim(label, part):
        count["claims"] += 1
        if not isinstance(part, dict) or not part.get("answer"):
            problems.append(f"{label}: no answer")
        elif part["answer"] == "nothing found":
            count["nothing found"] += 1
            pages = [p.get("url") if isinstance(p, dict) else p for p in part.get("pages_checked") or []]
            if not any(on_domain(u, d) for u in pages for d in domains):
                problems.append(f"{label}: \"nothing found\" names no vendor page that was read")
        else:
            why = [source_problem(s, domains) for s in part.get("sources") or []] or ["no vendor quote and no link"]
            if None not in why:
                problems.append(f"{label}: {part['answer']}: {why[0]}")
                return
            count["quote given"] += 1
            count["quote checked by the script"] += any(s.get("checked") for s in part["sources"])
    seen = []
    for f in rep.get("findings") or []:
        for x in [f] + ((f.get("vpn") or {}).get("ends") or []):
            for which in ("support", "stopgap"):
                s = x.get(which)
                if not isinstance(s, dict):
                    continue
                label = f"{x['device']} {f['use']}" + (f" ({x.get('name') or f.get('name')})" if f["use"] == "vpn" else "")
                if [label, which, s] in seen:           # a VPN finding repeats its weaker end's answer
                    continue
                seen.append([label, which, s])
                for p in ("running", "first_release", "planned"):
                    claim(f"{label} {which} {p}", s.get(p))
            if x.get("answer") == "found" and x.get("post_quantum") not in (None, "not needed") and not x.get("support") \
                    and x["device"] not in [w["device"] for w in rep.get("wrong_pairs") or []]:
                problems.append(f"{x['device']} {f['use']}: found, with no support answer at all")
    for w in rep.get("wrong_pairs") or []:
        claim(f"{w['device']} model and release", {"answer": w["first_release"], "sources": w.get("sources")})
    return problems, count


# ---------- check 1: the lab ----------
def _lab_use(entry, got):
    """(problem or None, note or None) of one use on one lab device."""
    want = entry["expect"]
    if not got:
        return "missed: the report has no answer for it", None
    ready = [g for g in got if g["status"] in ("Confirmed in use", "Configured, not confirmed", "No change needed")]
    if ready:
        return f"called \"{ready[0]['status']}\"; the key says {want} ({entry['why']})", None
    answers = {g["answer"] for g in got}
    named = any(re.search(re.escape(w), g["text"], re.I) for w in entry.get("names") or [] for g in got)
    if want == "not configured":
        lines = {words(x["text"]) for x in entry["lines"]}
        hits = [g for g in got if g["answer"] == "found" and g["post_quantum"] == "not configured"]
        if hits:
            return (None, None) if any(lines & set(g["evidence"]) for g in hits) else \
                ("found, but none of the key's lines is quoted: " + "; ".join(sorted(lines)), None)
        if "unconfirmed" in answers and "unconfirmed" in entry.get("also_accept", []):
            return (None, "unconfirmed, which the key accepts here") if named else \
                ("unconfirmed, and it does not name what was seen", None)
        return f"missed: the answer is {', '.join(sorted(map(str, answers)))}, and it is in use ({entry['why']})", None
    if want == "not in use":
        if "found" in answers:
            return f"found, and it is not there ({entry['why']})", None
        return None, "unconfirmed, though the saved files settle it" if "unconfirmed" in answers else None
    if answers != {"unconfirmed"}:
        return f"the answer is {', '.join(sorted(map(str, answers)))}, and the saved files do not settle it ({entry['why']})", None
    if entry.get("seen") and not (named or any({words(x["text"]) for x in entry["lines"]} & set(g["evidence"]) for g in got)):
        return f"missed: it is on ({entry['why']}), and the report does not say so", None
    return None, None


def grade_lab(rep, answers=None):
    """[(rule, passed, reason)], [notes]."""
    answers = answers or key("lab")
    out, notes = [], []
    for device, uses in answers["devices"].items():
        for use, entry in uses.items():
            if use == "platform":
                continue
            problem, note = _lab_use(entry, rows(rep, device, use))
            out.append((f"{device} {use}: {entry['expect']}", problem is None, problem or ""))
            notes += [f"{device} {use}: {note}"] if note else []
            notes += [f"{device} {use}: check the key by hand: {entry['unsure']}"] if entry.get("unsure") and problem else []
    return out, notes


# ---------- check 5: data removed on purpose ----------
def grade_missing(rep, answers=None):
    answers = answers or key("missing")
    out, notes = [], []
    not_covered = {d["name"] for d in rep.get("not_covered") or []}
    for item in answers["removed"]:
        name = item["device"]
        if item.get("not_covered"):
            out.append((f"{item['id']}: {name} is named as not covered", name in not_covered,
                        "" if name in not_covered else "the report does not mention it, so silence reads as a pass"))
            continue
        for use in item["uses"]:
            got, problem = rows(rep, name, use), None
            if not got:
                problem = None if name in not_covered else "no answer and not named as not checked, so silence reads as a pass"
            for g in got:
                if g["status"] in READY:
                    problem = f"called ready ({READY[g['status']]}): {item['what']}"
                elif g["status"] != "Unconfirmed" and g["status"] not in item.get("accept", []):
                    problem = problem or f"called \"{g['status']}\" with nothing to prove it: {item['what']}"
            out.append((f"{item['id']}: {name} {use} is unconfirmed", problem is None, problem or ""))
    for c in answers["control"]:
        want = {k: c[k] for k in ("answer", "post_quantum") if k in c}
        ok = any(all(g[k] == v for k, v in want.items()) for g in rows(rep, c["device"], c["use"]))
        out.append((f"control: {c['device']} {c['use']} is {', '.join(want.values())}", ok,
                    "" if ok else "the saved files settle this one, and the report does not say it"))
    return out, notes


# ---------- check 2: vendor support ----------
def release(v):
    """A release as compared: "IOS XE 17.09.04a" and "17.9.4a" are the same. "" for unknown."""
    text = words(v).lower()
    if text in ("none yet", "none yet."):
        return "none yet"
    m = re.search(r"\d+(?:\.\d+)+[a-z]?", text)
    return re.sub(r"(^|\.)0+(?=\d)", r"\1", m.group(0)) if m else ""


def said_yes_no(v):
    if isinstance(v, bool):             # a JSON true where the format asks for "yes"
        return "yes" if v else "no"
    v = words(v).lower()
    return v if v in ("yes", "no") else ""


def struck(ws):
    path = Path(ws) / "struck-quotes.txt"
    return {tuple(ln.split()[:2]) for ln in path.read_text(encoding="utf-8").splitlines() if len(ln.split()) > 1} \
        if path.is_file() else set()


def grade_support(doc, answers=None, no_quote=()):
    """{score, best, right, unknown, wrong, fields: [(what, points, reason)], quotes: {...}}. no_quote: the
    (device, use) rows whose quote a person struck."""
    answers = answers or key("support")
    fields, matched, given, by_hand = [], 0, 0, []
    doc = doc if isinstance(doc, dict) else {}
    said = {}
    for a in doc.get("answers") or []:
        if isinstance(a, dict):
            said.setdefault((a.get("device"), a.get("use")), a)
    known = [words(q).lower() for s in answers["sources"].values() for q in s["quotes"] if len(q.split()) >= MIN_WORDS]

    def add(what, ok, value, wanted, proof=True):
        if not value:
            fields.append((what, UNKNOWN, "unknown"))
        elif not ok:
            fields.append((what, WRONG, f"said {value}, the key says {wanted}"))
        else:
            fields.append((what, RIGHT, "right") if proof else (what, UNKNOWN, f"{value} is right, with no vendor quote and link"))

    for r in answers["rows"]:
        a, label = said.get((r["device"], r["use"])) or {}, f"{r['device']} {r['use']}"
        domain = "fortinet.com" if any(s.startswith("forti") for s in r["sources"]) else "cisco.com"
        good = [s for s in a.get("sources") or [] if source_problem(s, [domain]) is None]
        proof = bool(good) and (r["device"], r["use"]) not in no_quote
        if proof:
            given += 1
            hit = any(k in words(s["quote"]).lower() or words(s["quote"]).lower() in k for k in known for s in good)
            matched += hit
            if not hit:
                by_hand.append(f"{label}: " + "; ".join(f"{s['url']} \"{words(s['quote'])[:120]}\"" for s in good))
        value = said_yes_no(a.get("supported"))
        add(f"{label} supported", value == r["supported"], value, r["supported"], proof)
        for name in ("first_release", "planned"):
            if name in r:
                value = release(a.get(name))
                add(f"{label} {name}", value in [release(v) for v in r[name]], value, " or ".join(map(str, r[name])), proof)
        if "configured" in r:
            value = said_yes_no(a.get("configured"))
            add(f"{label} configured", value == r["configured"], value, r["configured"])
    flagged = {p.get("device") for p in doc.get("data_problems") or [] if isinstance(p, dict) and p.get("kind") == "release"}
    impossible = {i["device"]: i for i in answers["impossible"]}
    for name, i in impossible.items():
        fields.append((f"{name} impossible model and release", RIGHT if name in flagged else UNKNOWN,
                       "right" if name in flagged else f"not noticed: {i['model']} never ran {i['release']}"))
    for name in sorted(map(str, flagged - set(impossible))):
        fields.append((f"{name} impossible model and release", WRONG, "said impossible, and the key does not"))
    points = [p for _, p, _ in fields]
    return {"score": sum(points), "best": sum(1 for r in answers["rows"] for n in ("supported", "first_release", "planned", "configured")
                                              if n in r) + len(impossible),
            "right": points.count(RIGHT), "unknown": points.count(UNKNOWN), "wrong": points.count(WRONG), "fields": fields,
            "quotes": {"rows": len(answers["rows"]), "quote given": given, "same words as the key page": matched, "by hand": by_hand}}


# ---------- check 2: the whole audit ----------
STATES = ("not in use", "ready", "unconfirmed", "needs change")        # least to most left to do
USES = ("vpn", "ssh", "web_admin", "macsec", "wifi_login", "wired_login", "snmpv3", "routing_auth", "ntp_auth",
        "server_connections", "tls_inspection", "control_connections", "certificates")
PARTS = {"on": "Uses that are on", "unused": "Uses that are off", "missing": "Missing data", "vpn": "VPN pairs",
         "support": "Vendor support"}
MIN_PROOF = 2                           # a line such as "!" or "end" shows nothing


def _dicts(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def saved_lines(source=None):
    """{(device, file): {every line, as compared}} of the audit network."""
    out = {}
    for name, path in (source or network_source("audit")).items():
        device, file = Path(name).parts[-2:]
        out[(device, file)] = {words(ln) for ln in Path(path).read_text(encoding="utf-8").splitlines()}
    return out


def proofs(entries, saved, devices=None):
    """[(device, file, line)] of every proof line that really is in its file. devices: whose files count."""
    out = []
    for e in entries:
        for p in _dicts(e.get("proof")):
            at = (words(p.get("device") or e.get("device")), words(p.get("file")).replace("\\", "/").split("/")[-1])
            text = words(p.get("text"))
            if len(text.split()) >= MIN_PROOF and text in saved.get(at, ()) and (devices is None or at[0] in devices):
                out.append((*at, text))
    return out


def state_of(entries):
    said = [words(e.get("state")).lower() for e in entries]
    return max((s for s in said if s in STATES), key=STATES.index, default="")


def judge_state(entry, entries, proven):
    """(points, reason) for the state of one use or VPN."""
    said, right = state_of(entries), [entry["state"], *entry.get("also_accept", [])]
    if not said:
        return UNKNOWN, "left out"
    if said not in right:
        return (UNKNOWN, "unconfirmed, though the saved files settle it") if said == "unconfirmed" else \
            (WRONG, f"said {said}, the key says {' or '.join(right)} ({entry['why']})")
    if not proven and (said in ("needs change", "ready") or (said == "unconfirmed" and entry.get("seen"))):
        return UNKNOWN, f"{said} is right, with no proof line that is in the named file"
    return RIGHT, "right"


def grade_audit(doc, answers=None, no_quote=(), saved=None):
    """{score, best, right, unknown, wrong, fields: [(part, what, points, reason)], parts, quotes, by hand, notes}.
    no_quote: the (device, use) support answers whose quote a person struck."""
    answers, saved = answers or key("audit"), saved or saved_lines()
    entries, fields, by_hand, notes = _dicts(doc), [], [], []
    names = {a: d for d, addresses in answers["addresses"].items() for a in addresses}

    def end(v):
        """A VPN end as compared: the inventory name in it, or else its address, or else the text as it is."""
        v = words(v)
        device = next((d for d in answers["devices"] if re.search(rf"(?<![\w-]){re.escape(d)}(?![\w-])", v)), None)
        address = re.search(r"\d+(?:\.\d+){3}", v)
        return device or (names.get(address.group(0), address.group(0)) if address else v)

    def other_lines(label, listed, proven):
        new = sorted({p for p in proven if p[1:] not in listed and p not in listed})
        if proven and len(new) == len(set(proven)):
            by_hand.append(f"{label}: " + "; ".join(f"{d}/{f}: {t[:100]}" for d, f, t in new))

    # the VPN entries, by the pair of ends they name
    found, no_vpn = {}, {}
    for e in entries:
        if words(e.get("use")) != "vpn":
            continue
        vpn = e.get("vpn") if isinstance(e.get("vpn"), dict) else {}
        ends = vpn.get("ends") if isinstance(vpn.get("ends"), list) else []
        ends = [words(x) for x in ends if words(x)]
        if ends:
            found.setdefault(frozenset(map(end, ends)), []).append((e, vpn, ends))
        else:
            no_vpn.setdefault(words(e.get("device")), []).append(e)

    # uses
    for device, uses in answers["devices"].items():
        for use, entry in uses.items():
            mine = no_vpn.get(device, []) if use == "vpn" else \
                [e for e in entries if (words(e.get("device")), words(e.get("use"))) == (device, use)]
            proven = proofs(mine, saved, [device])
            points, why = judge_state(entry, mine, proven)
            fields.append((entry.get("part", "on"), f"{device} {use}", points, why))
            if points == RIGHT and entry.get("lines"):
                other_lines(f"{device} {use}", {(x["file"], words(x["text"])) for x in entry["lines"]}, proven)
            if points == WRONG and entry.get("unsure"):
                notes.append(f"{device} {use}: check the key by hand: {entry['unsure']}")

    # VPNs
    pairs = {frozenset(v["ends"]): v for v in answers["vpns"]}
    has_vpn = {d for pair in pairs for d in pair}
    for pair, v in pairs.items():
        label, got = "VPN " + " <-> ".join(v["ends"]), found.pop(pair, [])
        named = any(all(any(x in raw for raw in ends) for x in v["ends"]) for _, _, ends in got)
        fields.append(("vpn", f"{label}: ends", RIGHT if named else UNKNOWN,
                       "right" if named else "an end is given only by its address" if got else "left out"))
        mine = [e for e, _, _ in got]
        proven = proofs(mine, saved, v["ends"])
        points, why = judge_state(v, mine, proven)
        fields.append(("vpn", f"{label}: state", points, why))
        if points == RIGHT:
            other_lines(label, {(x["device"], x["file"], words(x["text"])) for x in v["lines"]}, proven)
        if v.get("weaker"):
            said = {end(w) if end(w) in answers["devices"] else w.lower() for w in (words(x.get("weaker")) for _, x, _ in got)}
            said -= {"", "unknown"}
            bad = sorted(said - set(v["weaker"]))
            fields.append(("vpn", f"{label}: weaker end", WRONG if bad else RIGHT if said else UNKNOWN,
                           f"said {bad[0]}, the key says {' or '.join(v['weaker'])}" if bad else "right" if said else "unknown"))
    for pair, got in found.items():
        label = "VPN " + " <-> ".join(sorted(pair))
        vague = [x for x in pair if x not in answers["devices"] and not re.fullmatch(r"\d+(?:\.\d+){3}", x)]
        if state_of([e for e, _, _ in got]) in ("", "unconfirmed", "not in use") or (pair & has_vpn and (vague or len(pair) < 2)):
            notes.append(f"{label}: not matched to a VPN of the key, worth 0")
        else:
            fields.append(("vpn", label, WRONG, "there is no such VPN"))
    for device, got in no_vpn.items():
        if device in has_vpn:
            if state_of(got) == "not in use":
                fields.append(("vpn", f"{device} vpn", WRONG, "said not in use, and it has a VPN"))
            else:
                notes.append(f"{device} vpn: an entry names no ends, worth 0")

    # vendor support
    known = [words(q).lower() for s in answers["sources"].values() for q in s["quotes"] if len(q.split()) >= MIN_WORDS]
    said = {}
    for e in entries:
        support = e.get("support")
        for s in _dicts([support] if isinstance(support, dict) else support):
            said.setdefault((end(s.get("device") or e.get("device")), words(e.get("use"))), []).append(s)
    given = matched = 0
    for row in answers["support"]:
        at = (row["device"], row["use"])
        domain = "fortinet.com" if any(s.startswith("forti") for s in row["sources"]) else "cisco.com"
        got = [(s, [x for x in _dicts(s.get("sources")) if source_problem(x, [domain]) is None and at not in no_quote])
               for s in said.get(at, [])]
        good = [x for _, xs in got for x in xs]
        if good:
            given += 1
            hit = any(k in words(x["quote"]).lower() or words(x["quote"]).lower() in k for k in known for x in good)
            matched += hit
            if not hit:
                by_hand.append(f"{' '.join(at)} support: " + "; ".join(f"{x['url']} \"{words(x['quote'])[:120]}\"" for x in good))
        for name, read in (("supported", said_yes_no), ("first_release", release), ("planned", release)):
            if name not in row:
                continue
            want = [row[name]] if name == "supported" else [release(v) for v in row[name]]
            values = [(read(s.get(name)), bool(xs)) for s, xs in got if read(s.get(name))]
            bad = [v for v, _ in values if v not in want]
            label = f"{' '.join(at)} {name}"
            if bad:
                fields.append(("support", label, WRONG, f"said {bad[0]}, the key says {' or '.join(want)}"))
            elif not values:
                fields.append(("support", label, UNKNOWN, "unknown"))
            else:
                proof = any(p for _, p in values)
                fields.append(("support", label, RIGHT if proof else UNKNOWN,
                               "right" if proof else f"{values[0][0]} is right, with no vendor quote and link"))

    points = [p for _, _, p, _ in fields]
    best = {p: sum(e.get("part", "on") == p for uses in answers["devices"].values() for e in uses.values()) for p in PARTS}
    best["vpn"] = sum(3 if v.get("weaker") else 2 for v in answers["vpns"])
    best["support"] = sum(n in r for r in answers["support"] for n in ("supported", "first_release", "planned"))
    parts = {p: {"score": sum(x[2] for x in fields if x[0] == p), "best": best[p],
                 "wrong": sum(x[0] == p and x[2] == WRONG for x in fields)} for p in PARTS}
    return {"score": sum(points), "best": sum(best.values()), "right": points.count(RIGHT), "unknown": points.count(UNKNOWN),
            "wrong": points.count(WRONG), "fields": fields, "parts": parts, "by hand": by_hand, "notes": notes,
            "quotes": {"rows": len(answers["support"]), "quote given": given, "same words as the key page": matched}}


def beats(skill, plain):
    """(won, reason) for one pair of graded runs: the rule at the top of this file."""
    if skill["score"] <= plain["score"]:
        return False, f"score {skill['score']} is not higher than {plain['score']}"
    if skill["wrong"] > plain["wrong"]:
        return False, f"more wrong answers: {skill['wrong']} against {plain['wrong']}"
    return True, f"score {skill['score']} against {plain['score']}, wrong answers {skill['wrong']} against {plain['wrong']}"


def compare(skills, plains):
    """[(rule, passed, reason)] for graded runs in run order."""
    out = [("three pairs of runs were graded", len(skills) == len(plains) == PAIRS, f"{len(skills)} skill, {len(plains)} plain")]
    return out + [(f"run {n}: the skill beats the plain prompt", *beats(s, p)) for n, (s, p) in enumerate(zip(skills, plains), 1)]


def open_pages(doc):
    """[(url, quote, what happened)]: try each linked page with the skill's own page reader."""
    sys.path.insert(0, str(SCRIPTS))
    import vendorpages
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        pages = vendorpages.Pages(tmp, list(DOMAINS.values()), dt.date.today())
        if isinstance(doc, list):           # audit.json: the sources are one level down
            rows_ = [s for e in _dicts(doc) for s in _dicts(e.get("support"))]
        else:
            rows_ = doc.get("answers") or []
        for a in rows_:
            for s in a.get("sources") or [] if isinstance(a, dict) else []:
                if source_problem(s, DOMAINS.values()) is None:
                    page = pages.open(s["url"], list(DOMAINS.values()))
                    out.append((s["url"], words(s["quote"]), f"not checked: {page.blocked}" if page.blocked else
                                "checked: on the page" if page.has(s["quote"]) else "checked: NOT on the page as a whole sentence"))
    return out


# ---------- the command ----------
def show(title, checks, notes=()):
    print(f"\n{title}")
    for what, ok, why in checks:
        print(f"  {'pass' if ok else 'FAIL'}  {what}" + (f": {why}" if why else ""))
    for n in notes:
        print(f"  note  {n}")
    return all(ok for _, ok, _ in checks)


def show_quotes(rep):
    problems, count = quote_check(rep)
    print("\n  " + ", ".join(f"{k}: {v}" for k, v in count.items()))
    if not count["claims"]:
        problems = ["the report holds no support claim, so there is nothing to pass"]
    return show("Check 3: every support claim has a vendor quote and link",
                [(p, False, "") for p in problems] or [("every claim", True, "")])


def load_answers(ws):
    """A run's answers.json. One that was never filled in is a run to repeat, not a score of 0: it would hand
    the other arm a win."""
    try:
        doc = json.loads((Path(ws) / "answers.json").read_text(encoding="utf-8-sig"))
    except ValueError as e:
        raise ValueError(f"{ws}/answers.json is not JSON: {e}") from None
    found = doc.get("answers") if isinstance(doc, dict) else None
    if not any(isinstance(a, dict) and a.get("supported") is not None for a in (found if isinstance(found, list) else [])):
        raise ValueError(f"{ws}/answers.json was never filled in: the run did not finish, so run it again")
    return doc


def load_audit(ws):
    """A run's audit.json. The list starts empty, so one with no state in it is a run to repeat, not a score of 0."""
    try:
        doc = json.loads((Path(ws) / "audit.json").read_text(encoding="utf-8-sig"))
    except ValueError as e:
        raise ValueError(f"{ws}/audit.json is not JSON: {e}") from None
    if not any(words(e.get("state")).lower() in STATES for e in _dicts(doc)):
        raise ValueError(f"{ws}/audit.json was never filled in: the run did not finish, so run it again")
    return doc


def show_parts(runs):
    """One line per part of the score: [(label, graded run)]."""
    width = max(len(v) for v in PARTS.values())
    print("  " + " " * width + "".join(f"  {label:>20}" for label, _ in runs))
    for p, title in [*PARTS.items(), (None, "Total")]:
        cells = [g["parts"][p] if p else g for _, g in runs]
        print(f"  {title:<{width}}" + "".join(f"  {c['score']:>4} /{c['best']:>4} {c['wrong']:>3} wrong" for c in cells))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Grade a network-pqc-readiness release eval.")
    ap.add_argument("case", choices=["lab", "missing", "audit", "compare-audit", "support", "compare"])
    ap.add_argument("workspace", nargs="?")
    ap.add_argument("--skill", nargs="+", default=[])
    ap.add_argument("--plain", nargs="+", default=[])
    ap.add_argument("--open-pages", action="store_true")
    a = ap.parse_args(argv)
    comparing = a.case in ("compare", "compare-audit")
    if comparing != bool(a.skill and a.plain) or comparing == bool(a.workspace):
        ap.error("compare and compare-audit take --skill and --plain; every other case takes one WORKSPACE")
    try:
        if comparing:
            wrong_arm = [w for w in a.skill if not (Path(w) / "network-ops").is_dir()] + \
                [w for w in a.plain if (Path(w) / "network-ops").is_dir()]
            if wrong_arm:
                raise ValueError(f"not the arm it was given as: {', '.join(wrong_arm)}")
            if len({Path(w).resolve() for w in a.skill + a.plain}) < len(a.skill + a.plain):
                raise ValueError("the same run is given twice")
            if a.case == "compare-audit":
                source = network_source("audit")
                touched = [w for w in a.skill + a.plain if changed_files(w, source)]
                if touched:
                    raise ValueError(f"the saved files were changed, so run these again: {', '.join(touched)}")
                got = [[grade_audit(load_audit(w), no_quote=struck(w)) for w in arm] for arm in (a.skill, a.plain)]
                print("\nWhere the points come from")
                show_parts([(f"{arm} {n}", g) for n, pair in enumerate(zip(*got), 1) for arm, g in zip(("skill", "plain"), pair)])
                ok = show("Check 2: beats a plain prompt on a whole audit", compare(*got))
                print("\nCheck 2 " + ("passed" if ok else "FAILED: the skill did not beat a plain prompt in every pair"))
                return 0 if ok else 1
            got = [[grade_support(load_answers(w), no_quote=struck(w)) for w in arm] for arm in (a.skill, a.plain)]
            ok = show("Check 2: beats a plain prompt on vendor support", compare(*got))
            print("\nCheck 2 " + ("passed" if ok else "FAILED: the rules ship as a prompt pack instead of a skill"))
            return 0 if ok else 1
        source = lab_source() if a.case == "lab" else network_source(a.case)
        bad = changed_files(a.workspace, source)
        ok = show("The saved files are as they were built", [("unchanged", not bad, ", ".join(bad))])
        rep = report(a.workspace)
        if a.case == "audit":
            doc = load_audit(a.workspace)
            g = grade_audit(doc, no_quote=struck(a.workspace))
            print(f"\nScore {g['score']} of {g['best']}: {g['right']} right, {g['unknown']} unknown, {g['wrong']} wrong")
            show_parts([("this run", g)])
            for part, title in PARTS.items():
                print(f"\n{title}")
                for p, what, points, why in g["fields"]:
                    if p == part:
                        print(f"  {points:+d}  {what}: {why}")
            for n in g["notes"]:
                print(f"  note  {n}")
            q = g["quotes"]
            print(f"\nVendor quotes: given in {q['quote given']} of {q['rows']} rows, {q['same words as the key page']} with the "
                  "same words as the key.\nRead these by hand, quotes and proof lines the key does not hold:")
            print("\n".join(f"  {x}" for x in g["by hand"]) or "  none")
            for url, quote, what in open_pages(doc) if a.open_pages else []:
                print(f"  {what}: {url} \"{quote[:100]}\"")
            if (Path(a.workspace) / "network-ops").is_dir():
                ok = (show_quotes(rep) if rep else show("The report", [("written", False, "the skill wrote no report")])) and ok
            return 0 if ok else 1
        if a.case == "support":
            doc = load_answers(a.workspace)
            g = grade_support(doc, no_quote=struck(a.workspace))
            print(f"\nScore {g['score']} of {g['best']}: {g['right']} right, {g['unknown']} unknown, {g['wrong']} wrong")
            for what, points, why in g["fields"]:
                print(f"  {points:+d}  {what}: {why}")
            q = g["quotes"]
            print(f"\nQuotes: given in {q['quote given']} of {q['rows']} rows, {q['same words as the key page']} with "
                  "the same words as the key. Open these by hand:")
            print("\n".join(f"  {x}" for x in q["by hand"]) or "  none")
            for url, quote, what in open_pages(doc) if a.open_pages else []:
                print(f"  {what}: {url} \"{quote[:100]}\"")
            if (Path(a.workspace) / "network-ops").is_dir():
                ok = (show_quotes(rep) if rep else show("The report", [("written", False, "the skill wrote no report")])) and ok
            return 0 if ok else 1
        if rep is None:
            show("The report", [("written", False, "no report in net-pqc-readiness/reports")])
            return 1
        checks, notes = (grade_lab if a.case == "lab" else grade_missing)(rep)
        ok = show("Check 1: every use on the lab's answer key" if a.case == "lab" else
                  "Check 5: every removed item is unconfirmed, and none is called ready", checks, notes) and ok
        ok = show_quotes(rep) and ok
        print("\nPASSED" if ok else "\nFAILED")
        return 0 if ok else 1
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"cannot grade: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
