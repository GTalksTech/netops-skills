# ============================================================
# Package:      vpnfacts
# Purpose:      What the engineer said about a VPN and no show command can reveal, kept in inventory.yaml
#               (docs/adr/0002): whether its data must stay private for more than 5 years. Reads it, finds
#               the answer for one VPN, and writes one only when the engineer approved that exact change.
# Usage:        facts, problems = vpnfacts.read(inventory)
#               vpnfacts.find(facts, ends, also)                    # "yes", "no", "not sure" or None
#               vpnfacts.apply(path, [{"ends": ends, "also": also, "answer": "yes"}])        # shows the lines
#               vpnfacts.apply(path, same, write=True)              # the user approved those lines
# Author:       G Talks Tech
# Notes:        In the inventory, beside devices:
#                 vpns:
#                   - {ends: ["branch-rtr/Tunnel10", "hq-rtr/Tunnel10"], private_over_5_years: "yes"}
#               An end is device/tunnel. A far end that is not known is its address, or "any peer".
#               also: the other pairs of ends this same VPN is known by, from a run that did not know its
#               far end yet. The caller lists only pairs that can mean no other VPN; nothing is guessed here.
#               Writing keeps comments and layout (lib/inventoryedit): only the new lines and the changed
#               answers differ, or nothing is written.
# ============================================================
import copy
import difflib
import json

import inventoryedit
import yaml

BLOCK, ENDS, PRIVATE = "vpns", "ends", "private_over_5_years"
YES, NO, NOT_SURE = ANSWERS = ("yes", "no", "not sure")
ANY_PEER = "any peer"


class FactError(Exception):
    """An answer that can't be written: nothing was changed."""


def _ends(row):
    """The two ends of an inventory row, in no order, or None when it does not name two."""
    ends = row.get(ENDS) if isinstance(row, dict) else None
    if not isinstance(ends, list) or len(ends) != 2 or not all(isinstance(e, str) and e.strip() for e in ends):
        return None
    return frozenset(ends) if ends[0] != ends[1] else None


def _answer(row):
    """The row's answer, or None. An unquoted yes or no reads as true or false in YAML."""
    v = {True: YES, False: NO}.get(row.get(PRIVATE)) if isinstance(row.get(PRIVATE), bool) else row.get(PRIVATE)
    return v if v in ANSWERS else None


def read(inventory):
    """([{ends, answer}], [what is wrong with the rows that were left out])."""
    rows = (inventory or {}).get(BLOCK)
    if rows is None:
        return [], []
    if not isinstance(rows, list):
        return [], [f"inventory {BLOCK}: must be a list of VPNs"]
    facts, problems = [], []
    for n, row in enumerate(rows, 1):
        ends, answer = _ends(row), _answer(row) if isinstance(row, dict) else None
        if ends is None:
            problems.append(f"inventory {BLOCK}, entry {n}: {ENDS} must name two ends, so it was not used")
        elif answer is None and PRIVATE in row:
            problems.append(f"inventory {BLOCK}, entry {n}: {PRIVATE} must be one of {', '.join(ANSWERS)}, so it was not used")
        elif answer:
            facts.append({"ends": ends, "answer": answer})
    return facts, problems


def find(facts, ends, also=()):
    """The saved answer for one VPN, or None when there is none or the saved ones disagree. A row with
    exactly these two ends wins over one saved before its far end was known."""
    for keys in ([frozenset(ends)], [frozenset(a) for a in also]):
        got = {f["answer"] for f in facts if f["ends"] in keys}
        if got:
            return got.pop() if len(got) == 1 else None
    return None


def _line(ends, answer):
    return f"- {{{ENDS}: [{', '.join(json.dumps(e, ensure_ascii=False) for e in ends)}], {PRIVATE}: {json.dumps(answer)}}}"


def apply(inventory, answers, write=False):
    """Set each VPN's answer in the inventory file: [{ends, also, answer}]. Shows the change, and writes
    it only when write=True (the user approved it). Returns {lines, written, inventory}: lines are the
    exact lines that go ("- ...") and come ("+ ..."), empty when nothing would change."""
    for a in answers:
        if a["answer"] not in ANSWERS or _ends({ENDS: list(a["ends"])}) is None:
            raise FactError(f"not two ends and one of {', '.join(ANSWERS)}: {a!r}")
    text, before = inventoryedit.load(inventory)
    if not isinstance(before, dict) or not isinstance(before.get(BLOCK) or [], list):
        raise FactError(f"{inventory} has no mapping with a {BLOCK} list")
    want = copy.deepcopy(before)
    rows, new_rows, changed = want.get(BLOCK) or [], [], []
    for a in answers:
        # a row for "any peer" stays as it is: it may still speak for a peer nobody has named
        known = [frozenset(k) for k in (a["ends"], *a.get("also", ())) if ANY_PEER not in k or set(k) == set(a["ends"])]
        mine = [i for i, r in enumerate(rows) if _ends(r) in known]
        for i in mine:
            if _answer(rows[i]) != a["answer"]:
                changed.append((i, a["answer"], PRIVATE in rows[i]))
                rows[i][PRIVATE] = a["answer"]
        if not mine:
            new_rows.append((list(a["ends"]), a["answer"]))
    out = {"lines": [], "written": False, "inventory": str(inventory)}
    if not changed and not new_rows:
        return out
    if new_rows:
        want[BLOCK] = rows + [{ENDS: e, PRIVATE: v} for e, v in new_rows]
    lines = [_line(*r) for r in new_rows]
    new = _edit(text, changed, lines, BLOCK in before)
    if new is None or not inventoryedit.reads_as(new, want):
        by_hand = lines + [_line(sorted(_ends(rows[i])), v) for i, v, _ in changed]
        raise FactError(f"{inventory} could not be edited safely: set this under {BLOCK}: by hand: {'; '.join(by_hand)}")
    diff = list(difflib.unified_diff(text.splitlines(), new.splitlines(), n=0, lineterm=""))[2:]    # [2:]: file names
    out["lines"] = [f"{d[0]} {d[1:]}" for d in diff if not d.startswith("@@")]
    if write:
        try:
            inventoryedit.replace(inventory, new, want)
        except inventoryedit.EditError as e:
            raise FactError(str(e))
        out["written"] = True
    return out


def _last(node):
    """Where a value ends in the text. A block list or mapping ends with its last value: the parser puts
    its end after the blank lines and comments below it."""
    if isinstance(node, yaml.ScalarNode) or node.flow_style or not node.value:
        return node.end_mark.index
    last = node.value[-1]
    return _last(last[1] if isinstance(last, tuple) else last)


def _edit(text, changed, lines, has_block):
    """The inventory text with the answers of the changed rows replaced and the new lines added below the
    last VPN, or None when its layout is not one this edit knows."""
    nl = "\r\n" if "\r\n" in text else "\n"
    if not has_block:
        return text + ("" if not text or text.endswith("\n") else nl) + f"{BLOCK}:{nl}" + "".join(f"  {x}{nl}" for x in lines)
    top = yaml.compose(text, Loader=yaml.SafeLoader)
    found = [v for k, v in top.value if k.value == BLOCK]
    if len(found) != 1:
        return None
    block, edits = found[0], []                     # edits: (from, to, new text), all on the text as it was
    for i, answer, there in changed:
        row = block.value[i]
        if there:
            value = next(v for k, v in row.value if k.value == PRIVATE)
            edits.append((value.start_mark.index, value.end_mark.index, json.dumps(answer)))
        elif row.flow_style:
            at = _last(row.value[-1][1])
            edits.append((at, at, f", {PRIVATE}: {json.dumps(answer)}"))
        else:
            at = _last(row)
            edits.append((at, at, f"{nl}{' ' * row.start_mark.column}{PRIVATE}: {json.dumps(answer)}"))
    if lines:
        if not block.value:                         # "vpns:" or "vpns: []"
            edits.append((block.start_mark.index, block.end_mark.index, ""))
            indent, at = "  ", block.end_mark.index
        elif block.flow_style:
            return None
        else:
            indent, at = " " * block.start_mark.column, _last(block)
        end = text.find("\n", at)
        at = len(text) if end < 0 else end + 1      # the whole line, with a comment on it
        added = "".join(f"{indent}{x}{nl}" for x in lines)
        edits.append((at, at, added if end >= 0 else nl + added))
    for start, end, put in sorted(edits, reverse=True):
        text = text[:start] + put + text[end:]
    return text
