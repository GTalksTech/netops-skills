# ============================================================
# Script:       tags.py
# Purpose:      The inventory tags the vulnerability scan reads per device: asset criticality
#               (essential, support, minimal) and internet exposure (public, internal). Reads them,
#               lists untagged devices, suggests the missing tags with the evidence behind each
#               suggestion (or the question to ask when there is none), and writes a tag to the
#               inventory only when called by the tag command the user approved (issue #22).
# Author:       G Talks Tech
# Notes:        Never guesses: a suggestion needs evidence from the device's saved output. Writing
#               keeps the inventory's comments and layout, and is checked by reading the file back.
# ============================================================
import os
import re

import yaml

import scoring

CRITICALITY = tuple(scoring.CRITICALITY)        # essential, support, minimal
EXPOSURE = ("public", "internal")
TAGS = {"criticality": CRITICALITY, "exposure": EXPOSURE}


def read(dev, rec):
    """Put the inventory tags of dev (an inventory entry, defaults merged) on rec (its device facts
    record): rec['criticality'] (None when untagged) and rec['tags'] ({tag: value or None}). A value
    that isn't allowed is noted on the record and treated as untagged."""
    rec["tags"] = {}
    for tag, allowed in TAGS.items():
        val = dev.get(tag)
        if val is not None and val not in allowed:
            rec["notes"].append(f"inventory {tag}: {val!r} is not one of {', '.join(allowed)}: treated as untagged")
            val = None
        rec["tags"][tag] = val
    rec["criticality"] = rec["tags"]["criticality"]
    parsed = rec.get("_parsed") or {}
    # Exposure is read from the config only when the config parsed to interfaces; otherwise
    # devicefacts assumed it (firewall: edge, anything else: internal) and that is no evidence.
    rec["exposure_from_config"] = bool((parsed.get("facts") or {}).get("interfaces")) \
        and rec.get("exposure_reason") != "config not readable"
    return rec


def untagged(facts):
    """Every device that lacks a criticality or exposure tag: [{device, site, missing, suggest}].
    suggest holds, per missing tag, either {value, why, evidence} or {value: None, ask}."""
    out = []
    for d in facts:
        missing = [t for t in TAGS if not (d.get("tags") or {}).get(t)]
        if missing:
            s = suggest(d)
            out.append({"device": d["name"], "site": d.get("site"), "missing": missing,
                        "suggest": {t: s[t] for t in missing}})
    return out


def _snapshot_missing(d):
    return any(n.startswith("no snapshot folder") for n in d.get("notes") or [])


def suggest(d):
    """Suggested tags for one device record, each with the evidence it rests on, or the question
    to ask (and the skill to run) when the saved output doesn't show it."""
    name = d["name"]
    lines = [x for i in d.get("internet_interfaces") or [] for x in i.get("evidence") or []]
    from_config = d.get("exposure_from_config")
    if _snapshot_missing(d):
        exposure = {"value": None, "ask": f"No snapshot of {name}: run network-snapshot first, or say whether "
                                          "it faces the internet (exposure: public or internal)."}
    elif from_config and d.get("internet_facing"):
        exposure = {"value": "public", "why": d.get("exposure_reason", ""), "evidence": lines}
    elif from_config:
        # The evidence for "internal" is what was read and found not public: the interface addresses.
        ips = d.get("interface_ips") or []
        shown = ", ".join(ips[:8]) + (f" and {len(ips) - 8} more" if len(ips) > 8 else "")
        exposure = {"value": "internal", "why": d.get("exposure_reason", ""),
                    "evidence": [f"addresses read from the config: {shown or 'none'}"]}
    else:
        exposure = {"value": None, "ask": f"Does {name} face the internet? Its saved output can't show it "
                                          f"({d.get('exposure_reason') or 'exposure not read'}): exposure: "
                                          "public or internal."}
    tagged_public = (d.get("tags") or {}).get("exposure") == "public"
    if from_config and lines and (d.get("internet_facing") or tagged_public):
        ifs = ", ".join(i["name"] for i in d["internet_interfaces"])
        criticality = {"value": "essential", "why": f"internet edge: it holds the internet link(s) of site "
                                                    f"{d.get('site')} ({ifs})", "evidence": lines}
    else:
        kind = str(d.get("kind") or "").replace("_", " or ")
        criticality = {"value": None, "ask": f"How much does the business depend on {name} (site {d.get('site')}"
                                             + (f", {kind}" if kind else "") + "): essential, support or minimal?"}
    return {"exposure": exposure, "criticality": criticality}


# ---------- writing a tag (only from the approved tag command) ----------
class TagError(Exception):
    """A tag the command can't write: nothing was changed."""


def apply(inventory, device, values, write=False):
    """Set tags ({tag: value}) on one device in the inventory file. Shows the change, and writes it
    only when write=True (the user approved it). The file is edited as text, so its comments and
    layout stay, then read back: if anything but those tags would change, nothing is written.
    Returns {device, changes: [{tag, from, to}], written, inventory}."""
    if not values:
        raise TagError("nothing to set: give --criticality and/or --exposure")
    for tag, val in values.items():
        if tag not in TAGS or val not in TAGS[tag]:
            raise TagError(f"{tag} must be one of {', '.join(TAGS.get(tag, ()))}, not {val!r}")
    with open(inventory, encoding="utf-8", newline="") as f:     # keep CRLF line endings as they are
        text = f.read()
    before = yaml.safe_load(text) or {}
    entries = [d for d in before.get("devices") or [] if isinstance(d, dict) and d.get("name") == device]
    if len(entries) != 1:
        raise TagError(f"{device!r} is {'not' if not entries else 'more than once'} in {inventory}")
    old = entries[0]
    changes = [{"tag": t, "from": old.get(t), "to": v} for t, v in values.items() if old.get(t) != v]
    out = {"device": device, "changes": changes, "written": False, "inventory": str(inventory)}
    if not changes or not write:
        return out
    new = text
    for c in changes:
        new = _set_key(new, device, c["tag"], c["to"])
    want = {**before, "devices": [{**d, **values} if d is old else d for d in before.get("devices") or []]}
    if (yaml.safe_load(new) or {}) != want:
        raise TagError(f"could not edit {inventory} safely: add "
                       f"{', '.join(f'{t}: {v}' for t, v in values.items())} to {device} by hand")
    tmp = inventory.with_name(inventory.name + ".tagging")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(new)
    os.replace(tmp, inventory)
    out["written"] = True
    return out


def _set_key(text, device, key, value):
    """The inventory text with key: value set on the device's entry: a one-line flow mapping
    ({name: X, ...}) or a block mapping (name: X on its own line). Unchanged if neither is found
    (apply() then refuses, since the file read back is not what it should be)."""
    lines = text.splitlines(keepends=True)
    name = rf"""(?:{re.escape(device)}|'{re.escape(device)}'|"{re.escape(device)}")"""
    for i, ln in enumerate(lines):
        # one-line flow mapping only: the closing brace must be on the same line, before any comment
        code = ln.split("#", 1)[0]
        if re.match(rf"^\s*-\s*\{{(?:[^}}]*,)?\s*name:\s*{name}\s*[,}}]", ln) and "}" in code:
            cut = code.rindex("}")
            body = ln[:cut]
            if re.search(rf"[{{,]\s*{key}:", body):
                body = re.sub(rf"([{{,]\s*{key}:\s*)[^,}}\s]*", rf"\g<1>{value}", body)
            else:
                body = body.rstrip() + f", {key}: {value}"
            lines[i] = body + ln[cut:]
            return "".join(lines)
    for i, ln in enumerate(lines):
        m = re.match(rf"^(\s*)(-\s+)?name:\s*{name}\s*(#.*)?$", ln.rstrip("\r\n"))
        if not m:
            continue
        indent = len(m.group(1)) + len(m.group(2) or "")     # where this entry's keys start
        start = i
        while not re.match(rf"^\s{{{indent - 2}}}-\s", lines[start]) and start > 0:
            start -= 1                                         # back to the "- " that opens the entry
        end = i + 1
        while end < len(lines):
            s = lines[end]
            if s.strip() and not s.lstrip().startswith("#") and len(s) - len(s.lstrip()) < indent:
                break
            end += 1
        for j in range(start, end):
            km = re.match(rf"^(\s*(?:-\s+)?){key}:[^#\r\n]*?(\s*#[^\r\n]*)?(\r?\n)?$", lines[j])
            if km and len(km.group(1)) == indent:
                lines[j] = f"{km.group(1)}{key}: {value}{km.group(2) or ''}{km.group(3) or ''}"
                return "".join(lines)
        nl = "\r\n" if ln.endswith("\r\n") else "\n"
        if not ln.endswith("\n"):
            lines[i] = ln + nl
        lines.insert(i + 1, " " * indent + f"{key}: {value}{nl}")
        return "".join(lines)
    return text
