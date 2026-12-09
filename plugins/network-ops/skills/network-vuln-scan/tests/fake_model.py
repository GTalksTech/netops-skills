# A stand-in for the model running the skill, for tests whose subject is not the model's judgment
# (priority, reports, coverage, events): it writes the calls a model would write for the matches
# waiting in to-judge.json, built the way references/judging-calls.md asks (a whole sentence of the
# vendor's condition text, the saved lines word for word, the check commands the script ran), so
# they pass the script's quote check. The calls themselves are the test's: decisions says what each
# match is. Tests of the judging itself use recorded calls (fixtures/model-calls) instead.
# Not a test file: tests import it.
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import evidence  # noqa: E402
import modelcalls  # noqa: E402

AFFECTED, UNCONFIRMED, NOT_AFFECTED = modelcalls.AFFECTED, modelcalls.UNCONFIRMED, modelcalls.NOT_AFFECTED


def vendor_sentence(adv, keys=("condition", "workaround")):
    """A whole sentence of at least four words from the advisory's condition (else workaround) text,
    one the quote check accepts. keys: the fields to look in, in order."""
    for key in keys:
        for line in str(((adv or {}).get(key) or {}).get("text") or "").split("\n"):
            line = " ".join(line.split())
            for s in [line] + re.split(r"(?<=[.!?:])\s+", line):
                got = modelcalls.quote_source(s, adv)
                if got and got["field"] == key:
                    return s
    raise ValueError(f"no quotable sentence in advisory {(adv or {}).get('id')}")


def call_for(entry, adv, status, reasoning=None):
    """One call for one to-judge entry."""
    base = {"cve": entry["cve"], "device": entry["device"], "evidence_id": entry["evidence_id"], "status": status,
            "reasoning": reasoning or f"fake model: {status}"}
    if "fetch" in entry:        # the script could not read the advisory: a lead only
        return {**base, "source_url": entry["fetch"]["url"] or "https://example.invalid/advisory"}
    ran = [r for r in entry["evidence"] if r["status"] == evidence.RAN]
    shown = [r for r in ran if r["lines"]]
    if status == UNCONFIRMED:
        return base
    out = {**base, "vendor_quote": vendor_sentence(adv)}
    if status == AFFECTED:
        if shown:
            x = shown[0]["lines"][0]
            return {**out, "commands": [shown[0]["command"]],
                    "evidence": [{"file": shown[0]["file"], "line": x["line"], "text": x["text"]}]}
        return {**out, "no_condition": True}
    if not ran:
        raise ValueError(f"{entry['cve']} on {entry['device']}: no check command ran, so no not-affected call")
    return {**out, "commands": [r["command"] for r in ran]}


# The sample network (fixtures/snapshots with the shared advisory cache): the calls a model makes
# on the matches whose vendor text is cached, checked by hand against each saved config. The other
# matches (records cached before the scan kept the text, PAN-OS and the other platforms the tests
# leave unjudged) stay unconfirmed.
SAMPLE = {("CVE-2023-20198", "hq-edge-rtr-01"): AFFECTED, ("CVE-2023-20273", "hq-edge-rtr-01"): AFFECTED,
          ("CVE-2024-21762", "fw-01"): AFFECTED,          # SSL VPN listens on wan1
          ("CVE-2024-26010", "fw-01"): NOT_AFFECTED,      # no fgfm in any allowaccess
          ("CVE-2025-20352", "hq-edge-rtr-01"): AFFECTED, ("CVE-2025-20352", "hq-core-sw-01"): AFFECTED,
          ("CVE-2025-20352", "hq-acc-sw-01"): AFFECTED,
          # Controller (SD-WAN) mode only: every IOS XE device here runs autonomous
          **{("CVE-2025-20221", d): NOT_AFFECTED for d in ("hq-edge-rtr-01", "hq-core-sw-01", "hq-acc-sw-01")}}


def scan_judged(args, decisions=None, build=None):
    """vulnscan.build twice, the stand-in model's calls written between: (report, to-judge doc).
    decisions: as judge(); SAMPLE by default."""
    import vulnscan
    build = build or vulnscan.build
    build(args)
    judge(args.to_judge, args.out, SAMPLE if decisions is None else decisions)
    rep = build(args)
    return rep, args.to_judge


def judge_all(repo, out_dir, decisions=None, **scope):
    """Save the model's calls on every match of a scan of repo (decisions, SAMPLE by default; every
    other match unconfirmed, the advisories the script could not read given a lead), so a later
    'run' finds nothing waiting for the model. scope: site= or device=."""
    import vulnscan
    args = type("A", (), {"repo": str(repo), "out": str(out_dir), "site": scope.get("site"),
                          "device": scope.get("device"), "events": None, "bucket_minutes": 60, "no_cves": False})()
    vulnscan.build(args)
    path = judge(args.to_judge, out_dir, SAMPLE if decisions is None else decisions, default=UNCONFIRMED)
    vulnscan.build(args)        # the upgrade targets now stand: their upgrade-path pages are asked for
    fix_options(args.to_judge, out_dir, vulnscan._today())
    return path


def trade_off_for(ask, adv, workaround=True):
    """One trade-off entry for one to_write entry (references/judging-calls.md, Fix options).
    workaround: whether the advisory's workaround text gives a workaround (else the vendor says none)."""
    out = {"cve": ask["cve"], "text_id": ask["text_id"],
           "fixed_release": {"trade_off": "fake model: removes the flaw; needs a reload in a maintenance window",
                             "quote": vendor_sentence(adv)}}
    if ask["has_workaround_text"]:
        q = vendor_sentence(adv, ("workaround",))
        out["workaround"] = ({"exists": True, "kind": "workaround", "quote": q,
                              "trade_off": "fake model: closes the attack path but turns the feature off"}
                             if workaround else {"exists": False, "quote": q})
    return out


def fix_options(doc, out_dir, today, workarounds=None):
    """Write <out>/calls/trade-offs.json and upgrade-paths.json for every fix-options entry waiting in
    doc: a trade-off per CVE (workarounds: {cve: False} where the vendor says there is none) and,
    per upgrade move, 'not stated' read today from the vendor page asked about."""
    fo = doc.get("fix_options") or {}
    folder = Path(out_dir) / modelcalls.FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    asks = (fo.get("trade_offs") or {}).get("to_write") or []
    entries = [trade_off_for(a, doc["advisories"][a["advisory"]], (workarounds or {}).get(a["cve"], True))
               for a in asks]
    paths = [{"platform": a["platform"], "from": a["from"], "to": a["to"], "path": "not stated",
              "source_url": a["vendor_page"], "read": today.isoformat()}
             for a in (fo.get("upgrade_paths") or {}).get("to_read") or []]
    for name, new in (("trade-offs.json", entries), ("upgrade-paths.json", paths)):
        f = folder / name
        try:
            old = json.loads(f.read_text(encoding="utf-8"))
        except FileNotFoundError:
            old = []
        f.write_text(json.dumps(old + new, indent=1), encoding="utf-8")


def judge(doc, out_dir, decisions, default=None):
    """Write <out>/calls/calls.json with a call for every to-judge entry decisions names.
    doc: the to-judge document (args.to_judge after vulnscan.build, or to-judge.json);
    decisions: {(cve, device): status} or {cve: status}; default: the status of any other entry
    (None: leave it waiting). Calls already in the file stay unless replaced. Returns the path."""
    path = Path(out_dir) / modelcalls.FOLDER / modelcalls.CALLS
    try:
        calls = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        calls = []
    keep = {(c["cve"], c["device"]): c for c in calls}
    for e in doc["to_judge"]:
        status = decisions.get((e["cve"], e["device"]), decisions.get(e["cve"], default))
        if status is None:
            continue
        keep[(e["cve"], e["device"])] = call_for(e, doc["advisories"].get(e["advisory"]) if e["advisory"] else None,
                                                 status)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(list(keep.values()), indent=1), encoding="utf-8")
    return path
