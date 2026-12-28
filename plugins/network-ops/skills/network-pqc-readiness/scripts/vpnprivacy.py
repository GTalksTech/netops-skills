# ============================================================
# Script:       vpnprivacy.py
# Purpose:      How long each VPN's data must stay private: one question for every VPN that has no saved
#               answer, a second one with the exact inventory lines before anything is saved, and the
#               answer each VPN is ranked with.
# Usage:        privacy = vpnprivacy.Privacy(folder, inventory_path)
#               ask = privacy.settle(findings, args)    # a question to print, or None: findings are marked
#               privacy.finish()                        # the report is written
# Author:       G Talks Tech
# Notes:        The answers are the engineer's. They are read and written through lib/vpnfacts only.
#               One audit runs from a first pass to its report. Its answers are kept in the readiness folder,
#               so a VPN is asked about once in it even when nothing is saved in the inventory, and a
#               "yes, save" writes only the lines the question showed.
# ============================================================
import json
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import inventoryedit
import vpnfacts
import yaml

from findings import CONFIRMED

FILE = "privacy-answers.json"
FLAGS = {vpnfacts.YES: "--private-yes", vpnfacts.NO: "--private-no", vpnfacts.NOT_SURE: "--private-not-sure"}
SKIP, CHANGE, SAVE, DONT_SAVE = "--skip-privacy", "--change-privacy", "--save-privacy", "--no-save-privacy"
REST = "rest"
QUESTION = "Must the data on this VPN stay private for more than 5 years?"
AGAIN = ("run the same command again with --judged and the flags of the answer, without the flags of any earlier question")


def add_flags(parser):
    for answer, flag in FLAGS.items():
        parser.add_argument(flag, nargs="+", metavar="N", default=[], help=(
            f"the user answered \"{answer}\" to the privacy question for these VPN numbers; '{REST}' means every VPN "
            "without a number in another flag"))
    parser.add_argument(SKIP, action="store_true", help="the user does not want to answer the privacy question: the audit "
                                                        "finishes, and those VPNs rank as if the answer were yes")
    parser.add_argument(CHANGE, action="store_true", help="the user wants to change a saved privacy answer: ask about every "
                                                          "VPN again")
    save = parser.add_mutually_exclusive_group()
    save.add_argument(SAVE, action="store_true", help="the user approved the inventory lines the last question showed")
    save.add_argument(DONT_SAVE, action="store_true", help="the user does not want the privacy answers saved in the inventory")


def _said(args):
    """{answer: [what was named]} from the answer flags."""
    return {a: getattr(args, flag[2:].replace("-", "_")) for a, flag in FLAGS.items()}


def answered(args):
    """True when any flag here is set: they all belong to the second pass."""
    return any(_said(args).values()) or args.skip_privacy or args.change_privacy or args.save_privacy or args.no_save_privacy


def _numbers(args, asked):
    """{VPN id: answer} from the flags. Raises ValueError when a number is unknown or named twice."""
    ids, got, rest = {str(r["number"]): r["id"] for r in asked}, {}, None
    for answer, named in _said(args).items():
        for n in filter(None, ",".join(named).split(",")):
            if n.lower() == REST and rest is None:
                rest = answer
            elif n.lower() == REST or ids.get(n) in got:
                raise ValueError(f"{n} is named more than once in the privacy answers: give each VPN one answer")
            elif n not in ids:
                raise ValueError(f"the privacy question has no VPN number {n!r}: use {', '.join(ids)} or {REST}")
            else:
                got[ids[n]] = answer
    return {**{i: rest for i in ids.values() if rest and i not in got}, **got}


class Privacy:
    """The privacy answers of this audit, on top of those the inventory holds."""

    def __init__(self, folder, inventory):
        self.path, self.inventory = Path(folder) / FILE, Path(inventory)
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        doc = doc if isinstance(doc, dict) else {}
        self.finished = bool(doc.get("finished"))
        # the question's VPNs, the answers of this audit, the VPNs it asked about, the lines the save
        # question showed, and the lines the user did not want saved
        self.asked, self.answers, self.done = doc.get("asked") or [], doc.get("answers") or {}, doc.get("done") or []
        self.shown, self.declined = doc.get("shown") or [], doc.get("declined") or []
        self.saved, self.notes = [], []
        self._read()

    def _read(self):
        try:
            self.facts, self.problems = vpnfacts.read(inventoryedit.load(self.inventory)[1])
        except (OSError, yaml.YAMLError) as e:
            raise ValueError(f"the inventory {self.inventory} could not be read ({type(e).__name__})")

    def _keep(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({
            "about": "how long each VPN's data must stay private, as answered in this audit; written by readiness.py",
            "finished": self.finished, "asked": self.asked, "answers": self.answers, "done": self.done, "shown": self.shown,
            "declined": self.declined}, indent=1), encoding="utf-8")

    def begin(self):
        """A first pass: a new audit when the last one reached its report."""
        if self.finished:
            self.finished, self.asked, self.answers, self.done, self.shown, self.declined = False, [], {}, [], [], []
            self._keep()

    def finish(self):
        self.finished, self.asked, self.shown = True, [], []
        self._keep()

    def list_saved(self):
        """The inventory's answers, for the first pass."""
        return [{"ends": sorted(f["ends"]), "answer": f["answer"]} for f in self.facts]

    def _in_inventory(self, vpn):
        return vpnfacts.find(self.facts, vpn["pair"], vpn["known_as"])

    def settle(self, findings, args):
        """Mark each VPN finding with its privacy answer and return None, or return the question that has to
        be answered first. Raises ValueError for flags that answer no open question."""
        self.notes += self.problems
        vpns = {f["vpn"]["id"]: f["vpn"] for f in findings if f.get("vpn")}
        named = {f["vpn"]["id"]: f for f in findings if f.get("vpn")}
        given = any(_said(args).values())
        if given:
            if not self.asked:
                raise ValueError(f"no privacy question is open, so the numbers mean nothing: run with --judged first (add "
                                 f"{CHANGE} to change a saved answer)")
            self.answers.update(_numbers(args, self.asked))
        elif args.skip_privacy and not self.asked:
            self.notes.append(f"{SKIP}: no privacy question was open")
        if given or args.skip_privacy:
            self.done += [r["id"] for r in self.asked if r["id"] not in self.done]
        change = args.change_privacy and not (given or args.skip_privacy or args.save_privacy or args.no_save_privacy)
        ask = [i for i, v in sorted(vpns.items()) if change or not (    # a protected VPN has no rank for the answer to change
            named[i]["status"] == CONFIRMED or i in self.answers or i in self.done or self._in_inventory(v))]
        if ask:
            return self._question([(i, named[i]) for i in ask], change)
        question = self._save(vpns, args)
        if question:
            return question
        for i, v in vpns.items():
            mine, kept = self.answers.get(i), self._in_inventory(v)
            v["privacy"] = {"answer": mine or kept, "from": "inventory" if kept and mine in (None, kept) else
                            "this audit" if mine else None}
        # what the inventory holds now is read from there, so a later edit of it counts
        self.answers = {i: a for i, a in self.answers.items() if i not in vpns or self._in_inventory(vpns[i]) != a}
        return None

    def _question(self, rows, change):
        self.finished, self.shown = False, []
        self.asked = [{"number": n, "id": i, "vpn": f["name"], "devices": [e["device"] for e in f["vpn"]["ends"]],
                       "answer_now": self.answers.get(i) or self._in_inventory(f["vpn"])} for n, (i, f) in enumerate(rows, 1)]
        self._keep()
        now = (lambda r: f" (now: {r['answer_now'] or 'no answer'})") if change else lambda r: ""
        return {"status": "question", "question": (
                    f"{QUESTION} Answer yes, no or not sure for each. "
                    + " ".join(f"{r['number']}: {r['id']}{now(r)}." for r in self.asked)),
                "answers": {**{a: f"{flag} <numbers>" for a, flag in FLAGS.items()}, "does not want to answer": SKIP},
                "vpns": self.asked,
                "how": "ask the user this question word for word, with every VPN and its number. They can answer several at "
                       f"once. Then {AGAIN}: numbers with spaces between them, and '{REST}' for every VPN not named, such "
                       f"as {FLAGS['yes']} 1 3 {FLAGS['no']} {REST}. "
                       + ("A VPN left out keeps the answer it has. " if change else
                          "A VPN left out counts as not answered, and ranks as yes. ")
                       + "Never answer for the user. Nothing is saved yet: the next question asks for that."}

    def _save(self, vpns, args):
        """The question that shows the inventory lines, or None when nothing is left to save."""
        new = [{"ends": v["pair"], "also": v["known_as"], "answer": self.answers[i]} for i, v in sorted(vpns.items())
               if self.answers.get(i) and self._in_inventory(v) != self.answers[i]]
        try:
            lines = vpnfacts.apply(self.inventory, new)["lines"] if new else []
            if args.save_privacy and lines and lines == self.shown:     # exactly what the user saw
                vpnfacts.apply(self.inventory, new, write=True)
                self.saved, lines = lines, []
                self._read()
        except (vpnfacts.FactError, OSError) as e:
            self.notes.append(f"the privacy answers were not saved: {e}. They count for this audit")
            return None
        if args.no_save_privacy:
            self.declined = lines
        if not lines or lines == self.declined:
            return None
        self.finished, self.shown = False, lines
        self._keep()
        return {"status": "question", "question": (
                    f"Save these answers in {self.inventory}, so nobody is asked again? This is exactly what changes there "
                    "(+ is added, - is removed). Answer yes or no."),
                "answers": {"yes": SAVE, "no": DONT_SAVE}, "lines": lines,
                "how": f"show the user this question word for word with every entry of lines under it. Then {AGAIN}. The answers "
                       "count for this audit either way. Nothing is written without a yes."}

    def report(self, findings):
        """What the report record says about the answers."""
        return {"saved_lines": self.saved, "not_answered": sorted(
            f["vpn"]["id"] for f in findings if f.get("vpn") and f["rank"] and not f["vpn"]["privacy"]["answer"])}
