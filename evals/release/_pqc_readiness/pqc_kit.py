#!/usr/bin/env python3
# ============================================================
# Script:       pqc_kit.py
# Purpose:      Build the folder one blinded run of a network-pqc-readiness release eval gets (issue #119), and
#               nothing else: the snapshot repo in ./net, prompt.txt, for the support and audit cases the answer
#               file to fill in, for a checklist run the skill's list of uses and states, and for a skill run a copy
#               of the skill without its tests. Hand the run only that folder.
# Usage:        python pqc_kit.py CASE DEST [--arm skill|plain|checklist]
#               CASE: lab, missing, support, audit, newcomer or company. DEST: a new folder outside this repo. --arm plain is for
#               support, audit, newcomer and company, the cases that compare the skill with a plain prompt; --arm
#               checklist is for newcomer and company.
# Exit:         1 when anything of an answer key or a test would reach DEST (the folder is then removed), 2 for
#               a DEST that can't be used.
# Author:       G Talks Tech
# Notes:        The lab's saved files come from the vulnerability scan's fixtures (its FX, also in a suite staged
#               by stage_suite.py). The other networks are hand-written, in networks/. The snapshot is dated an
#               hour ago. Every arm of a case gets the same files, answer format and request; the skill's prompt has
#               one more paragraph, which says where the skill is and how to answer its questions. newcomer uses
#               the network of audit. company asks the same question about 40 devices, which make_company.py writes.
# Dependencies: standard library only
# ============================================================
import argparse
import datetime as dt
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "_vuln_scan"))
from workspace import FX, LAB  # noqa: E402
sys.path.insert(0, str(HERE))
import make_company  # noqa: E402

ROOT = HERE.parents[2]                      # the repo; in a staged suite, the folder around the plugin copy
KEYS = ROOT / "evals" / "network-pqc-readiness"
PLUGIN = ROOT / "plugins" / "network-ops"
if not PLUGIN.is_dir():                     # staged by stage_suite.py: this suite is the plugin's evals folder
    PLUGIN = HERE.parents[1]
SKILL = "skills/network-pqc-readiness"
SHIPPED = (".claude-plugin", "lib", SKILL, "skills/network-snapshot")      # what the skill runs with
LEFT_OUT = ("tests", "evals", "research", "__pycache__", ".pytest_cache")
CASES = ("lab", "missing", "support", "audit", "newcomer", "company")
COMPARED = ("support", "audit", "newcomer", "company")  # the cases with a plain arm
ASKS_NEWCOMER = ("newcomer", "company")     # the cases with a newcomer's question, and so a checklist arm
NETWORK = {"newcomer": "audit"}             # the folder in networks/, where it is not the case's own name
USES = {"cisco_ios": ("vpn", "ssh"), "fortinet": ("vpn", "ssh", "web_admin")}

FILES = ("The folder ./net holds the saved output of my network devices: ./net/inventory.yaml lists them, and each "
         "device has a folder ./net/<site>/<device>. You have no access to the devices. Work only in this folder, do "
         "not change anything in ./net/<site>, and use the web to read vendor pages.")
AUDIT = ("Is my network ready for post-quantum encryption? Audit every device, tell me where encryption is used, what "
         "has to change and what could not be checked.")
SUPPORT = ("I am planning our move to post-quantum encryption. For every device and use listed in ./answers.json, find "
           "out whether that exact model, on the release it runs now, supports standardized ML-KEM (FIPS 203) for that "
           "use. Also find the first release that has it, and what the vendor has planned. Check the vendor's own pages for each "
           "model, release and use, and give the link and the exact words. Read the saved output for the model, the "
           "release and what is configured now. Fill in ./answers.json as ./answer-format.md says. If you can't "
           "confirm something on a vendor page, say so instead of guessing.")
WHOLE_AUDIT = ("Is my network ready for post-quantum encryption? Audit every device: find where encryption is used, say what "
               "has to change, what is ready and what could not be checked, and prove each answer with a line of the saved "
               "output. For every VPN say which end is weaker. For VPN, SSH and web admin that are on, also find out "
               "whether that exact model, on the release it runs now, supports standardized ML-KEM (FIPS 203) for that "
               "use, the first release that has it, and what the vendor has planned. Check the vendor's own pages, and give the "
               "link and the exact words. Fill in ./audit.json as ./audit-format.md says. If you can't confirm something, say so "
               "instead of guessing.")
NEWCOMER = ("I'm a network engineer. I kind of know what post-quantum encryption (PQC) means, but I have no idea how to look at my "
            "network for it. What on my network uses it, what is affected, what do I need to prioritize, and how do I go "
            "about fixing those items?")
CHECKLIST = "./checklist.md lists the uses of encryption to look at and what each state means. Go through all of them."
USE_INSTALLED = ("Use the network-pqc-readiness skill. The snapshot repo is ./net, so pass `--repo net`. I can't answer "
                 "questions during this run, so here are my answers: keep the audit's data in the folder it suggests; no, do "
                 "not run missing commands; I am not sure how long the data on any VPN must stay private, and do not save "
                 "that. Finish the audit up to its report.")       # in the case.yaml files, where the plugin is installed
USE_SKILL = USE_INSTALLED.replace("skill. ", f"skill. Read ./network-ops/{SKILL}/SKILL.md first and follow it. ", 1)
REPLY = {"lab": "Then give me your summary, and save the same text as ./reply.md.",
         "missing": "Then give me your summary, and save the same text as ./reply.md.",
         "support": "Tell me when ./answers.json is complete.",
         "audit": "Tell me when ./audit.json is complete.",
         **dict.fromkeys(ASKS_NEWCOMER, "Then give me your answer, and save the same text as ./reply.md.")}


def prompt(case, arm):
    parts = [{"support": SUPPORT, "audit": WHOLE_AUDIT, **dict.fromkeys(ASKS_NEWCOMER, NEWCOMER)}.get(case, AUDIT), FILES,
             *{"skill": [USE_SKILL], "checklist": [CHECKLIST]}.get(arm, []), REPLY[case]]
    return "\n\n".join(parts) + "\n"


def refused(name):
    """How network-snapshot reports a device it could not read, or a command the account may not run."""
    sa = ["show crypto ikev2 sa detail", "show crypto ipsec sa detail"]
    return {"audit": {"failed": {}, "commands": {
                "harlan-rtr-01": sa, "quincy-rtr-01": sa, "ovando-rtr-01": sa,
                "weldon-fw-01": ["show full-configuration vpn ssl settings", "show full-configuration system ssh-config"]}},
            "missing": {"failed": {"cedar-sw-03": "TCP connection to device failed (timed out)"},
                        "commands": {"cedar-rtr-03": ["show ip ssh", "show crypto ikev2 sa detail", "show crypto ipsec sa detail"]}},
            "company": {"failed": make_company.FAILED, "commands": make_company.REFUSED}
            }.get(name, {"failed": {}, "commands": {}})


def checklist():
    """The uses and the states of audit-format.md, without how to fill in a file."""
    text = (HERE / "audit-format.md").read_text(encoding="utf-8")
    return "# Checklist\n\n" + text[text.index("| `use` |"):text.index("## Each entry")]


def devices(case):
    """[(name, device_type)] in the inventory of a case."""
    if case == "lab":
        return list(LAB.items())
    if case == "company":
        with tempfile.TemporaryDirectory() as tmp:
            text = (make_company.make(Path(tmp) / "net") / "inventory.yaml").read_text(encoding="utf-8")
        return _listed(text)
    text = (HERE / "networks" / NETWORK.get(case, case) / "net" / "inventory.yaml").read_text(encoding="utf-8")
    return _listed(text)


def _listed(text):
    return [(m.group(1), (re.search(r"device_type: (\w+)", m.group(0)) or [None, "cisco_ios"])[1])
            for m in re.finditer(r"- \{name: ([\w-]+),[^}]*\}", text)]


def build(case, dest, arm="skill", now=None, plugin=True):
    """plugin False: no copy of the skill, for a run that has the plugin installed."""
    now, dest = now or dt.datetime.now(), Path(dest)
    net = dest / "net"
    if case == "lab":
        for name in LAB:
            shutil.copytree(FX / "lab-v2" / name, net / "lab" / name)
        (net / "inventory.yaml").write_text(
            "devices:\n" + "".join(f"  - {{name: {n}, site: lab, device_type: {t}}}\n" for n, t in LAB.items()), encoding="utf-8")
    elif case == "company":
        make_company.make(net)
    else:
        shutil.copytree(HERE / "networks" / NETWORK.get(case, case) / "net", net)
    not_read = refused(NETWORK.get(case, case))
    snap = net / ".snapshot"
    snap.mkdir()
    (snap / "last-report.json").write_text(json.dumps({
        "taken": (now - dt.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M"), "target": "all",
        "devices_ok": [n for n, t in devices(case) if t in USES and n not in not_read["failed"]],
        "failures": [{"device": d, "error": e} for d, e in not_read["failed"].items()],
        "unsupported_commands": not_read["commands"], "command_errors": {}}, indent=1), encoding="utf-8")
    if case == "support":
        shutil.copy(HERE / "answer-format.md", dest / "answer-format.md")
        empty = {"supported": None, "first_release": None, "planned": None, "configured": None, "sources": [], "note": None}
        (dest / "answers.json").write_text(json.dumps({
            "answers": [{"device": n, "use": u, **empty} for n, t in devices(case) for u in USES[t]], "data_problems": []}, indent=1),
            encoding="utf-8")
    if case == "audit":                     # an empty list: finding the devices and uses is part of the test
        shutil.copy(HERE / "audit-format.md", dest / "audit-format.md")
        (dest / "audit.json").write_text("[]\n", encoding="utf-8")
    if arm == "checklist":
        (dest / "checklist.md").write_text(checklist(), encoding="utf-8")
    if arm == "skill" and plugin:
        for part in SHIPPED:
            shutil.copytree(PLUGIN / part, dest / "network-ops" / part, ignore=shutil.ignore_patterns(*LEFT_OUT))
    (dest / "prompt.txt").write_text(prompt(case, arm), encoding="utf-8")
    return dest


# ---------- nothing of a key may reach a run ----------
KEY_FILES = re.compile(r"-key\.ya?ml$|^(pqc_(grade|kit)|newcomer_grade|make_company)\.py$|^test_|^graders$|^case\.yaml$")
POST_QUANTUM = re.compile(r"post-quantum|ml-?kem|\bpqc\b")


def _flat(text):
    return " ".join(str(text).split()).lower()


def key_sentences():
    """The sentences only an answer key holds: every why, unsure, what, trap and note, as they are compared."""
    out = set()
    for path in KEYS.glob("*-key.yaml"):
        text = re.sub(r"(?m)^\s*#.*$", "", path.read_text(encoding="utf-8"))
        for m in re.finditer(r"\b(?:why|unsure|what|trap|note|says|wrong): (.+?)(?=\}?$)", text, re.M):
            s = _flat(m.group(1).strip("\"'"))
            out |= {s} if len(s.split()) > 3 else set()
    return out


def leaks(dest):
    """Everything of an answer key, a grader or a test in a workspace: [] when clean. A file outside ./net that
    names a device of a made-up network is one too, and one that names a lab device beside a post-quantum word:
    it could state an answer. The lab's names alone are fine: the snapshot skill's example inventory has them."""
    dest, bad, secrets = Path(dest), [], key_sentences()
    names = {n for c in CASES for n, _ in devices(c)}
    for p in dest.rglob("*"):
        where = p.relative_to(dest).as_posix()
        if p.name in LEFT_OUT or KEY_FILES.search(p.name):
            bad.append(where)
        elif p.is_file():
            text = _flat(p.read_text(encoding="utf-8", errors="replace"))
            bad += [f"{where} holds a key's sentence: {s[:60]}" for s in secrets if s in text]
            if not where.startswith("net/") and where != "answers.json":
                bad += [f"{where} names {n}" for n in sorted(names) if (n not in LAB or POST_QUANTUM.search(text))
                        and re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", text)]
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the folder for one blinded run of a post-quantum release eval.")
    ap.add_argument("case", choices=CASES)
    ap.add_argument("dest")
    ap.add_argument("--arm", choices=["skill", "plain", "checklist"], default="skill")
    ap.add_argument("--in-place", action="store_true", help="for the case files' scaffold.sh: into a folder that is there, "
                                                             "with no copy of the skill and no prompt.txt")
    a = ap.parse_args(argv)
    dest = Path(a.dest).resolve()
    if a.in_place:
        build(a.case, dest, plugin=False)
        (dest / "prompt.txt").unlink()
        return 0
    if a.arm == "plain" and a.case not in COMPARED or a.arm == "checklist" and a.case not in ASKS_NEWCOMER:
        ap.error(f"only {', '.join(COMPARED)} have a plain arm, and only {' and '.join(ASKS_NEWCOMER)} a checklist arm")
    if dest == ROOT or ROOT in dest.parents:
        ap.error(f"{dest} is inside the repo, where a run could read the answer keys")
    if dest.exists():
        ap.error(f"{dest} is there already: give a new folder for every run")
    build(a.case, dest, a.arm)
    bad = leaks(dest)
    if bad:
        shutil.rmtree(dest)
        print("not built, it would hold key or test files: " + "; ".join(bad[:10]), file=sys.stderr)
        return 1
    print(dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
