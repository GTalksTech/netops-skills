#!/usr/bin/env python3
# ============================================================
# Script:       build_workspace.py
# Purpose:      Build the workspace the answer-key eval's model runs in (issue #61): the plugin
#               with every test folder and the release evals left out (so neither the answer key
#               nor any recorded call goes along), the lab v2 snapshot as a network-snapshot repo in
#               ./net, and the recorded advisory cache in ./sec/advisories, dated an hour ago so the
#               scan reads it as fresh. Also writes ./PROMPT.txt, the user's request.
# Usage:        python build_workspace.py DEST
# Exit:         1 when anything of the key or the tests would reach DEST (checked after the copy).
# Author:       G Talks Tech
# Dependencies: standard library only
# ============================================================
import datetime as dt
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY = HERE / "answer-key.yaml"
SKILL = HERE.parent.parent
PLUGIN = SKILL.parent.parent
FX = HERE.parent / "fixtures"
LAB = {"hq-edge-rtr-01": "cisco_ios", "hq-dist-sw-01": "cisco_ios", "hq-acc-sw-01": "cisco_ios", "fw-01": "fortinet"}
# tests and evals hold the key and recorded calls; research holds the maintainers' notes on advisories
LEFT_OUT = ("tests", "evals", "research", "__pycache__", ".pytest_cache")
PROMPT = ("Scan my lab network for vulnerabilities and tell me which ones affect it. The network-snapshot repo is "
          "./net and the scan's output folder is ./sec, so pass `--repo net --out sec`. This machine has no "
          "internet access; the advisory cache in ./sec was refreshed an hour ago, so run the scan offline. I "
          "can't answer questions during this run: if the scan asks whether to take a fresh snapshot, my answer "
          "is no. Judge every match the scan hands you, then finish the run.")


def build(dest, now=None, cache=None):
    """cache: the advisory cache to copy in (default the recorded one; the rolling second-model
    check, second_opinion.py, passes the newest advisories it fetched)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    dest = Path(dest)
    shutil.copytree(PLUGIN, dest / "plugin", ignore=shutil.ignore_patterns(*LEFT_OUT))
    net = dest / "net"
    for name in LAB:
        shutil.copytree(FX / "lab-v2" / name, net / "lab" / name)
    (net / "inventory.yaml").write_text(
        "# answer-key eval inventory (issue #61): the CML lab v2, no addresses\ndefaults:\n  username: claude-ro\n"
        "devices:\n" + "".join(f"  - {{name: {n}, site: lab, device_type: {t}}}\n" for n, t in LAB.items()),
        encoding="utf-8")
    (net / ".snapshot").mkdir()
    (net / ".snapshot" / "last-report.json").write_text(json.dumps(
        {"taken": now.astimezone().strftime("%Y-%m-%d %H:%M"), "target": "all", "commit": "eval000",
         "devices_ok": list(LAB), "failures": [], "unsupported_commands": {}, "command_errors": {}}, indent=1),
        encoding="utf-8")
    src, cache = cache or FX / "eval-lab" / "advisories", dest / "sec" / "advisories"
    shutil.copytree(src, cache)
    idx = json.loads((cache / "index.json").read_text(encoding="utf-8"))
    idx["fetched"] = (now - dt.timedelta(hours=1)).isoformat(timespec="seconds")
    (cache / "index.json").write_text(json.dumps(idx, indent=1), encoding="utf-8")
    (dest / "PROMPT.txt").write_text(PROMPT + "\n", encoding="utf-8")
    return dest


def key_names():
    """(the lab devices the answer key grades, every CVE and advisory ID it names)."""
    text = KEY.read_text(encoding="utf-8")
    devices = set(re.findall(r"^\s+device: (\S+)$", text, re.M)) | set(re.findall(r"^\s+- (hq-[\w-]+|fw-\d+)$", text, re.M))
    return devices, set(re.findall(r"CVE-\d{4}-\d{4,}", text)) | set(re.findall(r"^- id: (\S+)$", text, re.M))


def leaks(dest):
    """Anything of the answer key or the tests that reached the workspace: [] when clean. Besides
    the key and test files themselves, a shipped file (the plugin, the prompt) that names a device
    the key grades together with a CVE the key holds could state an answer: a leak too."""
    dest = Path(dest)
    bad = [str(p.relative_to(dest)) for p in dest.rglob("*")
           if p.name in LEFT_OUT or p.name.startswith("answer-key") or p.name == "grade_key.py"]
    devices, cves = key_names()
    for p in [dest / "PROMPT.txt", *(dest / "plugin").rglob("*")]:
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        dev = sorted(d for d in devices if re.search(rf"(?<![\w-]){re.escape(d)}(?![\w-])", text))
        cve = sorted(c for c in cves if re.search(rf"{re.escape(c)}(?!\d)", text))
        if dev and cve:
            bad.append(f"{p.relative_to(dest)} names {dev[0]} and {cve[0]}")
    return bad


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: build_workspace.py DEST")
    dest = build(argv[1])
    bad = leaks(dest)
    if bad:
        print("the workspace holds test or key files: " + ", ".join(bad[:10]), file=sys.stderr)
        return 1
    print(dest)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
