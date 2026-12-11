#!/usr/bin/env python3
# ============================================================
# Script:       build_workspace.py
# Purpose:      Build the workspace the answer-key eval's model runs in (issue #61): the plugin
#               with every test folder and the release evals left out (so neither the answer key
#               nor any recorded call goes along), the lab v2 snapshot as a network-snapshot repo in
#               ./net, and the recorded advisory cache in ./sec/advisories, dated an hour ago so the
#               scan reads it as fresh. Also writes ./PROMPT.txt, the user's request.
#               Lives in evals/network-vuln-scan at the repo root, outside the plugin: Claude Code
#               installs a plugin's whole folder, so nothing of the key may sit under plugins/.
#               The release eval's run_local.py uses plugin_leaks() on the plugin it hands the model.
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
REPO = HERE.parents[1]
PLUGIN = REPO / "plugins" / "network-ops"
SKILL = PLUGIN / "skills" / "network-vuln-scan"
FX = SKILL / "tests" / "fixtures"
LAB = {"hq-edge-rtr-01": "cisco_ios", "hq-dist-sw-01": "cisco_ios", "hq-acc-sw-01": "cisco_ios", "fw-01": "fortinet"}
# tests and evals hold recorded calls and graders; research holds the maintainers' notes on advisories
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


KEY_FILES = ("answer-key", "grade_key.py", "second_opinion.py", "record_cache.py", "record_report.py",
             "build_workspace.py", "test_answer_key_eval.py", "test_second_opinion.py")


def _is_key_file(p):
    return p.name in LEFT_OUT or p.name.startswith(KEY_FILES)


def _names_a_key_call(p, devices, cves):
    """'names <device> and <cve>' when the file names a device the key grades with a CVE it holds."""
    text = p.read_text(encoding="utf-8", errors="replace")
    dev = sorted(d for d in devices if re.search(rf"(?<![\w-]){re.escape(d)}(?![\w-])", text))
    cve = sorted(c for c in cves if re.search(rf"{re.escape(c)}(?!\d)", text))
    return f"names {dev[0]} and {cve[0]}" if dev and cve else None


def plugin_leaks(plugin, root=None):
    """Anything of the answer key, the eval or the tests in a plugin folder a model will be given:
    [] when clean. Paths are shown relative to root (default the plugin folder)."""
    plugin = Path(plugin)
    root = Path(root) if root else plugin
    bad = [str(p.relative_to(root)) for p in plugin.rglob("*") if _is_key_file(p)]
    devices, cves = key_names()
    for p in plugin.rglob("*"):
        if p.is_file() and not _is_key_file(p):
            hit = _names_a_key_call(p, devices, cves)
            if hit:
                bad.append(f"{p.relative_to(root)} {hit}")
    return bad


def leaks(dest):
    """Anything of the answer key or the tests that reached the workspace: [] when clean. Besides
    the key and test files themselves, a shipped file (the plugin, the prompt) that names a device
    the key grades together with a CVE the key holds could state an answer: a leak too."""
    dest = Path(dest)
    bad = [str(p.relative_to(dest)) for p in dest.rglob("*")
           if _is_key_file(p) and not p.is_relative_to(dest / "plugin")]
    bad += plugin_leaks(dest / "plugin", dest)
    hit = _names_a_key_call(dest / "PROMPT.txt", *key_names())
    if hit:
        bad.append(f"PROMPT.txt {hit}")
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
