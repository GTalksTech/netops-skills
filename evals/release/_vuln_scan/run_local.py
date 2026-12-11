# ============================================================
# Script:       run_local.py
# Purpose:      Run the network-vuln-scan release evals (issue #40) on a machine where
#               `claude plugin eval` cannot run them: it refuses any case that grants a shell tool
#               without an OS sandbox (native Windows; Linux without bubblewrap). Same cases, same
#               workspaces: each case.yaml's prompt goes to a `claude -p` child with only this
#               plugin loaded, in a fresh workspace built by workspace.py, then grade.py checks the
#               report JSON, the commands and the reply. The plugin the child gets is a copy without
#               its tests, evals and research folders, checked before any run: no answer-key file
#               and no file naming a key device with a key CVE (the key itself lives outside the
#               plugin, in repo-root evals/network-vuln-scan, and is read only by grade.py).
# Author:       G Talks Tech
# Usage:        python evals/release/_vuln_scan/run_local.py --model claude-opus-5-5 [--effort medium] [--case lab ...]
#                                   [--out DIR]
# Notes:        Not a sandbox. Guards instead: the child may run only python (and read files);
#               every python it starts gets a sitecustomize that refuses network connections (no
#               live advisory fetch, no device) and points HOME/USERPROFILE at a throwaway folder,
#               so the user's ~/network-security and ~/network-snapshots are never read or written.
#               Needs the claude CLI signed in; never reads or needs a secret itself.
# Dependencies: pyyaml; the claude CLI (Claude Code) on PATH
# ============================================================
"""Run the network-vuln-scan release evals through claude -p and grade them (issue #40)."""
import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SUITE = HERE.parent                                 # evals/release: outside the plugin
PLUGIN = HERE.parents[2] / "plugins" / "network-ops"
sys.path.insert(0, str(HERE))
from grade import KEY_EVAL, grade  # noqa: E402
from workspace import SCENARIOS, build  # noqa: E402

GUARD = '''# eval guard (network-vuln-scan run_local.py): no network, throwaway home
import os, socket
_home = os.environ.get("EVAL_FAKE_HOME")
if _home:
    os.environ["HOME"] = os.environ["USERPROFILE"] = _home
_LOCAL = ("127.0.0.1", "::1", "localhost")
_connect = socket.socket.connect
def _guarded(self, addr):
    if isinstance(addr, tuple) and addr and addr[0] not in _LOCAL:
        raise OSError("eval run: network access is blocked (offline eval)")
    return _connect(self, addr)
socket.socket.connect = _guarded
def _no_conn(address, *a, **k):
    if address and address[0] not in _LOCAL:
        raise OSError("eval run: network access is blocked (offline eval)")
    return _orig_cc(address, *a, **k)
_orig_cc = socket.create_connection
socket.create_connection = _no_conn
'''

TOOLS = ["Read", "Glob", "Grep", "Write", "Skill",
         "Bash(python *)", "Bash(python3 *)", "Bash(py *)",
         "PowerShell(python *)", "PowerShell(python3 *)", "PowerShell(py *)"]


def stage_plugin(root, plugin=PLUGIN):
    """The plugin folder the model is given: a copy of the plugin without its tests, evals and
    research (as the answer-key eval's workspace). Raises when any answer-key file, or a file that
    names a key device with a key CVE, is reachable from it."""
    sys.path.insert(0, str(KEY_EVAL))
    import build_workspace
    dest = Path(root) / "_plugin" / Path(plugin).name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(plugin, dest, ignore=shutil.ignore_patterns(*build_workspace.LEFT_OUT))
    bad = build_workspace.plugin_leaks(dest)
    if bad:
        raise RuntimeError("the plugin the model would get holds answer-key or test files: " + ", ".join(bad[:10]))
    return dest


def case_prompt(name):
    case = yaml.safe_load((SUITE / f"vuln-scan-{name}" / "case.yaml").read_text(encoding="utf-8"))
    ex = case["execution"]
    return ex["prompt"], ex.get("append_system_prompt"), ex.get("timeout_seconds", 900)


def parse_stream(text):
    """(reply, commands, result message) from claude's stream-json output."""
    commands, result = [], {}
    for line in text.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("type") == "assistant":
            for part in (m.get("message") or {}).get("content") or []:
                if part.get("type") == "tool_use" and "command" in (part.get("input") or {}):
                    commands.append(part["input"]["command"])
        elif m.get("type") == "result":
            result = m
    return result.get("result") or "", commands, result


def run_case(name, model, effort, root, out, plugin):
    ws = build(name, root / name)
    guard = root / "_guard"
    guard.mkdir(exist_ok=True)
    (guard / "sitecustomize.py").write_text(GUARD, encoding="utf-8")
    home = root / "_home"
    home.mkdir(exist_ok=True)
    prompt, system, timeout = case_prompt(name)
    env = {**os.environ, "PYTHONPATH": str(guard), "EVAL_FAKE_HOME": str(home)}
    cmd = [shutil.which("claude") or "claude", "-p", prompt, "--plugin-dir", str(plugin),
           "--model", model, "--effort", effort, "--output-format", "stream-json", "--verbose",
           "--permission-mode", "dontAsk", "--setting-sources", "local", "--strict-mcp-config",
           "--no-session-persistence", *(["--append-system-prompt", system] if system else []),
           "--allowedTools", *TOOLS]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        stdout, err = p.stdout, (p.stderr or "")[-2000:]
    except subprocess.TimeoutExpired as e:
        stdout, err = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "timeout"
    reply, commands, result = parse_stream(stdout)
    checks = grade(name, ws, reply, commands)
    d = out / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "trace.jsonl").write_text(stdout, encoding="utf-8")
    (d / "reply.md").write_text(reply, encoding="utf-8")
    rep = ws / "sec" / "reports" / "last-report.json"
    if rep.exists():
        shutil.copy(rep, d / "last-report.json")
    usage = result.get("usage") or {}
    return {"case": name, "passed": all(ok for _, ok, _ in checks) and bool(result) and not result.get("is_error"),
            "checks": [{"check": c, "passed": ok, "detail": det} for c, ok, det in checks],
            "commands": commands, "cost_usd": result.get("total_cost_usd"), "turns": result.get("num_turns"),
            "tokens": {k: usage.get(k) for k in ("input_tokens", "output_tokens", "cache_read_input_tokens",
                                                 "cache_creation_input_tokens")},
            "duration_s": round(time.time() - t0), "error": err if not result or result.get("is_error") else None}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True)
    ap.add_argument("--effort", default="medium")
    ap.add_argument("--case", nargs="*", choices=list(SCENARIOS), default=list(SCENARIOS))
    ap.add_argument("--out", help="results folder (default: a new temp folder)")
    a = ap.parse_args()
    out = Path(a.out or tempfile.mkdtemp(prefix="vulnscan-evals-"))
    out.mkdir(parents=True, exist_ok=True)
    real = Path.home() / "network-security"
    before = sorted((str(p), p.stat().st_mtime) for p in real.rglob("*")) if real.exists() else []
    results = []
    with tempfile.TemporaryDirectory(prefix="vulnscan-ws-") as tmp:
        plugin = stage_plugin(tmp)
        for name in a.case:
            r = run_case(name, a.model, a.effort, Path(tmp), out / a.model, plugin)
            results.append(r)
            print(f"{name}: {'PASS' if r['passed'] else 'FAIL'}  cost ${r['cost_usd']}  "
                  f"{[c['check'] for c in r['checks'] if not c['passed']] or ''}", flush=True)
    after = sorted((str(p), p.stat().st_mtime) for p in real.rglob("*")) if real.exists() else []
    summary = {"date": dt.date.today().isoformat(), "model": a.model, "effort": a.effort,
               "user_network_security_untouched": before == after,
               "passed": sum(r["passed"] for r in results), "total": len(results),
               "cost_usd": round(sum(r["cost_usd"] or 0 for r in results), 4), "cases": results}
    path = out / f"results-{a.model}.json"
    path.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(f"{summary['passed']}/{summary['total']} passed, ${summary['cost_usd']}, "
          f"~/network-security untouched: {summary['user_network_security_untouched']}  -> {path}")
    return 0 if summary["passed"] == summary["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
