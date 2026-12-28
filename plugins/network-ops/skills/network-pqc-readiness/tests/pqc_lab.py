# The small network the post-quantum readiness tests audit, and the answers a model would write for
# it. Not a test file. Seam: the skill's own command (arguments in; the printed JSON, the exit code,
# the report files and the inventory out), with vendor pages served from fixtures/vendor-pages.
#   hq-edge-rtr-01  the lab v2 router's saved output (a virtual image, IOS XE 17.16.1a)
#   branch-rtr-01   a hardware router of a made-up model, release given by the test
#   srx-01          a platform no ticket covers
import copy
import csv
import datetime as dt
import importlib.util
import json
import shutil
import sys
import urllib.error
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import readiness  # noqa: E402
import vendorpages  # noqa: E402

FX = HERE / "fixtures"
NOW = dt.datetime(2026, 12, 23, 9, 0)
LAB, HW = "hq-edge-rtr-01", "branch-rtr-01"
SSH_PAGE = "https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/pqc-for-ssh.html"
BLOG = "https://blogs.cisco.com/networking/understanding-quantum-risk-and-the-role-of-pqc-in-the-wan"
NOTES = "https://www.cisco.com/example/made-up-release-notes.html"
FORTI_NEWS = "https://community.fortinet.com/example/made-up-article"
PAGES = {SSH_PAGE: "cisco-pqc-for-ssh.html", BLOG: "cisco-blog-pqc-wan.html", NOTES: "made-up-release-notes.html",
         FORTI_NEWS: "made-up-fortios-notes.html"}
KEX = ("KEX Algorithms:curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
       "ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512")
ONLY_26_1 = ("Starting in IOS XE 26.1, PQC can be configured only on these platforms in autonomous mode: C8100, C8200, "
             "C8300, C8400, and C8500 Series Secure Routers.")
SHEETS = ("Findings", "Sources", "Certificates", "Seen, not audited", "Not checked")
PLANNED = "27.1.1 (planned): Adds ML-KEM (FIPS 203) for IKEv2/IPsec VPNs, MACsec, SSH, SD-WAN IPsec, and TLS."


def serve(monkeypatch, blocked=()):
    """Vendor pages from the saved copies. blocked: hosts that answer 403. Returns the pages asked for."""
    asked = []

    def get(url):
        asked.append(url)
        if any(host in url for host in blocked):
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
        if url not in PAGES:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return url, "text/html; charset=UTF-8", (FX / "vendor-pages" / PAGES[url]).read_bytes()
    monkeypatch.setattr(vendorpages, "http_get", get)
    monkeypatch.setattr(readiness, "_now", lambda: NOW)
    return asked


def hardware(release, model="C8999"):
    ssh = (FX / "lab-v2" / LAB / "show-ip-ssh.txt").read_text(encoding="utf-8")
    return {"show-version.txt": f"Cisco IOS XE Software, Version {release}\n"
                                f"cisco {model} (1RU) processor with 1795999K/6147K bytes of memory.\n",
            "show-ip-ssh.txt": ssh,
            "show-running-config-view-full.txt": f"hostname {HW}\nip ssh version 2\nline vty 0 4\n transport input ssh\n"}


def whole(file, text):
    """A running config as a device prints it, with its closing 'end'. Any other file stays as it is."""
    return text if not file.startswith("show-running-config") or text.endswith("\nend\n") else text + "end\n"


def network(tmp_path, extra=None, only=(LAB, "srx-01")):
    """Write a snapshot repo. extra: {device: {file: text}} for more Cisco devices. Returns its path."""
    repo = tmp_path / "network-snapshots"
    rows = {LAB: "site: hq", "srx-01": "site: branch1, device_type: juniper_junos"}
    lines = ["# the lab, kept by hand", "defaults: {device_type: cisco_ios}", "devices:"]
    lines += [f"  - {{name: {n}, {rows[n]}}}" for n in only]
    lines += [f"  - {{name: {n}, site: branch1}}" for n in extra or {}]
    repo.mkdir()
    (repo / "inventory.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if LAB in only:
        shutil.copytree(FX / "lab-v2" / LAB, repo / "hq" / LAB)
    if "srx-01" in only:                # a platform the audit does not cover, with a snapshot all the same
        (repo / "branch1" / "srx-01").mkdir(parents=True)
        (repo / "branch1" / "srx-01" / "show-version.txt").write_text("Junos: 23.4R2\n", encoding="utf-8")
    for name, files in (extra or {}).items():
        (repo / "branch1" / name).mkdir(parents=True)
        for fn, text in files.items():
            (repo / "branch1" / name / fn).write_text(whole(fn, text), encoding="utf-8")
    (repo / ".snapshot").mkdir()
    (repo / ".snapshot" / "last-report.json").write_text(json.dumps(
        {"taken": "2026-12-20 09:00", "devices_ok": list(only) + list(extra or {})}), encoding="utf-8")
    return repo


def command(monkeypatch, capsys, *argv):
    """Run the skill's command. Returns (exit code, its JSON or None, stderr): what it prints, with the parts it only
    writes to a file (the whole first pass, and each finding and certificate of the report)."""
    monkeypatch.setattr(sys, "argv", ["readiness.py", "run", *map(str, argv)])
    try:
        code = readiness.main()
    except SystemExit as e:
        code = e.code
    out, err = capsys.readouterr()
    return code, whole_answer(json.loads(out)) if out.strip() else None, err


def whole_answer(got):
    if got["status"] == "judge":
        return {**got, **json.loads(Path(got["first_pass"]).read_text(encoding="utf-8"))}
    if got["status"] == "done" and "json" in got.get("report", {}):
        rep = json.loads(Path(got["report"]["json"]).read_text(encoding="utf-8"))
        return {**got, **{k: rep[k] for k in ("findings", "certificates")}}
    return got


def source(quote, url):
    return {"url": url, "quote": quote}


def support(release="17.16.1a", **parts):
    """A complete three-part support answer: not on this release, added by 26.1, planned in 27.1.1."""
    return {"release": release,
            "running": {"answer": "no", "sources": [source(ONLY_26_1, SSH_PAGE)]},
            "first_release": {"answer": "26.1", "sources": [source(ONLY_26_1, SSH_PAGE)]},
            "planned": {"answer": "27.1.1", "sources": [source(PLANNED, BLOG)]}, **parts}


def ssh(device=LAB, **fields):
    """The model's answer for SSH on a device whose saved algorithms hold no ML-KEM."""
    return copy.deepcopy({"device": device, "use": "ssh", "answer": "found", "post_quantum": "not configured",
                          "evidence": [{"file": "show-ip-ssh.txt", "text": KEX}], "support": support(),
                          "how": "Allow mlkem768x25519-sha256.",
                          "reasoning": "SSH is on and none of its key exchange algorithms is ML-KEM.", **fields})


def audit(monkeypatch, capsys, repo, *findings, releases=(), leave_out=(), argv=()):
    """Both passes, as the skill runs them: the first pass, the model's findings file, the second
    pass. Uses the test says nothing about get an unconfirmed answer, so a platform that answers for
    more uses later changes no test here. leave_out: (device, use) pairs with no answer at all."""
    base = ["--repo", repo, "--folder", repo.parent / "network-pqc-readiness", *argv]
    code, first, err = command(monkeypatch, capsys, *base)
    assert code == 0 and first["status"] == "judge", err
    done = {(f.get("device"), f.get("use")) for f in findings} | set(leave_out)
    rest = [{"device": d["name"], "use": a["use"], "answer": "unconfirmed", "reasoning": "Not part of this test.",
             "settled_by": "Nothing here."}
            for d in first["devices"] for a in d["answer_for"] if (d["name"], a["use"]) not in done]
    doc = {"model_releases": list(releases), "findings": list(findings) + rest}
    Path(first["findings_file"]).write_text(json.dumps(doc), encoding="utf-8")
    code, got, err = command(monkeypatch, capsys, *base, "--judged")
    if got and "--skip-privacy" in got.get("answers", {}).values():     # test_pqc_privacy_rank.py answers it
        code, got, err = command(monkeypatch, capsys, *base, "--judged", "--skip-privacy")
    assert got is not None, err
    return code, got


def reasons(got, device, use):
    """The reasons one device and use was rejected for, as one text."""
    return " | ".join(r["reason"] for r in got["rejected"] if (r["device"], r["use"]) == (device, use))


needs_excel = pytest.mark.skipif(importlib.util.find_spec("openpyxl") is None, reason="needs the Excel package openpyxl")


def sheet(got, name="Findings"):
    """The rows of one sheet of the workbook, or of its CSV file, as mappings by column name. A number in the
    workbook is text in a CSV."""
    if "xlsx" in got["report"]:
        openpyxl = pytest.importorskip("openpyxl")
        head, *rows = openpyxl.load_workbook(got["report"]["xlsx"])[name].iter_rows(values_only=True)
        return [dict(zip(head, ["" if v is None else v for v in r])) for r in rows]
    stem = name.lower().replace(",", "").replace(" ", "-")
    path, = [p for p in got["report"]["csv"] if f"-{stem}" in Path(p).name]
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def report_text(got):
    """Every word of every report file of a run, to look for what must not be there."""
    files = [Path(got["report"][k]).read_text(encoding="utf-8") for k in ("html", "json")]
    return "".join(files) + "".join(str(sheet(got, n)) for n in SHEETS)
