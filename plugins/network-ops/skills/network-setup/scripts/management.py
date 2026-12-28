#!/usr/bin/env python3
# ============================================================
# Script:       management.py
# Purpose:      Add a Check Point management server to the snapshot repo's inventory.yaml. A gateway's
#               VPN settings are kept there, not on the gateway, so without it a snapshot misses them.
#               Shows what it would add; saves only with --write, after the user's yes (ADR 0002).
# Usage:        python management.py --name NAME --host ADDRESS --username USER [--credential NAME]
#                 [--site SITE] [--port N] [--ca-file FILE | --accept-certificate]
#                 [--repo PATH | --network NAME] [--write]
# Dependencies: pyyaml
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        One JSON report on stdout: status "ask_certificate" (nothing is saved until the user
#               chooses), "ready", "already", "clash" or "saved". It opens one TLS connection to the server, to
#               see whether this computer trusts its certificate. It sends no login and no request.
#               Errors are one JSON line on stderr, exit code 3, as in inventory.py.
# ============================================================
import argparse
import json
import socket
import ssl
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq

prereq.require_packages("network-setup")
import inventory
import snapshotrepo
from devicefacts.checkpoint import KEY

TIMEOUT = 10


def certificate(host, port=443, ca_file=None):
    """{trusted: true, false or null when the server could not be asked, why}. Sends nothing but the TLS handshake."""
    try:
        context = ssl.create_default_context(cafile=ca_file)
    except (OSError, ssl.SSLError) as e:
        raise inventory.InventoryError("bad_value", f"{ca_file} can't be read as a certificate file ({type(e).__name__})")
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=host):
                return {"trusted": True, "why": None}
    except ssl.SSLCertVerificationError as e:
        return {"trusted": False, "why": e.verify_message}
    except (OSError, ValueError) as e:      # no route, refused, timed out, or no TLS there
        return {"trusted": None, "why": f"{host} port {port} did not answer with TLS: {type(e).__name__}"}


def plan(repo, name, host, username, credential=None, site=None, port=None, ca_file=None, accept=False):
    """What adding this server would do, as inventory.plan() has it: status, add, preview, certificate. Changes nothing."""
    path = Path(repo) / "inventory.yaml"
    text, data = inventory._read(path)
    if text is None:
        raise inventory.InventoryError("bad_inventory", f"there is no inventory at {path}: add the devices first")
    for what, value in (("name", name), ("site", site)):
        if value is not None and inventory._bad_name(value):
            raise inventory.InventoryError("bad_value", f"{what} {value[:80]!r} {inventory._bad_name(value)}")
    if not inventory._valid_host(host):
        raise inventory.InventoryError("bad_value", "the address is not a valid IP address or DNS name")
    for what, value in (("username", username), ("credential", credential)):
        if value is not None and not (value and value == value.strip() and value.isprintable()):
            raise inventory.InventoryError("bad_value", f"{what} is empty, or has a space at an end or a control character in it")
    ca_file = str(Path(ca_file).expanduser().resolve()) if ca_file else None
    entry = {"name": name, "host": host, "username": username, "credential": credential, "site": site, "port": port,
             "ca_file": ca_file, "verify_tls": False if accept else None}
    entry = {k: v for k, v in entry.items() if v is not None}
    out = {"kind": "management-plan", "path": str(path), "sha256": inventory._digest(text), "new_defaults": None, "key": KEY,
           "status": "ready", "add": [], "preview": [], "certificate": None, "with": None, "written": False}
    for x in data.get(KEY) or []:
        same = inventory._same(entry, {"name": x.get("name", ""), "host": x.get("host", "")})
        if same:
            return {**out, "status": "already" if len(same) == 2 else "clash",
                    "with": {"name": x.get("name"), "host": x.get("host"), "same": same}}
    if not accept:
        out["certificate"] = certificate(host, port or 443, ca_file)
        if out["certificate"]["trusted"] is False:
            return {**out, "status": "ask_certificate"}
    out["add"] = [entry]
    out["preview"] = inventory._build(path, text, data, out["add"], KEY)[1]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Add a Check Point management server to the inventory. Shows the result; "
                                 "saves it only with --write.")
    ap.add_argument("--name", required=True, help="a short name for the server")
    ap.add_argument("--host", required=True, help="its address")
    ap.add_argument("--username", required=True, help="the read-only administrator the API is read with")
    ap.add_argument("--credential", help="the stored password's name, when it is not the username")
    ap.add_argument("--site", help="the site it belongs to")
    ap.add_argument("--port", type=int, help="the web API's port, when it is not 443")
    trust = ap.add_mutually_exclusive_group()
    trust.add_argument("--ca-file", help="a file with the certificate to trust for this server")
    trust.add_argument("--accept-certificate", action="store_true",
                       help="don't check its certificate (the user's own choice: a lab, or a network they trust)")
    where = ap.add_mutually_exclusive_group()
    where.add_argument("--repo", help="the snapshot repo; default: the one chosen on first use")
    where.add_argument("--network", help="this network's snapshot repo")
    ap.add_argument("--write", action="store_true", help="save it (only after the user approved what was shown)")
    a = ap.parse_args(argv)
    try:
        loc = snapshotrepo.resolve(repo=a.repo, network=a.network)
        report = plan(loc["path"], a.name, a.host, a.username, a.credential, a.site, a.port, a.ca_file, a.accept_certificate)
        if a.write and report["add"]:
            report = {**inventory.write(report), "status": "saved"}
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e)
    snapshotrepo.announce(loc)
    print(json.dumps({**report, **snapshotrepo.report_fields(loc)}, indent=1))


if __name__ == "__main__":
    main()
