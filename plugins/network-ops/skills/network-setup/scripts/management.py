#!/usr/bin/env python3
# ============================================================
# Script:       management.py
# Purpose:      Add a Check Point management server to the snapshot repo's inventory.yaml. A gateway's
#               VPN settings are kept there, not on the gateway, so without it a snapshot misses them.
#               Shows what it would add; saves only with --write, after the user's yes (ADR 0002).
# Usage:        python management.py --name NAME --host ADDRESS --username USER [--credential NAME]
#                 [--site SITE] [--port N] [--domain NAME] [--fingerprint HEX | --ca-file FILE | --accept-certificate]
#                 [--repo PATH | --network NAME] [--write]
# Dependencies: pyyaml
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        One JSON report on stdout: status "ask_certificate" (nothing is saved until the user
#               chooses), "ask_host" (the certificate is for another name), "ready", "change" (the server is
#               listed with other settings, `replaces`), "already", "clash" or "saved". It opens one TLS connection to the server, to
#               see whether this computer trusts its certificate. --fingerprint
#               is the user's word that the certificate is the server's own: it is saved in <repo>/certificates/,
#               and only that one is trusted for this server. It sends no login and no request.
#               Errors are one JSON line on stderr, exit code 3, as in inventory.py.
# ============================================================
import argparse
import hashlib
import json
import re
import socket
import ssl
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq

prereq.require_packages("network-setup")
import inventory
import snapshotrepo
from devicelogin import tls
from devicefacts.checkpoint import KEY

TIMEOUT = 10
OTHER_NAME = (62, 64)       # OpenSSL's codes for a certificate made for another host name, or another address


def _names(cert):
    """The names and addresses a certificate is good for. Its common name counts only when it lists no names."""
    listed = [v for k, v in cert.get("subjectAltName") or () if k in ("DNS", "IP Address")]
    return listed or [v for part in cert.get("subject") or () for k, v in part if k == "commonName"]


def _print(pem):
    """The SHA-256 fingerprint of a certificate, as 'api fingerprint' writes it on the server."""
    return ":".join(re.findall("..", hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()))


def _saved(path):
    """The text of a saved certificate, or None."""
    try:
        return Path(path).read_text(encoding="ascii")
    except (OSError, ValueError):
        return None


def _own(host, port, fingerprint):
    """The certificate the server sends, when it has this fingerprint."""
    try:
        pem = ssl.get_server_certificate((host, port), timeout=TIMEOUT)
    except (OSError, ValueError) as e:
        raise inventory.InventoryError("no_answer", f"{host} port {port} did not answer with TLS: {type(e).__name__}")
    if re.sub(r"[^0-9A-F]", "", fingerprint.upper().replace("SHA256", "")) != _print(pem).replace(":", ""):
        raise inventory.InventoryError("other_certificate", f"the certificate {host} sends has another fingerprint: {_print(pem)}")
    return pem


def certificate(host, port=443, ca_file=None, pem=None):
    """{trusted: true, false or null when the server could not be asked, why, and when it is not trusted the certificate's
    SHA-256 fingerprint, or its names when only those don't fit the host}. Sends nothing but the TLS handshake. pem: a certificate to
    trust that is not in a file yet."""
    try:
        context = tls.context(ca_file, pem)
    except (OSError, ssl.SSLError) as e:
        raise inventory.InventoryError("bad_value", f"{ca_file} can't be read as a certificate file ({type(e).__name__})")

    def shake():
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=host) as s:
                return s.getpeercert()
    try:
        try:
            shake()
            return {"trusted": True, "why": None}
        except ssl.SSLCertVerificationError as e:
            if e.verify_code not in OTHER_NAME:
                return {"trusted": False, "why": e.verify_message,
                        "fingerprint": _print(ssl.get_server_certificate((host, port), timeout=TIMEOUT))}
            context.check_hostname = False          # only to read whose certificate it is
            return {"trusted": False, "why": e.verify_message, "names": _names(shake())}
    except (OSError, ValueError) as e:      # no route, refused, timed out, or no TLS there
        return {"trusted": None, "why": f"{host} port {port} did not answer with TLS: {type(e).__name__}"}


def plan(repo, name, host, username, credential=None, site=None, port=None, ca_file=None, accept=False, domain=None,
         fingerprint=None):
    """What adding this server would do, as inventory.plan() has it: status, add, preview, certificate. A server that is
    listed with the same name and address gets the settings given here, and keeps its others. Changes nothing."""
    path = Path(repo) / "inventory.yaml"
    text, data = inventory._read(path)
    if text is None:
        raise inventory.InventoryError("bad_inventory", f"there is no inventory at {path}: add the devices first")
    for what, value in (("name", name), ("site", site)):
        if value is not None and inventory._bad_name(value):
            raise inventory.InventoryError("bad_value", f"{what} {value[:80]!r} {inventory._bad_name(value)}")
    if not inventory._valid_host(host):
        raise inventory.InventoryError("bad_value", "the address is not a valid IP address or DNS name")
    for what, value in (("username", username), ("credential", credential), ("domain", domain)):
        if value is not None and not (value and value == value.strip() and value.isprintable()):
            raise inventory.InventoryError("bad_value", f"{what} is empty, or has a space at an end or a control character in it")
    pem = _own(host, port or 443, fingerprint) if fingerprint else None
    ca_file = Path(repo) / "certificates" / f"{name}.pem" if pem else ca_file
    ca_file = str(Path(ca_file).expanduser().resolve()) if ca_file else None
    entry = {"name": name, "host": host, "username": username, "credential": credential, "site": site, "port": port, "domain": domain,
             "ca_file": ca_file, "verify_tls": False if accept else None}
    entry = {k: v for k, v in entry.items() if v is not None}
    out = {"kind": "management-plan", "path": str(path), "sha256": inventory._digest(text), "new_defaults": None, "key": KEY,
           "status": "ready", "add": [], "preview": [], "certificate": None, "with": None, "replaces": None, "pem": pem, "written": False}
    for x in data.get(KEY) or []:
        same = inventory._same(entry, {"name": x.get("name", ""), "host": x.get("host", "")})
        if same == ["address"] and x.get("domain") != domain:
            continue                                # another domain of the same multi-domain server
        if len(same) == 2:
            drop = "ca_file" if accept else "verify_tls" if ca_file else None
            entry, out["replaces"] = {**{k: v for k, v in x.items() if k != drop}, **entry}, x
        if same:
            out["with"] = {"name": x.get("name"), "host": x.get("host"), "same": same}
            if len(same) == 1 or entry == x and (not pem or _saved(ca_file) == pem):
                return {**out, "status": "clash" if len(same) == 1 else "already", "replaces": None}
            out["status"] = "change"
            break
    if entry.get("verify_tls") is not False:
        out["certificate"] = got = certificate(host, entry.get("port") or 443, None if pem else entry.get("ca_file"), pem)
        if got["trusted"] is False:
            return {**out, "status": "ask_host" if got.get("names") else "ask_certificate"}
    out["add"] = [entry]
    out["preview"] = (inventory._swap(path, text, data, out["replaces"], entry, KEY) if out["replaces"]
                      else inventory._build(path, text, data, out["add"], KEY))[1]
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
    ap.add_argument("--domain", help="the domain to log in to, on a multi-domain server")
    trust = ap.add_mutually_exclusive_group()
    trust.add_argument("--fingerprint", help="trust the certificate the server sends, which has this SHA-256 fingerprint")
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
        report = plan(loc["path"], a.name, a.host, a.username, a.credential, a.site, a.port, a.ca_file,
                      a.accept_certificate, a.domain, a.fingerprint)
        pem = report.pop("pem")
        if a.write and report["add"]:
            if pem:
                own = Path(report["add"][0]["ca_file"])
                own.parent.mkdir(exist_ok=True)
                own.write_text(pem, encoding="ascii")
            report = {**inventory.write(report), "status": "saved"}
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e)
    snapshotrepo.announce(loc)
    print(json.dumps({**report, **snapshotrepo.report_fields(loc)}, indent=1))


if __name__ == "__main__":
    main()
