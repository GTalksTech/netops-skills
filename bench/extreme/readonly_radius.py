#!/usr/bin/env python3
# ============================================================
# Script:       readonly_radius.py
# Purpose:      Give the EXOS bench switch a login that can read the whole config and change
#               nothing (issue #94). EXOS's own "user" level can't run 'show configuration'. With
#               RADIUS, the switch asks the server about every command before it runs it, and this
#               server says yes to reads only.
# Usage:        py bench/extreme/readonly_radius.py --listen 192.168.87.1 --switch 192.168.87.94
#               Runs until Ctrl+C. See README.md here.
# Dependencies: Python 3.9+, keyring.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (bench/extreme)
# Notes:        For the bench only: one switch, one account, on a host-only network. On a real
#               network use your own RADIUS server. Passwords come from the OS credential store
#               and are never printed.
# ============================================================
"""A RADIUS server for one bench switch that approves read commands only."""
import argparse
import hashlib
import hmac
import re
import socket
import struct
import sys

ACCESS_REQUEST, ACCEPT, REJECT = 1, 2, 3
USER_NAME, USER_PASSWORD, SERVICE_TYPE, VENDOR, MESSAGE_AUTH = 1, 2, 6, 26, 80
EXTREME, CLI_AUTHORIZATION, SHELL_COMMAND = 1916, 201, 202
# EXOS sends the first two words of a command. 'disable clipaging' is paging off for that session.
READS = re.compile(r"(show( \S+)*|disable clipaging|exit|quit|logout)")


def split(data):
    """[(type, value)] of RADIUS attributes laid end to end. ValueError when the lengths don't add up."""
    found = []
    while data:
        if len(data) < 2 or not 2 <= data[1] <= len(data):
            raise ValueError("malformed attribute")
        found.append((data[0], data[2:data[1]]))
        data = data[data[1]:]
    return found


def request(packet):
    """({standard attribute: value}, [every command it asks about])."""
    standard, commands = {}, []
    for kind, value in split(packet[20:]):
        if kind == VENDOR and value[:4] == struct.pack(">I", EXTREME):
            commands += [v for k, v in split(value[4:]) if k == SHELL_COMMAND]
        else:
            standard[kind] = value
    return standard, commands


def shown_password(hidden, authenticator, secret):
    """The password in a request (RFC 2865, section 5.2)."""
    plain, prev = b"", authenticator
    for i in range(0, len(hidden), 16):
        key = hashlib.md5(secret + prev).digest()
        prev = hidden[i:i + 16]
        plain += bytes(a ^ b for a, b in zip(prev, key))
    return plain.rstrip(b"\0")


def answer(packet, user, password, secret):
    """(the reply, a line for the screen) for one request."""
    authenticator = packet[4:20]
    standard, commands, extra = {}, [], b""
    try:
        standard, commands = request(packet)
        known = standard.get(USER_NAME) == user.encode() and hmac.compare_digest(
            shown_password(standard.get(USER_PASSWORD, b""), authenticator, secret), password.encode())
    except ValueError:
        known = False
    if commands:
        asked = [c.decode("utf-8", "replace").rstrip("\0") for c in commands]
        ok, what = known and len(asked) == 1 and bool(READS.fullmatch(asked[0])), repr(asked[0])
    else:
        ok, what = known, "login"
        if ok:      # an administrator who has to ask for every command
            extra = struct.pack(">BBI", SERVICE_TYPE, 6, 6) + \
                struct.pack(">BBIBBI", VENDOR, 12, EXTREME, CLI_AUTHORIZATION, 6, 1)
    head = struct.pack(">BBH", ACCEPT if ok else REJECT, packet[1], 20 + 18 + len(extra))
    tag = bytes([MESSAGE_AUTH, 18])
    signed = hmac.new(secret, head + authenticator + tag + bytes(16) + extra, "md5").digest()
    body = tag + signed + extra
    return head + hashlib.md5(head + authenticator + body + secret).digest() + body, \
        f"{'yes' if ok else 'NO '} {what}"


def serve(sock, switch, user, password, secret):
    sock.settimeout(1)      # so Ctrl+C works on Windows
    while True:
        try:
            packet, sender = sock.recvfrom(4096)
        except (socket.timeout, ConnectionResetError):      # Windows reports a client that left as a reset
            continue
        if sender[0] == switch and len(packet) >= 20 and packet[0] == ACCESS_REQUEST:
            reply, line = answer(packet, user, password, secret.encode())
            print(line, flush=True)
            sock.sendto(reply, sender)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--listen", required=True, help="this PC's address on the switch's host-only network")
    ap.add_argument("--switch", required=True, help="the switch's address; no one else is answered")
    ap.add_argument("--user", default="netops-ro", help="the account's name (default netops-ro)")
    a = ap.parse_args()
    import keyring
    password = keyring.get_password("netops-skills", "exos-bench-ro")
    secret = keyring.get_password("netops-bench", "exos-radius")
    if not password or not secret:
        sys.exit("the account's password or the shared secret is not in the credential store: see README.md")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((a.listen, 1812))
    print(f"Answering {a.switch} on {a.listen}, port 1812. Ctrl+C stops it.", flush=True)
    try:
        serve(sock, a.switch, a.user, password, secret)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
