"""The bench RADIUS server, asked over a real UDP socket the way the switch asks it: the packets are
built and checked here from RFC 2865 and RFC 3579, not with the server's own code."""
import hashlib
import hmac
import importlib.util
import os
import socket
import struct
import threading
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("readonly_radius", Path(__file__).parents[1] / "readonly_radius.py")
radius = importlib.util.module_from_spec(spec)
spec.loader.exec_module(radius)

SECRET, PASSWORD = "bench-shared", "a password over sixteen characters"
ACCEPT, REJECT = 2, 3


@pytest.fixture
def ask():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    threading.Thread(target=radius.serve, args=(server, "127.0.0.1", "netops-ro", PASSWORD, SECRET),
                     daemon=True).start()
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)

    def send(user="netops-ro", password=PASSWORD, command=None, extra=b""):
        auth, hidden, prev = os.urandom(16), b"", None
        padded = password.encode().ljust(-(-len(password) // 16) * 16, b"\0")
        for i in range(0, len(padded), 16):
            key = hashlib.md5(SECRET.encode() + (prev or auth)).digest()
            prev = bytes(a ^ b for a, b in zip(padded[i:i + 16], key))
            hidden += prev
        attrs = bytes([1, len(user) + 2]) + user.encode() + bytes([2, len(hidden) + 2]) + hidden
        if command:     # Extreme-Shell-Command, vendor 1916, type 202
            attrs += bytes([26, len(command) + 8]) + struct.pack(">IBB", 1916, 202, len(command) + 2) + command.encode()
        attrs += extra
        client.sendto(struct.pack(">BBH", 1, 7, 20 + len(attrs)) + auth + attrs, server.getsockname())
        reply = client.recv(4096)
        assert reply[4:20] == hashlib.md5(reply[:4] + auth + reply[20:] + SECRET.encode()).digest()
        signed = reply[:4] + auth + reply[20:22] + bytes(16) + reply[38:]
        assert reply[20] == 80 and reply[22:38] == hmac.new(SECRET.encode(), signed, "md5").digest()
        return reply[0], reply[38:]

    yield send
    client.close()


def test_the_right_password_logs_in_with_every_command_to_be_asked_for(ask):
    code, attrs = ask()
    assert code == ACCEPT
    assert bytes([6, 6, 0, 0, 0, 6]) in attrs                                   # Service-Type administrative
    assert bytes([26, 12]) + struct.pack(">IBBI", 1916, 201, 6, 1) in attrs     # Extreme-CLI-Authorization on


@pytest.mark.parametrize("who", [{"password": "wrong"}, {"user": "admin"}])
def test_anyone_else_is_refused_and_told_nothing(ask, who):
    assert ask(**who) == (REJECT, b"")
    assert ask(command="show version", **who) == (REJECT, b"")


@pytest.mark.parametrize("command,code", [
    ("show configuration", ACCEPT), ("disable clipaging", ACCEPT), ("exit", ACCEPT),
    ("configure vlan", REJECT), ("create account", REJECT), ("save configuration", REJECT), ("disable cli", REJECT),
    ("disable ospf", REJECT), ("reboot", REJECT), ("showx", REJECT), ("show version\nreboot", REJECT)])
def test_only_reads_are_approved(ask, command, code):
    assert ask(command=command)[0] == code


def vendor(*parts):
    """One Extreme vendor attribute holding several of its own."""
    body = struct.pack(">I", 1916) + b"".join(bytes([kind, len(value) + 2]) + value for kind, value in parts)
    return bytes([26, len(body) + 2]) + body


@pytest.mark.parametrize("extra", [
    vendor((201, b"\0\0\0\1"), (202, b"configure vlan")),                       # behind another attribute
    vendor((202, b"")),
    vendor((202, b"configure vlan")) + vendor((202, b"show version")),
    vendor((202, b"show version"), (202, b"configure vlan")),
    bytes([26, 9]) + struct.pack(">I", 1916) + bytes([202, 60, 115]),           # says it is longer than it is
    bytes([26, 200, 0])])
def test_an_odd_request_is_refused_not_taken_for_a_login(ask, extra):
    assert ask(extra=extra) == (REJECT, b"")
