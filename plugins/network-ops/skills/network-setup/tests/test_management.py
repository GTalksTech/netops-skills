"""network-setup's management.py: a Check Point management server is shown first, saved only with --write, and its
certificate is never accepted without the user's choice. Runs the real script; the only server is a local one.
Run: python -m pytest (repo root)."""
import datetime as dt
import ipaddress
import json
import socket
import ssl
import sys
import threading
from pathlib import Path

import pytest
import yaml

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import management  # noqa: E402
import snapshotrepo  # noqa: E402
from devicefacts import checkpoint  # noqa: E402

INVENTORY = """# mine
defaults: {username: svc-netops-ro}
devices:
  - {name: cp-01, host: 10.0.0.3, site: hq, device_type: checkpoint_gaia}   # branch firewall
"""
LINE = "- {name: cp-mgmt, host: 10.0.0.4, username: api-ro}"


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "snapshots"
    snapshotrepo.set_repo(folder)
    (folder / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    return folder


@pytest.fixture
def add(capsys):
    def call(*extra, name="cp-mgmt", host="10.0.0.4", username="api-ro"):
        management.main(["--name", name, "--host", host, "--username", username, *map(str, extra)])
        return json.loads(capsys.readouterr().out)
    return call


@pytest.fixture
def trusts(monkeypatch):
    """Set what the certificate check answers."""
    def is_(trusted, why=None):
        monkeypatch.setattr(management, "certificate", lambda *a: {"trusted": trusted, "why": why})
    return is_


def text(repo):
    return (repo / "inventory.yaml").read_text(encoding="utf-8")


def test_it_is_shown_and_saved_only_with_write(repo, add, trusts):
    trusts(True)
    got = add()
    assert got["status"] == "ready" and got["preview"] == ["checkpoint_mgmt:", "  " + LINE] and text(repo) == INVENTORY
    got = add("--write")
    assert got["status"] == "saved" and text(repo) == INVENTORY + "checkpoint_mgmt:\n  " + LINE + "\n"
    entries, problems = checkpoint.entries(yaml.safe_load(text(repo)))
    assert entries[0]["host"] == "10.0.0.4" and not problems            # what network-snapshot reads
    assert add("--write")["status"] == "already"
    assert add("--write", host="10.0.0.5")["status"] == "clash" and text(repo).count("cp-mgmt") == 1
    assert add("--write", "--site", "hq", name="cp-mgmt-2", host="10.0.0.6")["status"] == "saved"
    assert [e["name"] for e in checkpoint.entries(yaml.safe_load(text(repo)))[0]] == ["cp-mgmt", "cp-mgmt-2"]


def test_a_certificate_nobody_vouches_for_is_the_users_choice(repo, add, trusts):
    trusts(False, "self-signed certificate")
    got = add("--write")
    assert got["status"] == "ask_certificate" and got["certificate"]["why"] == "self-signed certificate" and text(repo) == INVENTORY
    assert add("--write", "--accept-certificate")["status"] == "saved"
    assert yaml.safe_load(text(repo))["checkpoint_mgmt"][0]["verify_tls"] is False


def test_a_listed_server_gets_the_settings_given_and_keeps_its_others(repo, add, trusts, tmp_path):
    trusts(True)
    add("--write", "--site", "hq")
    before = text(repo).replace("site: hq}\n", "site: hq}   # ours\n")
    (repo / "inventory.yaml").write_text(before, encoding="utf-8")
    line = LINE.replace("}", ", site: hq, verify_tls: false}")
    got = add("--accept-certificate")
    assert got["status"] == "change" and got["preview"] == [line] and got["replaces"]["site"] == "hq" and text(repo) == before
    assert add("--write", "--accept-certificate")["status"] == "saved"
    assert text(repo) == before.replace(LINE.replace("}", ", site: hq}"), line)          # that line only, its comment too
    assert add("--write")["status"] == "already"
    add("--write", "--ca-file", tmp_path / "server.pem", username="api-2")
    entry, = yaml.safe_load(text(repo))["checkpoint_mgmt"]
    assert "verify_tls" not in entry and entry["ca_file"].endswith("server.pem") and entry["username"] == "api-2" and entry["site"] == "hq"


def test_a_listed_server_written_another_way_is_left_alone(repo, add, trusts, capsys):
    trusts(True)
    mine = INVENTORY + "checkpoint_mgmt:\n  - name: cp-mgmt\n    host: 10.0.0.4\n    username: old\n"
    (repo / "inventory.yaml").write_text(mine, encoding="utf-8")
    with pytest.raises(SystemExit):
        add("--write")
    said = json.loads(capsys.readouterr().err)
    assert said["error"] == "cannot_edit" and said["lines"] == [LINE] and text(repo) == mine


def test_two_domains_of_one_server_are_two_entries(repo, add, trusts):
    trusts(True)
    assert add("--write", "--domain", "East")["status"] == "saved"
    assert add("--write", "--domain", "West", name="cp-west")["status"] == "saved"
    assert add("--write", "--domain", "West", name="cp-3")["status"] == "clash"
    assert [e["domain"] for e in checkpoint.entries(yaml.safe_load(text(repo)))[0]] == ["East", "West"]


def test_a_server_that_does_not_answer_can_still_be_saved(repo, add, trusts):
    trusts(None, "10.0.0.4 port 443 did not answer with TLS: TimeoutError")
    got = add("--write")
    assert got["status"] == "saved" and got["certificate"]["trusted"] is None and "verify_tls" not in text(repo)


@pytest.mark.parametrize("bad", [{"name": "../x"}, {"host": "10.0.0.256"}, {"username": ""}, {"username": "a\nb"}])
def test_a_value_that_can_not_be_used_is_refused(repo, add, capsys, bad):
    with pytest.raises(SystemExit) as e:
        add("--write", **bad)
    assert e.value.code == 3 and json.loads(capsys.readouterr().err)["error"] == "bad_value" and text(repo) == INVENTORY


def test_no_inventory_yet_says_devices_come_first(repo, add, capsys):
    (repo / "inventory.yaml").unlink()
    with pytest.raises(SystemExit):
        add()
    assert "add the devices first" in capsys.readouterr().err


# ---------- the certificate check itself, against a local server ----------
@pytest.fixture(params=["self-signed", "own authority"])
def server(tmp_path, request):
    """(port, its certificate file, what clients sent after the handshake). A Check Point's own authority signs its
    certificate, and it sends both."""
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    who, ca = (x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, n)]) for n in ("cp-mgmt", "own authority"))
    alone, ca_key = request.param == "self-signed", ec.generate_private_key(ec.SECP256R1())

    def made(subject, issuer, public, signer, extension):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public).serial_number(1)
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
                .add_extension(extension, False).sign(signer, hashes.SHA256())).public_bytes(serialization.Encoding.PEM)
    cert = made(who, who if alone else ca, key.public_key(), key if alone else ca_key,
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]))
    root = b"" if alone else made(ca, ca, ca_key.public_key(), ca_key, x509.BasicConstraints(True, None))
    pem, private, chain = tmp_path / "server.pem", tmp_path / "key.pem", tmp_path / "chain.pem"
    pem.write_bytes(cert)
    chain.write_bytes(cert + root)
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    context, sent = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), []
    context.load_cert_chain(chain, private)
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                raw, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(raw, server_side=True) as s:
                    sent.append(s.recv(100))
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1], str(pem), sent
    listener.close()


def test_a_certificate_of_its_own_is_trusted_only_with_its_file(server):
    port, pem, sent = server
    got = management.certificate("127.0.0.1", port)
    assert got["trusted"] is False and "self" in got["why"]
    assert management.certificate("127.0.0.1", port, pem) == {"trusted": True, "why": None}
    other = management.certificate("localhost", port, pem)
    assert other["trusted"] is False and other["names"] == ["127.0.0.1"]      # its own certificate, for another name
    assert not any(sent)                                                 # no login, no request


def test_the_certificate_with_the_fingerprint_the_user_compared_is_saved_and_trusted(repo, add, server, capsys):
    port, pem, sent = server
    got = add("--port", port, host="127.0.0.1")
    own = got["certificate"]["fingerprint"]
    assert got["status"] == "ask_certificate" and len(own) == 95
    with pytest.raises(SystemExit):
        add("--write", "--port", port, "--fingerprint", ("AA" if own[:2] != "AA" else "BB") + own[2:], host="127.0.0.1")
    assert json.loads(capsys.readouterr().err)["error"] == "other_certificate" and text(repo) == INVENTORY
    saved = repo / "certificates" / "cp-mgmt.pem"
    got = add("--port", port, "--fingerprint", own.lower(), host="127.0.0.1")
    assert got["status"] == "ready" and not saved.exists() and "pem" not in got
    assert add("--write", "--port", port, "--fingerprint", "SHA256: " + own, host="127.0.0.1")["status"] == "saved"
    assert saved.read_text() == Path(pem).read_text() and Path(yaml.safe_load(text(repo))["checkpoint_mgmt"][0]["ca_file"]) == saved
    assert add("--write", "--port", port, "--fingerprint", own, host="127.0.0.1")["status"] == "already"
    saved.write_text("an older one")
    assert add("--write", "--port", port, "--fingerprint", own, host="127.0.0.1")["status"] == "saved"
    assert management.certificate("127.0.0.1", port, saved)["trusted"] and not any(sent)


def test_a_certificate_for_another_name_says_which_names_it_has(repo, add, server):
    port, pem, _ = server
    got = add("--write", "--port", port, "--ca-file", pem, host="localhost")
    assert got["status"] == "ask_host" and got["certificate"]["names"] == ["127.0.0.1"] and text(repo) == INVENTORY
    assert add("--write", "--port", port, "--ca-file", pem, host="127.0.0.1")["status"] == "saved"


def test_a_port_that_is_closed_is_no_verdict(server):
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    assert management.certificate("127.0.0.1", port)["trusted"] is None
