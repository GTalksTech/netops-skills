# ============================================================
# Script:       pqccerts.py
# Purpose:      Decode the certificates and SSH host keys in a device's saved output: type, size and
#               expiry. The script reads them, never the model.
# Usage:        rows = pqccerts.saved(folder, platform["saved_keys"])
#               # [{name, what, type, size, expires, subject, problem, file, line}]
#               pqccerts.decode(data)          # DER or PEM bytes, one row per certificate
# Dependencies: the Python package cryptography. Without it every row carries that as its problem.
# Author:       G Talks Tech
# Notes:        A row that can't be decoded says why in problem; nothing here stops a run.
#               A platform's saved form (Cisco prints hex blocks) is one function in READERS that
#               yields {name, what, line} with data (certificate bytes), key (an OpenSSH public key)
#               or problem. The platform file names the reader and the file it reads.
# ============================================================
import base64
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from snapshotfiles import is_current

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
except ImportError:
    x509 = load_ssh_public_key = None

NO_PACKAGE = "not decoded: the Python package cryptography is not installed (pip install cryptography)"
CUT_SHORT = "not decoded: the saved certificate is cut short"
BROKEN = "not decoded: the saved text is not a certificate that can be read"
EMPTY = dict.fromkeys(("type", "size", "expires", "subject", "problem"))
# Key algorithm identifiers from NIST's list, for a cryptography version that can't load the key itself:
# https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration (stored copy read 2026-12-24).
# ML-DSA (FIPS 204) is 17 to 19 and SLH-DSA (FIPS 205) 20 to 31, both in the list's order. 35 to 46 are the pre-hash forms of
# SLH-DSA, which a certificate's key may use too (RFC 9909, section 5).
_NIST = "2.16.840.1.101.3.4.3."
_SLH_DSA = [f"SLH-DSA-{kind}-{size}" for kind in ("SHA2", "SHAKE") for size in ("128s", "128f", "192s", "192f", "256s", "256f")]
POST_QUANTUM = {f"{_NIST}{n}": name for first, names in (
    (17, ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]), (20, _SLH_DSA), (35, [f"{s} (pre-hash)" for s in _SLH_DSA]))
    for n, name in enumerate(names, first)}
# an END line, the next BEGIN line or the end of the data closes a block; only the first leaves group 2 filled
_PEM = re.compile(rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----(.*?)"
                  rb"(-----END [A-Z0-9 ]+-----|(?=-----BEGIN )|\Z)", re.S)


def _key(key):
    """{type, size} of a public key object. size is in bits, None when the type alone says it."""
    kinds = ((rsa.RSAPublicKey, "RSA"), (ec.EllipticCurvePublicKey, "ECDSA"), (dsa.DSAPublicKey, "DSA"),
             (ed25519.Ed25519PublicKey, "Ed25519"), (ed448.Ed448PublicKey, "Ed448"))
    kind = next((name for cls, name in kinds if isinstance(key, cls)), type(key).__name__)
    return {"type": kind, "size": getattr(key, "key_size", None)}


def _cert_key(cert):
    oid = getattr(cert, "public_key_algorithm_oid", None)
    if oid is not None and oid.dotted_string in POST_QUANTUM:
        return {"type": POST_QUANTUM[oid.dotted_string], "size": None}
    try:
        return _key(cert.public_key())
    except Exception:           # a key type this version can't load: the rest of the certificate still counts
        return {"type": f"unknown key type {oid.dotted_string}" if oid else "unknown key type", "size": None}


def _is_cut(der):
    """True when a DER certificate says it is longer than the bytes that were saved."""
    if len(der) < 4 or der[0] != 0x30:
        return False
    if der[1] < 0x80:
        return len(der) < 2 + der[1]
    n = der[1] & 0x7F
    return len(der) < 2 + n + int.from_bytes(der[2:2 + n], "big")


def _one(der):
    if x509 is None:
        return {**EMPTY, "problem": NO_PACKAGE}
    if _is_cut(der):
        return {**EMPTY, "problem": CUT_SHORT}
    try:
        cert = x509.load_der_x509_certificate(der)
        end = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
        return {**EMPTY, **_cert_key(cert), "expires": f"{end:%Y-%m-%d}", "subject": cert.subject.rfc4514_string()}
    except Exception:           # saved text can hold anything, and one bad block must not stop the run
        return {**EMPTY, "problem": BROKEN}


def decode(data):
    """One row per certificate in DER or PEM bytes (a PEM file can hold a whole chain):
    {type, size, expires (YYYY-MM-DD, UTC), subject, problem}. Never raises on bad data."""
    if b"-----BEGIN" not in data:
        return [_one(bytes(data))]
    out = []
    for m in _PEM.finditer(data):
        try:
            der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
        except ValueError:
            out.append({**EMPTY, "problem": BROKEN if m.group(2) else CUT_SHORT})
        else:
            out.append(_one(der))
    return out or [{**EMPTY, "problem": BROKEN}]


# ---------- Cisco IOS and IOS XE ----------
_CHAIN = re.compile(r"crypto pki certificate chain (\S+)")
_BLOCK = re.compile(r"\s+certificate\b(.*)")
_HEX = re.compile(r"[0-9A-Fa-f\s]+")
_WHAT = {"self-signed": "Self-signed certificate", "ca": "CA certificate"}
_HOST_KEY = re.compile(r"IOS Keys in SECSH format\((\S+?),.*?\):\s*(\S*)")


def ios_certificates(lines):
    """The hex blocks under 'crypto pki certificate chain NAME' in a running config. Each starts with
    'certificate [self-signed|ca] SERIAL' and ends with 'quit'."""
    chain, n = None, 0
    while n < len(lines):
        head, block = _CHAIN.match(lines[n]), _BLOCK.match(lines[n])
        n += 1
        if head:
            chain = head.group(1)
        elif lines[n - 1].strip() and not lines[n - 1][:1].isspace():
            chain = None
        if not block or chain is None:
            continue
        words, start, text = block.group(1).split(), n, ""
        while n < len(lines) and _HEX.fullmatch(lines[n]):
            text += "".join(lines[n].split())
            n += 1
        row = {"name": chain, "what": _WHAT.get(words[0] if words else "", "Device certificate"), "line": start}
        ended = n < len(lines) and lines[n].strip() == "quit"
        if not text and not ended:
            yield {**row, "problem": "not decoded: the saved config names this certificate but does not hold it"}
        elif not ended or len(text) % 2:
            yield {**row, "problem": CUT_SHORT}
        else:
            yield {**row, "data": bytes.fromhex(text)}


def ios_host_keys(lines):
    """The SSH server's public keys in 'show ip ssh': a header line, on some releases the size, then
    the key over several lines."""
    for n, line in enumerate(lines):
        m = _HOST_KEY.match(line.strip())
        if not m or m.group(2).upper() == "NONE":       # the device says it has no such key
            continue
        kind, body, size = m.group(1), "", None
        for ln in (x.strip() for x in lines[n + 1:]):
            told = re.match(r"Modulus Size\s*:\s*(\d+) bits", ln)
            if told:
                size = int(told.group(1))
            elif re.fullmatch(r"[A-Za-z0-9+/=]+", ln[len(kind) + 1:] if ln.startswith(kind + " ") else ln):
                body += ln[len(kind):].strip() if ln.startswith(kind + " ") else ln
            else:
                break
        yield {"name": m.group(2) or "SSH", "what": "SSH host key", "line": n + 1, "key": f"{kind} {body}",
               "type": "RSA" if kind == "ssh-rsa" else "ECDSA" if kind.startswith("ecdsa") else kind, "size": size}


READERS = {"ios_certificates": ios_certificates, "ios_host_keys": ios_host_keys}


def _host_key(row):
    """A host key's row. What the header and size lines say stands when the key can't be decoded."""
    said = {**EMPTY, "type": row["type"], "size": row["size"]}
    if x509 is not None:
        try:
            return {**said, **_key(load_ssh_public_key(row["key"].encode()))}
        except Exception:       # cut short, or scrubbed by hand
            pass
    if said["size"]:
        return said
    return {**said, "problem": NO_PACKAGE if x509 is None else
            "size not known: the saved output does not hold the whole key"}


def saved(folder, sources):
    """Every certificate and host key in a device's saved files. sources: the platform file's
    saved_keys, [{file, reader}]."""
    out = []
    for src in sources or []:
        path = Path(folder) / src["file"]
        if not is_current(path):
            continue
        for row in READERS[src["reader"]](path.read_text(encoding="utf-8", errors="replace").splitlines()):
            decoded = (decode(row["data"]) if "data" in row else [_host_key(row)] if "key" in row
                       else [{**EMPTY, "problem": row["problem"]}])
            out += [{"name": row["name"], "what": row["what"], **d, "file": src["file"], "line": row["line"]}
                    for d in decoded]
    return out
