# ============================================================
# Script:       tls.py
# Purpose:      The certificate check for a server read over HTTPS: against this computer's own list
#               of authorities, or against the one file the user gave for that server.
# Usage:        context = devicelogin.tls.context(ca_file)        # OSError / ssl.SSLError: unreadable
#               context = devicelogin.tls.context(pem=text)       # the same with a certificate not saved yet
# Author:       G Talks Tech
# Notes:        With a file, the server's own certificate in it is enough, and one that leaves out
#               fields newer Pythons insist on (many appliances' own) still counts: the user vouched for
#               that very certificate. The name or address in it is always checked.
# ============================================================
import ssl
from pathlib import Path


def context(ca_file=None, pem=None):
    ctx = ssl.create_default_context(cafile=str(Path(ca_file).expanduser()) if ca_file else None, cadata=pem)
    if ca_file or pem:
        ctx.verify_flags = (ctx.verify_flags | ssl.VERIFY_X509_PARTIAL_CHAIN) & ~ssl.VERIFY_X509_STRICT
    return ctx
