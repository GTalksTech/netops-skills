# ============================================================
# Script:       vendor_junos.py
# Purpose:      Juniper Junos (EX, MX, SRX): a few management-plane config checks (PARKED with
#               seccheck.py, ADR 0001) from "show configuration | display set". Device facts
#               come from lib/devicefacts/junos.py.
# Author:       G Talks Tech
# Notes:        Read-only. SRX security policies are not checked yet.
# ============================================================
import re

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from common import fails, fill_passes, finding
from devicefacts import junos

WEAK = {"public", "private"}
CHECKS = ("JUNOS-TELNET", "JUNOS-HTTP", "JUNOS-SNMP-COMMUNITY")


def analyze(text, dev):
    """(facts, failed results): the shared device facts plus every check result under
    facts['results']."""
    facts = junos.read(text, dev)
    facts["results"] = check(text, facts, dev)
    return facts, fails(facts["results"])



def check(text, facts, dev):
    """Every Junos config check on one config, given its device facts. The checks only look for
    failures: a check that found none is filled in as a pass ("searched and found nothing", not a
    positive check)."""
    lines = junos.lines(text)
    found = []

    def exposed(svc):
        return junos.exposed(facts, svc)

    if any(l == "set system services telnet" or l.startswith("set system services telnet ") for l in lines):
        found.append(finding("JUNOS-TELNET", "system services telnet", ["set system services telnet"],
                             exposed=exposed("telnet")))
    http = [l for l in lines if l.startswith("set system services web-management http")
            and not l.startswith("set system services web-management https")]
    if http:
        found.append(finding("JUNOS-HTTP", "J-Web over plain HTTP", http[:2], exposed=exposed("http")))
    bad = []
    for l in lines:
        m = re.match(r"set snmp community (\S+)\s*(.*)", l)
        if m and (m.group(1).strip('"').lower() in WEAK or "authorization read-write" in m.group(2)):
            bad.append(re.sub(r"community \S+", "community <hidden>", l))
    if bad:
        found.append(finding("JUNOS-SNMP-COMMUNITY", "default or read-write SNMP community", bad[:3],
                             exposed=exposed("snmp")))
    return fill_passes(found, CHECKS)
