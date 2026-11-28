# Builds the FortiGate IPS log API answers in tests/fixtures/fortigate-api/built/ (issue #36). The lab
# FortiGate's IPS log was EMPTY when it was recorded (tests/fixtures/fortigate-api/recorded/), so these
# entries are BUILT, not recorded:
#   - the answer envelope (http_method, results, vdom, device, category, start, rows, session_id,
#     completed, total_lines, now, ready, status, serial, version, build) copies the shape the lab
#     FortiGate (FortiOS 8.0.1) returned for GET /api/v2/log/{disk|memory}/... on 2026-11-28;
#   - each entry's fields come from Fortinet's FortiOS Log Message Reference, log ID 16384
#     LOGID_ATTCK_SIGNATURE_TCP_UDP (type utm, subtype ips: date, time, eventtime, tz, logid, type,
#     subtype, eventtype, level, vd, severity, srcip, srcport, srcintf, dstip, dstport, dstintf,
#     policyid, sessionid, action, proto, service, attack, attackid, profile, ref, msg, crscore,
#     craction, crlevel), with the _metadata / _raw_values blocks and the 19-digit (ns) eventtime
#     the 8.0.1 API adds to every entry;
#   - "HTTP.Chunk.Length.Invalid" is the FortiGuard IPS virtual patch Fortinet's own advisory
#     FG-IR-24-015 names for CVE-2024-21762 (recorded CSAF in vendor-advisories/fortinet/). The attack
#     IDs are MADE UP (FortiGuard's encyclopedia sits behind a bot wall): no test relies on them.
#   - The 'cve' field is NOT in the 16384 field table of the 7.6.2 reference; it stands for a CVE
#     named anywhere in an entry (other FortiOS builds and FortiAnalyzer exports differ). The lab
#     CVEs (CVE-2026-1262xx) are the lab's own advisories (lab-v2/fortios-advisories).
# Addresses: RFC 5737 for internet hosts, the fixture FortiGates' own interface addresses as targets.
import datetime as dt
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "fortigate-api" / "built"
TZ = dt.timezone(dt.timedelta(hours=-5))
NOTE = ("BUILT from Fortinet's FortiOS Log Message Reference (log ID 16384) and the answer shape the lab "
        "FortiGate (8.0.1) returned; NOT recorded (the lab IPS log was empty). See make_fortigate_logs.py.")


def entry(n, when, attack, attackid, src, dst, action, dstport=443, extra=None):
    ns = int(when.timestamp()) * 1_000_000_000 + 123_456_789
    e = {"date": when.strftime("%Y-%m-%d"), "time": when.strftime("%H:%M:%S"), "eventtime": ns, "tz": "-0500",
         "logid": "0419016384", "type": "utm", "subtype": "ips", "eventtype": "signature", "level": "alert",
         "vd": "root", "severity": "critical", "srcip": src, "srcport": 40000 + n, "srcintf": "wan1",
         "srcintfrole": "wan", "dstip": dst, "dstport": dstport, "dstintf": "root", "dstintfrole": "undefined",
         "policyid": 0, "sessionid": 1000 + n, "action": action, "proto": 6, "service": "HTTPS",
         "attack": attack, "attackid": attackid, "profile": "default",
         "ref": f"http://www.fortinet.com/ids/VID{attackid}", "msg": f"web_server: {attack},",
         "crscore": 50, "craction": 4096, "crlevel": "critical", **(extra or {}),
         "_raw_values": {"eventtime": str(ns)},
         "_metadata": {"#": n, "logid": 16384, "timestamp": int(when.timestamp()) * 1000, "roll": 65530}}
    return e


def answer(results, now, start=0, total=None, device="disk"):
    return {"_fixture": NOTE, "http_method": "GET", "results": results, "vdom": "root", "device": device,
            "category": "ips", "start": start + 1, "rows": 1000, "session_id": 7, "completed": 100,
            "percent_logs_processed": 100, "total_lines": len(results) if total is None else total,
            "now": int(now.timestamp() * 1000), "ready": True, "status": "success", "serial": "FGVMEVXXXXXXXXXX",
            "version": "v8.0.1", "build": 245}


def snapshots():
    """The fixture network's fw-01 (snapshots/hq/fw-01, affected by CVE-2024-21762, not affected by
    CVE-2024-26010): attempts at its SSL VPN, one not blocked; a CVE it is not affected by; noise."""
    t = dt.datetime(2026, 11, 27, 9, 0, tzinfo=TZ)
    rows = [entry(1, t + dt.timedelta(minutes=40), "HTTP.Chunk.Length.Invalid", 99001, "198.51.100.23",
                  "203.0.113.10", "detected"),
            entry(2, t + dt.timedelta(minutes=30), "HTTP.Chunk.Length.Invalid", 99001, "198.51.100.23",
                  "203.0.113.10", "dropped"),
            entry(3, t + dt.timedelta(minutes=20), "HTTP.Chunk.Length.Invalid", 99001, "198.51.100.24",
                  "203.0.113.10", "dropped"),
            entry(4, t + dt.timedelta(minutes=10), "FortiOS.Example.Not.Affected", 99002, "198.51.100.30",
                  "203.0.113.10", "dropped", extra={"cve": "CVE-2024-26010"}),
            entry(5, t, "SSH.Connection.Brute.Force", 99003, "198.51.100.31", "203.0.113.10", "dropped", 22)]
    return answer(rows, t + dt.timedelta(hours=1))


def lab():
    """The lab FortiGate (lab-v2/fw-01, FortiOS 8.0.1): affected by CVE-2026-126256, unconfirmed for
    CVE-2026-126253 (OSPF hidden from the snapshot account)."""
    t = dt.datetime(2026, 11, 28, 4, 0, tzinfo=TZ)
    rows = [entry(1, t + dt.timedelta(minutes=5), "FortiOS.Kernel.Crafted.Packet", 99011, "198.51.100.77",
                  "198.51.100.10", "dropped", extra={"cve": "CVE-2026-126256"}),
            entry(2, t, "FortiOS.OSPFd.Crafted.LSA", 99012, "10.0.0.14", "10.0.0.13", "detected", 0,
                  extra={"cve": "CVE-2026-126253", "service": "OSPF", "proto": 89, "srcintf": "port3"})]
    return answer(rows, t + dt.timedelta(minutes=30))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in (("log-disk-ips-snapshots.json", snapshots()), ("log-disk-ips-lab.json", lab())):
        (OUT / name).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
