# ============================================================
# Script:       fortigate_api.py
# Purpose:      Which FortiGates have their IPS log read over the REST API, from the inventory:
#               a 'fortinet' device with an api_credential (the stored REST API key's name).
#               network-snapshot reads the log of each (scripts/fortigate_logs.py); network-vuln-scan
#               reads what it saved and names the FortiGates whose settings keep it from being read.
# Usage:        import devicefacts
#               entries, problems = devicefacts.fortigate_api.entries(devices)   # inventory devices
#               devicefacts.fortigate_api.ts_ms(row)     # one IPS log row's time, epoch ms
# Author:       G Talks Tech
# Notes:        Never connects to anything. See lib/README.md.
# ============================================================
SOURCES = ("disk", "memory", "fortianalyzer", "forticloud")


def ts_ms(row):
    """One FortiGate log row's time in epoch ms: _metadata.timestamp (the REST API adds it), else
    eventtime in s, ms, us or ns (FortiOS 8.0 logs 19 digits)."""
    meta = row.get("_metadata") if isinstance(row.get("_metadata"), dict) else {}
    if isinstance(meta.get("timestamp"), int):
        return meta["timestamp"]
    try:
        t = int(row.get("eventtime"))
    except (TypeError, ValueError):
        return None
    while t > 10 ** 13:     # ns or us down to ms
        t //= 1000
    return t * 1000 if t < 10 ** 11 else t


def configured(dev):
    """True when an inventory device asks for its IPS log to be read over the REST API."""
    return dev.get("device_type") == "fortinet" and bool(dev.get("api_credential"))


def entries(devices):
    """The FortiGates whose log is read over the API: ([entry], [problem]); entry: {name, site, host,
    port, credential, ca_file, verify_tls, log_source, vdom}. A device whose API settings are wrong
    is left out with a problem saying why (its log is then not read: a coverage gap)."""
    out, problems = [], []
    for d in devices:
        if not configured(d):
            continue
        n = d["name"]
        src = d.get("api_log_source")
        port = d.get("api_port")
        bad = []
        if src is not None and src not in SOURCES:
            bad.append(f"api_log_source must be one of {', '.join(SOURCES)}")
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536):
            bad.append("api_port must be a port number")
        if d.get("verify_tls") is not None and not isinstance(d["verify_tls"], bool):
            bad.append("verify_tls must be true or false")
        if not (d.get("api_host") or d.get("host")):
            bad.append("no host or api_host")
        if bad:
            problems.append(f"FortiGate {n}: {'; '.join(bad)}: its IPS log is not read")
            continue
        out.append({"name": n, "site": d.get("site") or "unassigned", "host": d.get("api_host") or d["host"],
                    "port": port, "credential": str(d["api_credential"]), "ca_file": d.get("ca_file"),
                    "verify_tls": d.get("verify_tls"), "log_source": src, "vdom": d.get("api_vdom")})
    return out, problems
