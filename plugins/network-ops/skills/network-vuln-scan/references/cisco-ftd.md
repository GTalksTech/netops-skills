# Cisco Secure Firewall Threat Defense (FTD), through FMC (`cisco_ftd`)

Profile status for this scan: **untested**. The FMC reader was written from Cisco's published FMC
REST API documentation and tested on synthetic answers built from it, not yet against a real FMC
(issue #30). Ask the user for a test report after a first run.

The model running the skill judges every version match from Cisco's advisory text (the CSAF's
"Vulnerable Products" text and workarounds, whole) with the evidence the script gathers
(`judging-calls.md`). FTD is not lab-tested, so an **affected** call stands and a **not affected**
call is held as **unconfirmed** (reason `not lab-tested`) with its proof and the lead "looks not
affected". Until the model has judged a match it is unconfirmed (not judged yet). Unconfirmed calls
are ranked by the priority they would have if confirmed (issue #60).

No FTD config is read, so a call that needs the configuration stays unconfirmed (output missing);
check it in FMC (Devices > Remote Access, Devices > Platform Settings) or on the FTD CLI (`show
running-config webvpn`, `show running-config http`).

## How FTDs get into the scan

FTD devices are not snapshotted over SSH: their configuration lives in the Firewall Management
Center. network-snapshot asks each FMC listed in the snapshot repo's `inventory.yaml`, under
`fmc:` (next to `devices:`; its SSH logins ignore it), and the scan reads what it saved:

```yaml
fmc:
  - name: hq-fmc
    host: fmc.example.net        # or https://fmc.example.net
    site: hq
    username: svc-vulnscan       # a dedicated, read-only API user
    credential: fmc-ro           # the stored password's name (default: the username)
    # port: 443
    # ca_file: ~/certs/fmc-ca.pem   # the CA that signed FMC's certificate, if not a public one
    # verify_tls: false             # lab only: the report says the certificate was not checked
    ftd:                         # optional tags per FTD, as on a device
      hq-ftd-01: {criticality: essential, exposure: public}
```

Each network-snapshot run reads every FMC in scope (a `--site` keeps that site's FMCs; a
`--device` naming an inventory device leaves them out, any other name may be an FTD):

1. `POST /api/fmc_platform/v1/auth/generatetoken` with the user and password (HTTP basic auth).
   This is the only POST, and the token answer carries the domains the user can see.
2. `GET /api/fmc_config/v1/domain/<uuid>/devices/devicerecords?expanded=true` for each domain,
   page by page. A device a parent domain also lists is kept once.
3. `GET /api/fmc_platform/v1/info/serverversion` (FMC's own version, kept for the record).

Nothing else is sent: the reader refuses any other method or path (network-snapshot's
`scripts/fmc_api.py`). The records are committed with the snapshot to
`<repo>/<site>/<fmc name>/fmc-device-records.json` (name, domain, `sw_version`, model and mode of
each FTD), so an FTD upgrade shows in the snapshot diff; when FMC was read and the last error are
in `<repo>/.snapshot/api/<site>/<fmc name>/fmc-status.json`. No address, token or password is
saved. A failed read keeps the last records; `run` and `fetch` use them as they are, and the
report says when they were read. The scan itself never calls FMC.

Each FTD's version proof reads like `FMC hq-fmc device record (domain Global), read 2026-11-26
10:00: sw_version 7.2.5`. Its exposure is its `ftd:` tag, else a firewall's assumed internet
edge. With a Cisco PSIRT key, Cisco's openVuln API is asked about each FTD version (OS type
`ftd`; Cisco's Software Checker covers FTD advisories from January 2022 on).

## The FMC account

- **A read-only account is enough**: network-snapshot only reads. In FMC, System > Users > User Roles,
  copy a role that has Devices > Device Management, clear every Modify permission, and give it to
  the API user. The REST API must be on (System > Configuration > REST API Preferences; on by
  default).
- **Use a dedicated API user**: Cisco's token guide advises keeping script users apart from GUI
  users (a shared login can disturb the person's GUI session; not checked on a live FMC here).
- The password is looked up like a device password (`NETOPS_SECRET_<NAME>`, the inventory's
  `credentials: command:`, or the OS credential store through `snapshot.py --set-credential`),
  used for the token request only, and never printed or saved.
- In a multi-domain FMC, the user sees the FTDs of the domains it has access to.

## Coverage gaps

What network-snapshot's last read could not get from an FMC is a gap with the change that closes it:

| Gap | Fix it gives |
|---|---|
| missing key (`key:fmc:<fmc>`) | store the API user's password |
| device not reached (`unreachable:fmc:<fmc>`) | reach FMC over HTTPS; or set `ca_file` when its certificate could not be checked |
| API access (`api_access:fmc:<fmc>`) | FMC refused the user (check user, password, REST API on), the role may not read Device Management, or FMC listed no device (domain access) |
| no snapshot (`no_snapshot:fmc:<fmc>`) | FMC never read: run network-snapshot |
| output (`output:<ftd>:fmc`) | FMC lists no version for that FTD |

## Advisories

Best source first, as for ASA (`cisco-asa.md`): openVuln with the key, then Cisco CSAF (the
family "Cisco Secure Firewall Threat Defense (FTD) Software"; shared ASA/FTD advisories list both
families and each platform reads its own), then CVE.org ("Cisco Firepower Threat Defense
Software"), CVE IDs found through NVD (`a:cisco:firepower_threat_defense`, an application CPE).

## Not covered

- FTD managed by its own device manager (FDM) or by Security Cloud Control, with no FMC.
- FMC's own software (its version is saved, but not matched to advisories yet).
- FTD configuration: not read, so the model can confirm only a condition-free advisory.
