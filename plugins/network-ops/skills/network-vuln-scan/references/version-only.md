# Platforms matched by version only

Profile status for this scan: **untested** for all of them (run on sample version output only).

These platforms have no config parser yet. The scan reads the software version, matches it to
CVEs, and cannot see whether a feature a CVE needs is on. Every CVE is scored on the device's
exposure, which is **assumed internal** unless the inventory says `exposure: public`. Tell the
user to tag internet-facing devices; otherwise their CVEs may score too low.

| `device_type` | Platform | Version file | Advisory source |
|---|---|---|---|
| `arista_eos` | Arista EOS | `show-version.txt` | CVE.org "EOS", NVD `arista:eos` |
| `cisco_nxos` | Cisco NX-OS | `show-version.txt` | CVE.org "NX-OS", NVD `cisco:nx-os` |
| `aruba_aoscx` | HPE Aruba AOS-CX | `show-version.txt` | CVE.org "AOS-CX", NVD `arubanetworks:arubaos-cx` |
| `dell_os10` | Dell SmartFabric OS10 | `show-version.txt` | CVE.org "SmartFabric OS10" (train wildcards like 10.5.6.x) |
| `extreme_exos` | Extreme EXOS / Switch Engine | `show-version.txt`, model from `show-switch.txt` | CVE.org, NVD CPE as fallback |
| `hp_procurve` | HPE ArubaOS-Switch (ProCurve) | `show-version.txt` | NVD CPE data (HPE's records write versions as prose) |

## Checked by hand

| `device_type` | Platform | Why |
|---|---|---|
| `huawei_vrp` | Huawei VRP | Huawei's CVE records list models and releases as free text |
| `nokia_sros` | Nokia SR OS | Nokia's records say things like "all supported releases prior to Release 24" |

For these the run adds a note with the device's version and the vendor's PSIRT page. Pass that
on as "check by hand"; never guess whether the version is affected.
