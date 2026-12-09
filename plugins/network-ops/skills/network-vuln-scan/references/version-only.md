# Platforms matched by version only

Profile status for this scan: **untested** for all of them (run on sample version output only).

These platforms have no config parser yet. The scan reads the software version and matches it to
CVEs; the model judges each match from the vendor's own CVE record at CVE.org
(`settings/sources.yaml`) with the saved output of any show command the record names. None is
lab-tested: an affected call stands, a not-affected call is held as unconfirmed with its proof and
the lead "looks not affected" (issue #60). Every CVE is ranked on the device's
exposure, which is **assumed internal** unless the inventory says `exposure: public`. Tell the
user to tag internet-facing devices; otherwise their CVEs may score too low.

| `device_type` | Platform | Version file | Advisory source |
|---|---|---|---|
| `arista_eos` | Arista EOS | `show-version.txt` | CVE.org "EOS", NVD `arista:eos` |
| `dell_os10` | Dell SmartFabric OS10 | `show-version.txt` | CVE.org "SmartFabric OS10" (train wildcards like 10.5.6.x) |
| `extreme_exos` | Extreme EXOS / Switch Engine | `show-version.txt`, model from `show-switch.txt` | CVE.org, NVD CPE as fallback |

HPE Aruba (AOS-CX, ArubaOS-Switch, ArubaOS 8/10) and SonicWall SonicOS are matched from the
vendor's own advisories, and the model judges them the same way: see `hpe-aruba.md` and
`sonicwall.md`. Cisco NX-OS, IOS XR and ISE (and classic IOS and ASA) are matched from Cisco's
sources: see `cisco-nxos-xr-ise.md`, `cisco-ios-xe.md` and `cisco-asa.md`.

## Checked by hand

| `device_type` | Platform | Why |
|---|---|---|
| `huawei_vrp` | Huawei VRP | Huawei's CVE records list models and releases as free text |
| `nokia_sros` | Nokia SR OS | Nokia's records say things like "all supported releases prior to Release 24" |

For these the run adds a note with the device's version and the vendor's PSIRT page. Pass that
on as "check by hand"; never guess whether the version is affected.
