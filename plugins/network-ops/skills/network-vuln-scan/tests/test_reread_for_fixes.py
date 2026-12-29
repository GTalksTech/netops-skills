# A cached record made before the reader took fixed releases from the advisory is read again once,
# only where it affects a running version, and is kept as it was when the vendor can't be reached.
# Offline: the recorded responses and FakeNet of test_vendor_sources.py.
import json

import advisories
import versions
import vulnscan
from test_vendor_sources import FakeNet, fortios_record

SSLVPN, OTHER = "CVE-2024-21762", "CVE-2024-55591"      # 7.4.2 is affected by the first only
TEXT = {"condition": {"text": "saved text", "source": "saved", "url": "u"}}


def old_record(cid):
    rec = fortios_record(cid)
    for b in rec["affected"]:
        for v in b["versions"]:
            v.pop("changes", None)
    return {**rec, "advisory": TEXT}


def fetch(tmp_path, monkeypatch, net, running=("7.4.2",), prepare=True):
    monkeypatch.setattr(advisories, "http_get", net.get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: None)
    cve = tmp_path / "adv" / "cve"
    if prepare:
        cve.mkdir(parents=True)
        for cid in (SSLVPN, OTHER):
            (cve / f"{cid}.json").write_text(json.dumps(old_record(cid)), encoding="utf-8")
    advisories.fetch(vulnscan.load_platforms(), ["fortinet"], tmp_path / "adv", only=[SSLVPN, OTHER],
                     log=lambda *a: None, running={"fortinet": list(running)})
    return {f.stem: json.loads(f.read_text(encoding="utf-8")) for f in cve.glob("*.json")}


def fixes(rec):
    return [c["at"] for b in rec["affected"] for v in b["versions"] for c in v.get("changes", [])]


def asked(net, cid):
    return any(u == advisories.CVE_URL + cid for u in net.seen)


def test_only_the_old_record_that_affects_a_running_version_is_read_again(tmp_path, monkeypatch):
    net = FakeNet()
    recs = fetch(tmp_path, monkeypatch, net)
    assert "7.4.3" in fixes(recs[SSLVPN]) and recs[SSLVPN]["reader"] == advisories.FIXES_READER
    assert versions.affected_by("7.4.2", recs[SSLVPN]["affected"], "^FortiOS$")[0] == "affected"
    assert recs[OTHER] == old_record(OTHER) and not asked(net, OTHER)


def test_it_is_read_again_only_once(tmp_path, monkeypatch):
    fetch(tmp_path, monkeypatch, FakeNet())
    net = FakeNet()
    fetch(tmp_path, monkeypatch, net, prepare=False)
    assert not asked(net, SSLVPN)


def test_nothing_is_read_again_without_a_running_version(tmp_path, monkeypatch):
    net = FakeNet()
    assert fetch(tmp_path, monkeypatch, net, running=())[SSLVPN] == old_record(SSLVPN)
    assert not asked(net, SSLVPN)


def test_the_saved_record_is_kept_when_a_site_refuses(tmp_path, monkeypatch):
    refused = FakeNet(down=("https://filestore.fortinet.com", advisories.FORTINET_ADVISORY, advisories.FORTINET_RSS))
    assert fetch(tmp_path, monkeypatch, refused)[SSLVPN] == old_record(SSLVPN)
    no_cve_org = FakeNet(down=(advisories.CVE_URL,))
    assert fetch(tmp_path, monkeypatch, no_cve_org, prepare=False)[SSLVPN] == old_record(SSLVPN)
    assert fixes(fetch(tmp_path, monkeypatch, FakeNet(), prepare=False)[SSLVPN])      # tried again next time


def test_the_saved_text_is_kept_when_only_the_page_is_refused(tmp_path, monkeypatch):
    class PageDown(FakeNet):        # the link is known from the RSS feed, the page itself is refused
        def get(self, url, headers=None, tries=4):
            if url.startswith(advisories.FORTINET_ADVISORY):
                raise RuntimeError("refused")
            return super().get(url, headers, tries)
    monkeypatch.setattr(advisories, "fortinet_csaf_links", lambda _: {
        "FG-IR-24-015": "https://filestore.fortinet.com/fortiguard/psirt/csaf_fg-ir-24-015.json"})
    rec = fetch(tmp_path, monkeypatch, PageDown())[SSLVPN]
    assert "7.4.3" in fixes(rec) and rec["advisory"] == TEXT and "vendor_retry" not in rec


def test_running_versions_come_from_the_snapshot_for_these_vendors_only(monkeypatch):
    monkeypatch.setattr(vulnscan.devicefacts, "read_device", lambda d, *a: {"version": d["v"]})
    devs = [{"device_type": "fortinet", "v": "8.0.1"}, {"device_type": "cisco_ios", "v": "17.1"},
            {"device_type": "sonicwall_sonicos", "v": None}, {"device_type": "nope", "v": "1"}]
    assert vulnscan.running_versions(devs, None, vulnscan.load_platforms()) == {"fortinet": ["8.0.1"]}
