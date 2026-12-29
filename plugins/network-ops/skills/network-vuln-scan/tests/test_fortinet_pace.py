# FortiGuard refuses a client that asks fast, so its advisories are read one at a time, the likely
# ones first, and a refusal ends the asking for that run without costing data already saved.
# Offline: the recorded responses and FakeNet of test_vendor_sources.py.
import json
import threading

import advisories
import coverage
import pytest
import vulnscan
from test_vendor_sources import FORTIOS, FakeNet, fortios_record

SITE = (advisories.FORTINET_ADVISORY, advisories.FORTINET_RSS)
FILES = "https://filestore.fortinet.com/"


def fetch(tmp_path, monkeypatch, net, cves=tuple(FORTIOS), running=(), slept=None):
    monkeypatch.setattr(advisories, "http_get", net.get)
    monkeypatch.setattr(advisories.time, "sleep", lambda s: slept.append(s) if slept is not None else None)
    idx = advisories.fetch(vulnscan.load_platforms(), ["fortinet"], tmp_path / "adv", only=list(cves),
                           log=lambda *a: None, running={"fortinet": list(running)})
    return idx, {f.stem: json.loads(f.read_text(encoding="utf-8")) for f in (tmp_path / "adv" / "cve").glob("*.json")}


def to_fortinet(net, hosts=SITE):
    return [u for u in net.seen if u.startswith(hosts)]


def test_fortinet_is_asked_one_at_a_time_with_a_pause(tmp_path, monkeypatch):
    class Counting(FakeNet):
        busy, most = 0, 0
        count = threading.Lock()

        def get(self, url, headers=None, tries=4):
            if not url.startswith(SITE + (FILES,)):
                return super().get(url, headers, tries)
            with self.count:
                self.busy += 1
                self.most = max(self.most, self.busy)
            got = super().get(url, headers, tries)
            with self.count:
                self.busy -= 1
            return got
    net, slept = Counting(), []
    _, recs = fetch(tmp_path, monkeypatch, net, slept=slept)
    assert net.most == 1 and all(r["source"].startswith("Fortinet") for r in recs.values())
    assert len([s for s in slept if s > 0.5]) == len(to_fortinet(net)) - 1


def test_the_cves_that_affect_a_running_version_are_read_first(tmp_path, monkeypatch):
    net = FakeNet()
    fetch(tmp_path, monkeypatch, net, running=["7.4.2"])        # of the four, 7.4.2 has these two
    first = [u.rsplit("/", 1)[1] for u in to_fortinet(net, (advisories.FORTINET_ADVISORY,))][:2]
    assert set(first) == {"FG-IR-24-015", "FG-IR-24-036"}


def test_after_three_refusals_fortinet_is_not_asked_again_and_the_next_run_goes_on(tmp_path, monkeypatch):
    net = FakeNet(down=SITE)
    idx, recs = fetch(tmp_path, monkeypatch, net)
    assert len(to_fortinet(net)) == advisories._Gate.GIVE_UP < len(FORTIOS) + 1
    assert all(r["source"] == "CVE.org" and r["vendor_retry"] for r in recs.values()) and len(recs) == len(FORTIOS)
    assert any("not asked again this run" in e for e in idx["sources"]["errors"])
    _, recs = fetch(tmp_path, monkeypatch, FakeNet())
    assert all(r["source"].startswith("Fortinet") and "vendor_retry" not in r for r in recs.values())


def test_one_failure_does_not_stop_the_asking():
    gate = advisories._Gate("x", 0, lambda *a: None)

    def refuse():
        raise RuntimeError("no")
    for _ in range(3):
        for _ in range(advisories._Gate.GIVE_UP - 1):
            with pytest.raises(RuntimeError, match="^no$"):
                gate.ask(refuse)
        assert gate.ask(lambda: "ok") == "ok"


@pytest.mark.parametrize("change", [{"vendor_retry": True}, {"age": 40}])
def test_saved_fortinet_data_outlives_a_refusal(tmp_path, monkeypatch, change):
    import os
    import time
    cid = "CVE-2024-21762"
    cve = tmp_path / "adv" / "cve"
    cve.mkdir(parents=True)
    saved = {**fortios_record(cid), "advisory": {"condition": {"text": "saved"}}}
    if "vendor_retry" in change:
        saved["vendor_retry"] = True
    (cve / f"{cid}.json").write_text(json.dumps(saved), encoding="utf-8")
    if "age" in change:
        old = time.time() - change["age"] * 86400
        os.utime(cve / f"{cid}.json", (old, old))
    _, recs = fetch(tmp_path, monkeypatch, FakeNet(down=SITE + (FILES,)), [cid])
    assert recs[cid] == saved
    _, recs = fetch(tmp_path, monkeypatch, FakeNet(), [cid])        # still asked for next time
    assert recs[cid] != saved and "vendor_retry" not in recs[cid]


def test_the_report_lists_what_rests_on_cve_org():
    recs = {"A": {"source": "CVE.org", "vendor_retry": True}, "B": {"source": "CVE.org"},
            "C": {"source": "Fortinet PSIRT CSAF X", "vendor_retry": True}}
    out = coverage._Gaps() if hasattr(coverage, "_Gaps") else coverage.Gaps()
    coverage.fallback_gap(out, "fortinet", ["fw-01"], {"vendor": "Fortinet"},
                          {"platform_cves": {"fortinet": ["A", "B", "C", "D"]}, "records": recs})
    gap, = out.sorted()
    assert gap["key"] == "advisories:fallback:fortinet" and "for 1 CVE(s)" in gap["what"]
    assert gap["devices"] == ["fw-01"]
