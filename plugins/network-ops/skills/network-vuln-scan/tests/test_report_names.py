# Two scans that end in the same minute each keep their own report files.
import datetime as real

import vulnscan


def test_a_second_scan_in_the_same_minute_keeps_the_first_report(tmp_path, monkeypatch):
    class Clock(real.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 29, 5, 20, 30, tzinfo=tz)
    monkeypatch.setattr(vulnscan.dt, "datetime", Clock)
    monkeypatch.setattr(vulnscan.report, "ordered", lambda rep: rep)
    monkeypatch.setattr(vulnscan.report, "html_report", lambda rep, checks: rep["scan"])
    monkeypatch.setattr(vulnscan.workbook, "write", lambda rep, out, stamp: (out / f"{stamp}.csv").write_text(rep["scan"]))
    names = [vulnscan.write_reports({"scan": s}, [], tmp_path)[1] for s in ("one", "two", "three")]
    assert names == ["2026-12-29-0520", "2026-12-29-0520_2", "2026-12-29-0520_3"]
    out = tmp_path / "reports"
    assert max(out.glob("*.html")).stem == names[-1]        # the newest is last by name
    for name, scan in zip(names, ("one", "two", "three")):
        assert (out / f"{name}.html").read_text() == (out / f"{name}.csv").read_text() == scan
        assert f'"{scan}"' in (out / f"{name}.json").read_text()
    assert '"three"' in (out / "last-report.json").read_text()


def test_a_name_whose_json_was_moved_away_is_not_reused(tmp_path):
    (tmp_path / "x.html").write_text("kept")
    assert vulnscan.free_name(tmp_path, "x") == "x_2"
