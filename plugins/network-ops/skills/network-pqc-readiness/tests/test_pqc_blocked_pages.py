# Tests for the audit when vendor pages are blocked (issue #115): copies kept by earlier runs, and
# pages the engineer saved from a browser. Seam: the skill's own command (pqc_lab.command).
# Offline, the clock is pinned. The saved files are HAND-WRITTEN here in the shapes browsers use:
# Chrome's "saved from url" comment and MHTML headers. No browser made them.
import datetime as dt
import json
import os
import socket
import urllib.error
from pathlib import Path

import pytest

import pqc_lab as lab
from pqc_lab import BLOG, HW, LAB, NOTES, ONLY_26_1, PLANNED, SSH_PAGE, source

THIRD, FOURTH = "https://www.cisco.com/example/third.html", "https://www.cisco.com/example/fourth.html"
TEXT = (lab.FX / "vendor-pages" / "cisco-pqc-for-ssh.html").read_text(encoding="utf-8")
BODY = TEXT[TEXT.index("<html>"):]
CANONICAL = f'<link rel="canonical" href="{SSH_PAGE}">'
# As docs.fortinet.com does: the page is one release's, and its canonical address another's.
OTHER = BODY.replace("<title>", CANONICAL.replace("pqc-for-ssh", "8.0.3/x") + "<title>8.0.0 guide ")


@pytest.fixture
def audit(monkeypatch, capsys):
    return lambda repo, *f, **kw: lab.audit(monkeypatch, capsys, repo, *f, **kw)


@pytest.fixture
def repo(tmp_path):
    return lab.network(tmp_path)


def fail_all(monkeypatch, error=None):
    """No page opens. Returns the pages asked for."""
    asked = lab.serve(monkeypatch)

    def get(url):
        asked.append(url)
        raise error or urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
    monkeypatch.setattr(lab.vendorpages, "http_get", get)
    return asked


def at(monkeypatch, *day):
    monkeypatch.setattr(lab.readiness, "_now", lambda: dt.datetime(*day, 9, 0))


def drop(repo, name, content, saved=(2026, 12, 22)):
    """A file the engineer saved from a browser, on that day."""
    path = repo.parent / "network-pqc-readiness" / "vendor-pages" / "from-browser" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    when = dt.datetime(*saved, 12, 0).timestamp()
    os.utime(path, (when, when))
    return path


def complete(url=SSH_PAGE, body=BODY):
    """As Chrome saves "Webpage, Complete": the address in a comment, a second dash as %2D."""
    url = url.replace("--", "-%2D")
    return f"<!DOCTYPE html>\n<!-- saved from url=({len(url):04d}){url} -->\n{body}"


def mhtml(url=SSH_PAGE, body=BODY, date="Mon, 21 Dec 2026 12:00:00 -0000"):
    """As Chrome saves "Webpage, Single File", with a frame from elsewhere before the page."""
    import quopri
    page = quopri.encodestring(body.encode("utf-8")).decode("ascii")
    return (f"From: <Saved by Blink>\r\nSnapshot-Content-Location: {url}\r\nSubject: A title\r\nDate: {date}\r\n"
            "MIME-Version: 1.0\r\nContent-Type: multipart/related;\r\n\ttype=\"text/html\";\r\n\tboundary=\"--b0--\"\r\n\r\n"
            "----b0--\r\nContent-Type: text/html\r\nContent-Location: https://ads.example.com/x\r\n\r\n<p>An advert.</p>\r\n"
            f"----b0--\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n"
            f"Content-Location: {url}\r\n\r\n{page}\r\n----b0----\r\n")


def ssh_of(got, device=LAB):
    return next(f for f in got["findings"] if (f["device"], f["use"]) == (device, "ssh"))


def report(got):
    return Path(got["report"]["html"]).read_text(encoding="utf-8")


def unread(got):
    """The answer stands, and it is said that the script did not read its page."""
    f = ssh_of(got)
    return f["status"] and f["lead"] is None and not f["support"]["running"]["checked"]


def closed(got, url=SSH_PAGE):
    return next(p for p in got["pages_not_opened"] if p["url"] == url)


# ---------- nothing opens ----------
def test_with_every_page_unreachable_the_audit_finishes_and_fills_nothing_in(monkeypatch, repo, audit):
    fail_all(monkeypatch)
    code, got = audit(repo, lab.ssh())
    assert code == 0 and got["status"] == "done"
    f = ssh_of(got)
    assert unread(got) and f["status"] == "Not supported here"
    assert "The script could not open the vendor's page itself" in report(got)      # beside the answer, not in its place
    assert all(i["source_not_opened"] for i in got["top_five"] if f["key"] in i["keys"])
    assert not any(f["support"][p]["checked"] for p in ("running", "first_release", "planned"))
    assert {p["url"] for p in got["pages_not_opened"]} == {SSH_PAGE, BLOG}
    page, folder = report(got), repo.parent / "network-pqc-readiness" / "vendor-pages" / "from-browser"
    assert folder.is_dir()                              # a browser can save into it straight away
    for p in got["pages_not_opened"]:
        assert p["copy"] is None and str(folder) in p["what_to_do"] and f'href="{p["url"]}"' in page
    assert page.count("save it into") == 2


def three_pages():
    """An answer that rests on three pages of www.cisco.com, in this order, and then on Cisco's blog."""
    return lab.ssh(support=lab.support(first_release={"answer": "26.1.1", "sources": [
        source("Supported starting with Cisco IOS XE 26.1.1.", url) for url in (NOTES, THIRD)]}))


@pytest.mark.parametrize("error", [ConnectionRefusedError("refused"), socket.gaierror(-2, "Name or service not known")])
def test_a_host_that_refuses_or_has_no_address_is_asked_once(monkeypatch, repo, audit, error):
    asked = fail_all(monkeypatch, urllib.error.URLError(error))
    code, got = audit(repo, three_pages())
    assert code == 0 and asked == [SSH_PAGE, BLOG]
    assert "gave no answer earlier" in closed(got, NOTES)["why"] and "gave no answer earlier" in closed(got, THIRD)["why"]


@pytest.mark.parametrize("error", [urllib.error.URLError(TimeoutError("timed out")), socket.timeout("timed out")])
def test_a_host_is_given_up_after_two_timeouts_in_a_row(monkeypatch, repo, audit, error):
    asked = fail_all(monkeypatch, error)
    code, got = audit(repo, three_pages())
    assert code == 0 and asked == [SSH_PAGE, NOTES, BLOG]
    assert "timed out" in closed(got, NOTES)["why"] and "gave no answer earlier" in closed(got, THIRD)["why"]


@pytest.mark.parametrize("between", [None, urllib.error.HTTPError(NOTES, 403, "Forbidden", {}, None)])
def test_one_slow_page_does_not_stop_the_check_of_the_others(monkeypatch, repo, audit, between):
    """Two timeouts with an answer between them are not in a row."""
    asked = lab.serve(monkeypatch)
    good, slow = lab.vendorpages.http_get, socket.timeout("timed out")
    errors = {SSH_PAGE: slow, NOTES: between, THIRD: slow}

    def get(url):
        if errors.get(url):
            asked.append(url)
            raise errors[url]
        return good(url)
    monkeypatch.setattr(lab.vendorpages, "http_get", get)
    monkeypatch.setitem(lab.PAGES, FOURTH, "cisco-pqc-for-ssh.html")
    answer = three_pages()
    answer["support"]["first_release"] = {"answer": "26.1.1", "sources": [
        source("The Cisco C8999 Secure Router is supported starting with Cisco IOS XE 26.1.1.", u) for u in (NOTES, THIRD)]
        + [source(ONLY_26_1, FOURTH)]}
    code, got = audit(repo, answer)
    assert code == 0 and asked == [SSH_PAGE, NOTES, THIRD, FOURTH, BLOG]
    assert ssh_of(got)["support"]["first_release"]["sources"][-1]["checked"] is True


def test_a_refused_page_does_not_stop_the_next_page_of_its_host(monkeypatch, repo, audit):
    asked = fail_all(monkeypatch)
    audit(repo, lab.ssh(support=lab.support(first_release={
        "answer": "26.1.1", "sources": [source("Supported starting with Cisco IOS XE 26.1.1.", NOTES)]})))
    assert asked == [SSH_PAGE, NOTES, BLOG]


def test_a_file_that_is_no_web_page_is_not_one_to_save(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    good = lab.vendorpages.http_get
    monkeypatch.setattr(lab.vendorpages, "http_get", lambda url: (url, "application/pdf", b"%PDF") if url == BLOG else good(url))
    code, got = audit(repo, lab.ssh())
    assert code == 0 and "The script reads web pages only" in closed(got, BLOG)["what_to_do"]


# ---------- the copy an earlier run kept ----------
def test_a_page_an_earlier_run_opened_is_used_with_its_date(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    at(monkeypatch, 2026, 11, 2)
    audit(repo, lab.ssh())
    fail_all(monkeypatch)
    code, got = audit(repo, lab.ssh())
    f = ssh_of(got)
    assert code == 0 and f["status"] == "Not supported here"
    s, = f["support"]["running"]["sources"]
    assert s["checked"] and (s["copy"]["from"], s["copy"]["saved"], s["copy"]["age_days"]) == ("an earlier run", "2026-11-02", 51)
    assert s["copy"]["warnings"] == [] and closed(got)["copy"]["saved"] == "2026-11-02"
    page = report(got)
    assert "for 2 a saved copy was used, the oldest from 2026-11-02" in page
    assert page.count("Checked on the copy saved 2026-11-02 (51 days old)") == 3          # one for each part of the answer
    assert "HTTP 403" in page and "supplied by the engineer" not in page


def test_an_old_copy_is_used_with_a_warning(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    at(monkeypatch, 2026, 9, 1)
    audit(repo, lab.ssh())
    fail_all(monkeypatch)
    _, got = audit(repo, lab.ssh())
    assert "over 90 days old" in ssh_of(got)["support"]["running"]["sources"][0]["copy"]["warnings"][0]
    assert "over 90 days old" in report(got)


@pytest.mark.parametrize("saved, warned", [((2026, 12, 9), True), ((2026, 12, 10), False)])
def test_a_copy_from_before_the_running_release_was_built_says_so(monkeypatch, tmp_path, audit, saved, warned):
    files = lab.hardware("26.1.2")
    files["show-version.txt"] += "Compiled Thu 10-Dec-26 17:54 by mcpre\n"
    repo = lab.network(tmp_path, {HW: files}, only=())
    fail_all(monkeypatch)
    drop(repo, "page.html", complete(), saved=saved)
    _, got = audit(repo, lab.ssh(HW, support=lab.support("26.1.2")),
                   releases=[{"device": HW, "first_release": "nothing found", "pages_checked": [NOTES]}])
    note = "saved before release 26.1.2 was built (2026-12-10)"
    assert (note in report(got)) is warned


def test_a_fortigate_prints_its_build_day_too(monkeypatch, tmp_path, audit):
    repo = tmp_path / "network-snapshots"
    (repo / "hq" / "fw-01").mkdir(parents=True)
    (repo / "inventory.yaml").write_text("devices:\n  - {name: fw-01, site: hq, device_type: fortinet}\n", encoding="utf-8")
    (repo / "hq" / "fw-01" / "get-system-status.txt").write_text(
        "Version: FortiGate-VM64 v8.0.1,build0245,261117 (GA.F)\n", encoding="utf-8")
    url = "https://docs.fortinet.com/example/made-up-fortios-notes.html"
    fail_all(monkeypatch)
    drop(repo, "a.html", complete(url, (lab.FX / "vendor-pages" / "made-up-fortios-notes.html").read_text("utf-8")),
         saved=(2026, 11, 16))
    pair = {"device": "fw-01", "first_release": "8.0.1", "sources": [
        source("FortiOS 8.0.1 supports the following models.", url)]}
    planned = {"answer": "nothing found", "pages_checked": [url, lab.FORTI_NEWS]}
    said = {"answer": "yes", "sources": [source(
        "SSH access to the FortiGate supports ML-KEM key exchange starting with FortiOS 8.0.0.", url)]}
    line = {"file": "show-full-configuration-system-ssh-config.txt", "text": "set ssh-kex-algo curve25519-sha256@libssh.org"}
    (repo / "hq" / "fw-01" / line["file"]).write_text(f"config system ssh-config\n    {line['text']}\nend\n", encoding="utf-8")
    ssh = lab.ssh("fw-01", evidence=[line], support={
        "release": "8.0.1", "running": said, "first_release": {**said, "answer": "8.0.0"}, "planned": planned})
    code, got = audit(repo, ssh, releases=[pair])
    assert code == 0 and ssh_of(got, "fw-01")["status"] == "Supported, not configured"
    assert "saved before release 8.0.1 was built (2026-11-17)" in report(got)


def test_a_page_that_opens_wins_over_every_saved_one(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    drop(repo, "page.html", complete(body=BODY.replace("26.1", "99.1")))
    code, got = audit(repo, lab.ssh())
    assert code == 0 and got["pages_not_opened"] == [] and got["saved_pages_not_used"] == []
    assert ssh_of(got)["support"]["running"]["sources"][0]["copy"] is None


@pytest.mark.parametrize("answer", [
    (SSH_PAGE, "text/html", b""), (SSH_PAGE, "text/html", b"<html><body><div id=app></div></body></html>"),
    ("https://login.example.com/", "text/html", b"<p>Sign in to go on.</p>" * 50)])
def test_a_failed_or_empty_fetch_never_replaces_a_good_copy(monkeypatch, repo, audit, answer):
    lab.serve(monkeypatch)
    audit(repo, lab.ssh())
    monkeypatch.setattr(lab.vendorpages, "http_get", lambda url: answer)
    for _ in range(2):                                  # the second run still finds the copy
        _, got = audit(repo, lab.ssh())
        assert ssh_of(got)["status"] == "Not supported here"


@pytest.mark.parametrize("damage", ["", "{", "[]", '{"url": 3}', '{"saved": "2026-12-01", "text": [1], "url": "x"}'])
def test_a_damaged_copy_is_no_copy(monkeypatch, repo, audit, damage):
    lab.serve(monkeypatch)
    audit(repo, lab.ssh())
    for p in (repo.parent / "network-pqc-readiness" / "vendor-pages" / "by-script").iterdir():
        p.write_text(damage, encoding="utf-8")
    fail_all(monkeypatch)
    code, got = audit(repo, lab.ssh())
    assert code == 0 and unread(got)


def test_a_copy_that_lacks_the_quote_does_not_count_as_checked(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    audit(repo, lab.ssh())
    fail_all(monkeypatch)
    new = "Starting in IOS XE 26.1, PQC can be configured on every router."
    part = {"answer": "yes", "sources": [source(new, SSH_PAGE)]}
    code, got = audit(repo, lab.ssh(support=lab.support(running=part, first_release={
        "answer": "nothing found", "pages_checked": [SSH_PAGE]})))
    assert code == 0 and unread(got) and ssh_of(got)["status"] == "Supported, not configured"
    assert "does not hold a quoted sentence" in closed(got)["what_to_do"]
    assert "does not hold this sentence" in report(got)


# ---------- a page the engineer saved ----------
@pytest.mark.parametrize("name, content, saved", [
    ("Post-Quantum Cryptography on Cisco 8000 (1).html", complete(), "2026-12-22"),
    ("html only.htm", TEXT.replace("<head>", "<head>" + CANONICAL), "2026-12-22"),
    ("no ending", TEXT.replace("<head>", f'<head><meta property="og:url" content="{SSH_PAGE}?utm_source=x">'), "2026-12-22"),
    ("page.mhtml", mhtml(), "2026-12-21"),
    ("page#part.mhtml", mhtml(SSH_PAGE + "#top"), "2026-12-21"),
    ("utf-16.html", complete().encode("utf-16"), "2026-12-22"),
    ("canonical names another release.html", complete(body=OTHER), "2026-12-22"),
], ids=lambda v: v if isinstance(v, str) and len(v) < 40 else "content")
def test_a_page_saved_from_a_browser_is_read_and_marked_as_supplied(monkeypatch, repo, audit, name, content, saved):
    fail_all(monkeypatch)
    drop(repo, name, content)
    code, got = audit(repo, lab.ssh())
    f = ssh_of(got)
    assert code == 0 and f["status"] == "Not supported here", got["saved_pages_not_used"]
    copy = f["support"]["running"]["sources"][0]["copy"]
    assert (copy["from"], copy["saved"], Path(copy["file"]).name) == ("the engineer", saved, name)
    assert got["saved_pages_not_used"] == []
    assert f"Checked on a page supplied by the engineer, saved {saved}" in report(got)
    assert f["support"]["planned"]["checked"] is False          # the blog is still missing


def test_a_page_saved_after_the_report_is_read_on_the_next_judged_run(monkeypatch, capsys, repo, audit):
    fail_all(monkeypatch)
    _, got = audit(repo, lab.ssh())
    assert unread(got)
    drop(repo, "page.mhtml", mhtml())
    drop(repo, "blog.html", complete(BLOG, (lab.FX / "vendor-pages" / "cisco-blog-pqc-wan.html").read_text("utf-8")))
    code, got, _ = lab.command(monkeypatch, capsys, "--repo", repo, "--judged")
    assert code == 0 and ssh_of(got)["status"] == "Not supported here" and not unread(got)
    assert ssh_of(got)["support"]["planned"]["checked"] is True and PLANNED in report(got)


def test_an_address_with_two_dashes_is_matched(monkeypatch, repo, audit):
    fail_all(monkeypatch)
    url = "https://www.cisco.com/example/ssh--pqc.html"
    drop(repo, "page.html", complete(url))
    _, got = audit(repo, lab.ssh(support=lab.support(running={"answer": "no", "sources": [source(ONLY_26_1, url)]})))
    assert ssh_of(got)["support"]["running"]["checked"] is True


def test_the_newer_of_two_saved_pages_is_used(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    at(monkeypatch, 2026, 12, 10)
    audit(repo, lab.ssh())
    fail_all(monkeypatch)
    for day, who in ((1, "an earlier run"), (10, "the engineer"), (20, "the engineer")):
        drop(repo, "page.html", complete(), saved=(2026, 12, day))
        _, got = audit(repo, lab.ssh())
        assert closed(got)["copy"]["from"] == who


@pytest.mark.parametrize("name, content, why", [
    ("page.html", BODY, "does not hold the address"),
    ("page.html", complete("https://www.example.com/pqc-for-ssh.html"), "not on a vendor site"),
    ("page.html", complete("https://www.example.com/x", BODY.replace("<head>", "<head>" + CANONICAL)), "not on a vendor site"),
    ("page.html", BODY.replace("<h1>", f"&lt;!-- saved from url=(0099){SSH_PAGE} --&gt;<h1>"), "does not hold the address"),
    ("page.html", OTHER, "for another release than its title"),
    ("page.html", complete(body="<html><body>Access denied</body></html>"), "almost no text"),
    ("page.html", complete("https://www.cisco.com/example/moved.html"), "no answer links to that address"),
    ("page.pdf", b"%PDF-1.7 " + SSH_PAGE.encode(), "Save the page as a web page"),
    ("page.webarchive", b"bplist00" + b"\x00" * 50, "not a saved web page"),
    ("page.mhtml", "MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello", "no web page"),
    ("page.html", b"", "it is empty"),
], ids=lambda v: v if isinstance(v, str) and len(v) < 50 else "content")
def test_a_file_that_cannot_be_matched_is_listed_and_not_used(monkeypatch, repo, audit, name, content, why):
    fail_all(monkeypatch)
    drop(repo, name, content)
    code, got = audit(repo, lab.ssh())
    assert code == 0 and unread(got)
    row, = got["saved_pages_not_used"]
    assert row["file"] == name and why in row["why"]
    assert "1 saved page could not be used" in report(got)


def test_the_folder_of_a_complete_page_is_skipped_and_any_other_is_named(monkeypatch, repo, audit):
    fail_all(monkeypatch)
    page = drop(repo, "SSH.html", complete())
    for name in ("SSH_files", "elsewhere"):
        (page.parent / name).mkdir()
        (page.parent / name / "x.html").write_text(complete(BLOG), encoding="utf-8")
    _, got = audit(repo, lab.ssh())
    assert [r["file"] for r in got["saved_pages_not_used"]] == ["elsewhere"]


def test_a_link_to_a_file_elsewhere_is_never_followed(monkeypatch, tmp_path, repo, audit):
    fail_all(monkeypatch)
    page = drop(repo, "a.html", complete())
    target = tmp_path / "private.html"
    page.rename(target)
    try:
        page.symlink_to(target)
    except OSError:
        pytest.skip("this system does not allow links")
    _, got = audit(repo, lab.ssh())
    assert "not a plain file" in got["saved_pages_not_used"][0]["why"] and unread(got)


def test_nothing_in_a_saved_page_or_its_name_reaches_the_report_as_html(monkeypatch, repo, audit):
    fail_all(monkeypatch)
    drop(repo, "a&lt;b <img src=x>.html" if os.name != "nt" else "a&lt;b.html", "<html><script>alert(1)</script></html>")
    drop(repo, "page.html", complete(body=BODY.replace("<h1>", "<script>alert(2)</script><h1>")))
    _, got = audit(repo, lab.ssh())
    page = report(got)
    assert "<img" not in page and "<script" not in page and "a&amp;lt;b" in page


def test_kept_copies_have_safe_names_and_hold_words_only(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    odd = "https://www.cisco.com/../..%2f..%2fCON:x|y*?a=../b"
    monkeypatch.setitem(lab.PAGES, odd, "made-up-release-notes.html")
    audit(repo, lab.ssh())
    audit(repo, lab.ssh(support=lab.support(planned={"answer": "nothing found", "pages_checked": [odd, BLOG]})))
    files = list((repo.parent / "network-pqc-readiness" / "vendor-pages" / "by-script").iterdir())
    assert len(files) == 3 and all(f.name.endswith(("-www.cisco.com.json", "-blogs.cisco.com.json")) for f in files)
    assert "<script" not in "".join(f.read_text(encoding="utf-8") for f in files)


# ---------- the first pass ----------
def test_the_first_pass_lists_the_saved_pages_and_opens_nothing(monkeypatch, capsys, repo, audit):
    lab.serve(monkeypatch)
    audit(repo, lab.ssh())
    asked = fail_all(monkeypatch)
    drop(repo, "page.html", complete())
    drop(repo, "page.pdf", b"%PDF-1.7")
    _, got, _ = lab.command(monkeypatch, capsys, "--repo", repo)
    pages = got["vendor_pages"]
    assert asked == [] and Path(pages["save_pages_in"]).name == "from-browser"
    assert [(p["url"], p["from"]) for p in pages["pages"]][0] == (SSH_PAGE, "the engineer")
    assert {p["url"] for p in pages["pages"] if p["from"] == "an earlier run"} == {SSH_PAGE, BLOG}
    kept = next(p for p in pages["pages"] if p["from"] == "an earlier run" and p["url"] == SSH_PAGE)
    assert any("PQC is not enabled by default" in t for t in json.loads(Path(kept["file"]).read_text("utf-8"))["text"])
    assert [f["file"] for f in pages["not_used"]] == ["page.pdf"]
