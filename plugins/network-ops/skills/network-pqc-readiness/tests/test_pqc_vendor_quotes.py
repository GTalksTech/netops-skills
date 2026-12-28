# Tests for the gaps an outside review found in checking vendor quotes (issue #130): an address that does
# not exist, a site's front page, a quote cut at an abbreviation, and a quote about another use of encryption.
# Seam: the skill's own command (pqc_lab.command). The words per use are also held against every correct
# quote in the release test keys (evals/network-pqc-readiness), which are read and never changed.
# Offline, the clock is pinned. The page with the abbreviations is HAND-WRITTEN here.
import json
import urllib.error
from pathlib import Path

import pytest
import yaml

import pqc_lab as lab
from pqc_lab import BLOG, LAB, NOTES, ONLY_26_1, SSH_PAGE, source

import catalog
import findings

KEYS = Path(__file__).resolve().parents[5] / "evals" / "network-pqc-readiness"
GONE = "https://www.cisco.com/example/a-made-up-address.html"
IKEV2 = "https://www.cisco.com/example/m-pqc-ikev2.html"
VPN_QUOTE = "ML-KEM for IKEv2 was added in release 26.1.1 for this made-up router."
FILLER = "This page is made up, and it holds enough text to look like a page that opened. " * 4


@pytest.fixture
def audit(monkeypatch, capsys):
    return lambda repo, *f, **kw: lab.audit(monkeypatch, capsys, repo, *f, **kw)


@pytest.fixture
def repo(tmp_path):
    return lab.network(tmp_path)


def ssh_of(got):
    return next(f for f in got["findings"] if (f["device"], f["use"]) == (LAB, "ssh"))


def running(*sources, answer="no"):
    return lab.ssh(support=lab.support(running={"answer": answer, "sources": list(sources)}))


def planned(**part):
    return lab.ssh(support=lab.support(planned={"answer": "nothing found", **part}))


def answers_with(monkeypatch, url, error):
    """Every page opens but this one, which gives the error."""
    lab.serve(monkeypatch)
    good = lab.vendorpages.http_get

    def get(asked):
        if asked == url:
            raise error
        return good(asked)
    monkeypatch.setattr(lab.vendorpages, "http_get", get)


# ---------- an address that does not exist ----------
@pytest.mark.parametrize("code", [404, 410])
@pytest.mark.parametrize("answer", [running(source("ML-KEM for SSH is on every router.", GONE)),
                                    planned(pages_checked=[BLOG, GONE])], ids=["quoted", "checked"])
def test_an_address_the_vendor_says_does_not_exist_is_rejected(monkeypatch, repo, audit, code, answer):
    answers_with(monkeypatch, GONE, urllib.error.HTTPError(GONE, code, "Gone", {}, None))
    exit_code, got = audit(repo, answer)
    why = lab.reasons(got, LAB, "ssh") if exit_code else ""
    assert exit_code == 1 and GONE in why and f"HTTP {code}" in why and "new address" in why


def test_an_address_that_is_gone_counts_when_an_earlier_run_kept_the_page(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    audit(repo, lab.ssh())
    answers_with(monkeypatch, SSH_PAGE, urllib.error.HTTPError(SSH_PAGE, 404, "Not Found", {}, None))
    code, got = audit(repo, lab.ssh())
    assert code == 0 and ssh_of(got)["support"]["running"]["checked"] is True
    row, = got["pages_not_opened"]
    assert "new address" in row["what_to_do"] and "browser" not in row["what_to_do"]     # it can't be saved again


@pytest.mark.parametrize("code", [401, 403, 429, 500, 503])
def test_any_other_error_never_rejects_an_answer(monkeypatch, repo, audit, code):
    answers_with(monkeypatch, SSH_PAGE, urllib.error.HTTPError(SSH_PAGE, code, "No", {}, None))
    exit_code, got = audit(repo, lab.ssh())
    assert exit_code == 0 and got["pages_not_opened"][0]["why"] == f"HTTP {code}"


def test_a_company_firewall_that_answers_not_found_never_rejects_an_answer(monkeypatch, repo, audit):
    answers_with(monkeypatch, SSH_PAGE, urllib.error.HTTPError("https://proxy.example.com/blocked", 404, "Not Found", {}, None))
    code, got = audit(repo, lab.ssh())
    assert code == 0 and "outside the vendor's site" in got["pages_not_opened"][0]["why"]


# ---------- a site's front page ----------
@pytest.mark.parametrize("front", ["https://blogs.cisco.com", "https://blogs.cisco.com/", "https://BLOGS.cisco.com/#top",
                                   "https://blogs.cisco.com/?utm_source=x"])
def test_a_front_page_is_no_page_read_for_what_is_planned(monkeypatch, repo, audit, front):
    lab.serve(monkeypatch)
    for part in ({"pages_checked": [front]}, {"pages_checked": [front, SSH_PAGE]}, {"pages_not_read": [front]}):
        code, got = audit(repo, planned(**part))
        assert code == 1 and "front page" in lab.reasons(got, LAB, "ssh"), part


def test_a_front_page_is_no_page_read_for_support_either(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    front = "https://www.cisco.com/"
    part = {"answer": "nothing found", "pages_checked": [front]}
    code, got = audit(repo, lab.ssh(support=lab.support(running=part)))
    assert code == 1 and "front page" in lab.reasons(got, LAB, "ssh")
    part["pages_checked"].append(SSH_PAGE)
    code, got = audit(repo, lab.ssh(support=lab.support(running=part, first_release=part)))
    assert code == 0 and [p["url"] for p in ssh_of(got)["support"]["running"]["pages_checked"]] == [SSH_PAGE]


def test_a_front_page_off_the_vendors_site_is_still_named(monkeypatch, repo, audit):
    lab.serve(monkeypatch)
    code, got = audit(repo, planned(pages_checked=[BLOG, "https://www.example.com"]))
    assert code == 1 and "known vendor site" in lab.reasons(got, LAB, "ssh")


# ---------- a quote cut at an abbreviation ----------
def page_with(monkeypatch, sentence):
    lab.serve(monkeypatch)
    html = f"<html><head><title>SSH</title></head><body><p>{FILLER}{sentence} More text follows.</p></body></html>"
    monkeypatch.setattr(lab.vendorpages, "http_get", lambda url: (url, "text/html", html.encode("utf-8")))


@pytest.mark.parametrize("before, quote, after", [
    ("Do not turn it on before 26.1, e.g. ", "ML-KEM works on this router.", ""),
    ("It is not there yet, i.e. ", "ML-KEM works on this router.", ""),
    ("Never compare classic vs. ", "ML-KEM works on this router.", ""),
    ("This does not hold for release v. ", "26.1 has ML-KEM for SSH.", ""),
    ("Not for the C8100, C8200, etc. ", "ML-KEM works on this router.", ""),
    ("This is not what you see in Fig. ", "2 shows ML-KEM for SSH.", ""),
    ("Never on part No. ", "8300 has ML-KEM for SSH.", ""),
    ("It is not there (E.g. ", "ML-KEM works on this router.)", ""),
    ("It is not there yet, e. g. ", "ML-KEM works on this router.", ""),
    ("", "ML-KEM for SSH works on routers, e.g.", " none of these."),
    ("", "ML-KEM for SSH works on routers, e.g", ". none of these."),
    ("", "ML-KEM for SSH works on C8300, C8400, etc.", " but only in the lab."),
])
def test_a_quote_cut_at_an_abbreviation_is_not_a_whole_sentence(monkeypatch, repo, audit, before, quote, after):
    page_with(monkeypatch, before + quote + after)
    code, got = audit(repo, running(source(quote, SSH_PAGE)))
    assert code == 1 and f"\"{quote}\"" in lab.reasons(got, LAB, "ssh")


@pytest.mark.parametrize("quote", ["Turn it on for each router, e.g. the C8300, before you start.", "Is ML-KEM on by default?",
                                   "Save the running config."])
def test_a_whole_sentence_beside_or_around_an_abbreviation_is_found(monkeypatch, repo, audit, quote):
    page_with(monkeypatch, quote)
    code, got = audit(repo, running(source(quote, SSH_PAGE)))
    assert code == 1 and f"\"{quote}\"" not in lab.reasons(got, LAB, "ssh")      # only the other quotes are not there


def test_a_glossary_pop_up_inside_a_sentence_is_no_part_of_it(monkeypatch, repo, audit):
    popup = ('<a class="MCTextPopup popup popupHead" href="#">{}<img src="x.gif"><span class="MCTextPopupBody popupBody"><span class='
             '"MCTextPopupArrow"></span>Do not <b>read</b> this. <span>Nor this.</span></span></a>')
    page_with(monkeypatch, f"This release adds {popup.format('ML-KEM')} for {popup.format('SSH')} on routers.")
    quote = "This release adds ML-KEM for SSH on routers."
    _, got = audit(repo, running(source(quote, SSH_PAGE)))
    assert f'"{quote}"' not in lab.reasons(got, LAB, "ssh")
    _, got = audit(repo, running(source("Do not read this. Nor this.", SSH_PAGE)))
    assert '"Do not read this. Nor this."' in lab.reasons(got, LAB, "ssh")


# ---------- a quote about another use ----------
def test_a_quote_about_vpns_given_for_ssh_gets_a_note_and_still_stands(monkeypatch, repo, audit):
    monkeypatch.setitem(lab.PAGES, IKEV2, "made-up-ikev2-commands.html")
    lab.serve(monkeypatch)
    code, got = audit(repo, running(source(VPN_QUOTE, IKEV2), source(ONLY_26_1, SSH_PAGE)))
    wrong, right = ssh_of(got)["support"]["running"]["sources"]
    assert code == 0 and right["note"] is None and wrong["checked"] is True
    assert wrong["note"] == "Neither this sentence nor the page's title or address names SSH. Check that it is about that."
    page = Path(got["report"]["html"]).read_text(encoding="utf-8")
    assert page.count("names SSH. Check that") == 1
    assert page.index(f'href="{IKEV2}"') < page.index("names SSH. Check that") < page.index("</blockquote>", page.index(IKEV2))
    noted = [r for r in lab.sheet(got, "Sources") if "names SSH" in r["Warnings"]]
    assert [r["Link"] for r in noted] == [IKEV2]


def test_the_page_title_can_name_the_use_also_on_a_kept_copy(monkeypatch, repo, audit):
    url = "https://www.cisco.com/example/b-17.html"
    monkeypatch.setitem(lab.PAGES, url, "cisco-pqc-for-ssh.html")
    lab.serve(monkeypatch)
    note = [None]
    for _ in range(2):                                  # the second run reads the copy the first one kept
        _, got = audit(repo, running(source(ONLY_26_1, url)))
        assert [s["note"] for s in ssh_of(got)["support"]["running"]["sources"]] == note
        lab.serve(monkeypatch, blocked=["www.cisco.com"])


def test_the_note_never_speaks_of_a_title_nobody_saw(monkeypatch, repo, audit):
    lab.serve(monkeypatch, blocked=["www.cisco.com"])
    _, got = audit(repo, running(source("The Cisco C8999 Secure Router is supported.", NOTES)))
    s, = ssh_of(got)["support"]["running"]["sources"]
    assert s["note"] == "Neither this sentence nor the page's address names SSH. Check that it is about that."


@pytest.mark.parametrize("use, quote, title, url, named", [
    ("ssh", VPN_QUOTE, "", IKEV2, False),
    ("ssh", "The Cisco C8999 Secure Router is supported.", "Release notes", NOTES, False),
    ("vpn", ONLY_26_1, "", SSH_PAGE, False),                    # the folders say security-vpn, the page's own name says SSH
    ("vpn", "This release supports it.", "", "https://www.cisco.com/c/security-vpn/x/configuration.html", True),
    ("vpn", "Adds a post-quantum pre-shared key (RFC 8784).", "", NOTES, True),
    ("web_admin", "HTTPS access supports ML-KEM.", "", NOTES, True),
    ("web_admin", "Read the administration guide first.", "", NOTES, False),
    ("ssh", "Supported on all of these, especially like that.", "ESP and IKE", NOTES, False),
    ("web_admin", "X25519MLKEM768 is on by default here.", "", NOTES, True),                    # the same
    ("ssh", "Post-quantum cryptography is planned for this family.", "", BLOG, True),           # in doubt: no note
])
def test_a_use_is_named_by_the_quote_the_title_or_the_address(use, quote, title, url, named):
    assert findings.names_use(use, catalog.load_uses(), quote, title, url) is named


# A key's sources are what its rows rest on, and each quote has to be given for the question it answers. These pages
# prove that a model can run a release: that answer is model_releases, which is about no use.
MODEL_PAGES = {"cisco-8300-first", "cisco-8200-first", "cisco-edge-26-1", "cisco-edge-17-12", "cisco-edge-17-9",
               "forti-models-7-4-12", "forti-models-7-6-4", "forti-models-7-6-5", "forti-models-8-0-1"}
# One page answers several uses, and these sentences of it answer one.
ONE_USE = {"for IPsec.": "vpn", "HTTPS management access": "web_admin", "only available for SSH": "ssh"}


def key_quotes():
    out = {}
    for name, rows in (("support", "rows"), ("audit", "support")):
        key = yaml.safe_load((KEYS / f"{name}-key.yaml").read_text(encoding="utf-8"))
        for row in key[rows]:
            for page in set(row["sources"]) - MODEL_PAGES:
                for quote in key["sources"][page]["quotes"]:
                    if {u for words, u in ONE_USE.items() if words in quote} <= {row["use"]}:
                        out[row["use"], quote, key["sources"][page]["url"]] = True
    return list(out)


@pytest.mark.parametrize("use, quote, url", key_quotes())
def test_no_correct_quote_in_the_release_test_keys_gets_a_note(use, quote, url):
    assert findings.names_use(use, catalog.load_uses(), quote, "", url)     # with no title: www.cisco.com can stay closed


def test_every_use_has_its_words():
    for use, u in catalog.load_uses().items():
        assert u["words"] and findings.names_use(use, catalog.load_uses(), u["title"], "", NOTES), use
    assert len(key_quotes()) > 20 and json.dumps(key_quotes()).count("forti") > 5
