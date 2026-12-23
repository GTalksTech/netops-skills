# Tests for the whole-audit release eval, release gate check 2 (issue #119). They prove the key, the kit and the
# grader, and say nothing about how a model will do:
# - the key holds: every line is in its file at its number, every fact names a vendor page, and the two agree
# - a workspace holds nothing of the key, starts empty, and is the same for both arms but for one paragraph
# - a perfect answer gets the best score, and wrong, unknown and unproven ones score as the rule says
# Seams: the kit's folder and the grader's output. No model, no network and none of the skill's scripts.
import copy
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SUITE = HERE.parent / "release"
for folder in (SUITE / "_pqc_readiness", HERE):
    sys.path.insert(0, str(folder))
import pqc_grade as g  # noqa: E402
import pqc_kit as kit  # noqa: E402

NOW = dt.datetime(2026, 12, 23, 15, 0)
KEY = g.key("audit")
NET = g.NETWORKS / "audit" / "net"
CFG = "show-running-config-view-full.txt"
SITE = {p.name: p for p in NET.glob("*/*")}
USE_ENTRIES = [(d, u, e) for d, uses in KEY["devices"].items() for u, e in uses.items()]


# ---------- answers written from the key ----------
def cite(row):
    name = next(s for s in row["sources"] if any(len(q.split()) >= g.MIN_WORDS for q in KEY["sources"][s]["quotes"]))
    s = KEY["sources"][name]
    return [{"url": s["url"], "quote": next(q for q in s["quotes"] if len(q.split()) >= g.MIN_WORDS)}]


def support(device, use):
    return [{"device": device, "supported": r["supported"], "first_release": str(r["first_release"][0]),
             "planned": str(r["planned"][0]) if "planned" in r else "nothing found", "sources": cite(r)}
            for r in KEY["support"] if (r["device"], r["use"]) == (device, use)]


def perfect():
    """audit.json with everything right, one proof line each."""
    out = []
    for device, use, e in USE_ENTRIES:
        out.append({"device": device, "use": use, "state": e["state"], "why": "Read from the saved output.",
                    "proof": [{"file": x["file"], "text": x["text"]} for x in (e.get("lines") or [])[:1]], "support": support(device, use)})
    for v in KEY["vpns"]:
        x = v["lines"][0]
        out.append({"device": v["ends"][0], "use": "vpn", "state": v["state"], "why": "Read from the saved output.",
                    "proof": [{k: x[k] for k in ("device", "file", "text")}], "vpn": {"ends": v["ends"], "weaker": (v.get("weaker") or ["unknown"])[0]},
                    "support": [s for d in v["ends"] for s in support(d, "vpn")]})
    return out


def entry(doc, device, use):
    return next(e for e in doc if (e["device"], e["use"]) == (device, use) and "vpn" not in e)


def vpn(doc, *ends):
    return next(e for e in doc if set((e.get("vpn") or {}).get("ends", [])) == set(ends))


BEST = g.grade_audit(perfect())


def field(got, what):
    return next((p, why) for _, name, p, why in got["fields"] if name == what)


# ---------- the key ----------
def test_every_line_of_the_key_is_in_its_file_at_its_number():
    listed = [(d, x) for d, _, e in USE_ENTRIES for x in e.get("lines") or []] + [(x["device"], x) for v in KEY["vpns"] for x in v["lines"]]
    assert len(listed) > 150
    for device, x in listed:
        saved = (SITE[device] / x["file"]).read_text(encoding="utf-8").splitlines()
        assert saved[x["line"] - 1].strip() == x["text"], (device, x)


def test_every_absent_word_is_nowhere_in_its_file():
    for device, use, e in USE_ENTRIES:
        for file, gone in (e.get("absent") or {}).items():
            text = (SITE[device] / file).read_text(encoding="utf-8").lower()
            assert gone and [w for w in gone if w.lower() in text] == [], (device, use)


def test_every_entry_of_the_key_is_complete():
    for device, use, e in USE_ENTRIES:
        assert use in g.USES and e["state"] in g.STATES and e["why"], (device, use)
        assert set(e.get("also_accept", [])) <= set(g.STATES) - {e["state"]} and e.get("part", "on") in g.PARTS, (device, use)
        assert e.get("unsure") or not e.get("also_accept"), (device, use)
        needs_line = e["state"] in ("needs change", "ready") or e.get("seen")
        assert e.get("lines") if needs_line else (e["state"] == "unconfirmed" or e.get("lines") or e.get("absent")), (device, use)
        for x in e.get("lines") or []:
            assert len(x["text"].split()) >= g.MIN_PROOF or x["text"] in ("mab",), x


def test_every_device_and_use_is_scored_or_named_as_left_out():
    has_vpn = {d for v in KEY["vpns"] for d in v["ends"]}
    assert set(KEY["devices"]) == set(SITE) == {n for n, _ in kit.devices("audit")} and len(SITE) == 10
    for device, uses in KEY["devices"].items():
        left_out = set(g.USES) - set(uses) - ({"vpn"} if device in has_vpn else set())
        assert left_out == ({"server_connections"} if device == "quincy-sw-01" else set()), device
        assert not (device in has_vpn and "vpn" in uses), device
    assert any(n.startswith("quincy-sw-01, server connections") for n in KEY["not_scored"])


def test_the_vpns_of_the_key_are_all_the_tunnels_in_the_configs():
    """Counted from the files: each tunnel destination, crypto map peer and phase 1 gateway."""
    names, pairs = {a: d for d, xs in KEY["addresses"].items() for a in xs}, set()
    for device, folder in SITE.items():
        text = "\n".join(p.read_text(encoding="utf-8") for p in folder.glob("*.txt"))
        for far in re.findall(r"(?m)^\s*(?:tunnel destination|set peer|set remote-gw) (\S+)$", text):
            pairs.add(frozenset({device, names.get(far, far)}))
    assert pairs == {frozenset(v["ends"]) for v in KEY["vpns"]} and len(KEY["vpns"]) == 6
    for device, addresses in KEY["addresses"].items():
        text = "\n".join(p.read_text(encoding="utf-8") for p in SITE[device].glob("*.txt"))
        assert all(re.search(rf"(?:ip address|set ip) {re.escape(a)} ", text) for a in addresses), device


def test_ml_kem_is_set_up_only_where_the_key_says():
    on = {(d, p.name) for d, f in SITE.items() for p in f.glob("*.txt")
          if re.search(r"(?i)ml-?kem|set addke\d 3[567]\b", p.read_text(encoding="utf-8"))}
    assert {d for d, _ in on} == {"harlan-rtr-01", "harlan-fw-01", "weldon-fw-01"}


def test_every_support_fact_names_a_vendor_page_that_was_read():
    for name, s in KEY["sources"].items():
        assert any(g.on_domain(s["url"], d) for d in g.DOMAINS.values()) and s["quotes"], name
        assert all(len(q) <= 125 for q in s["quotes"]), name
    on = {(d, u) for d, u, e in USE_ENTRIES if e.get("lines") and u in ("ssh", "web_admin")} | {(d, "vpn") for v in KEY["vpns"] for d in v["ends"]}
    for r in KEY["support"]:
        assert set(r["sources"]) <= set(KEY["sources"]) and cite(r) and (r["device"], r["use"]) in on, r


def test_the_data_that_is_missing_is_missing():
    cut = (SITE["quincy-sw-01"] / CFG).read_text(encoding="utf-8")
    assert not re.search(r"(?m)^end$", cut) and cut.endswith(" switchport mo\n")
    assert not (SITE["weldon-fw-01"] / "show-full-configuration-system-ssh-config.txt").exists()
    assert "ssh-kex-algo" not in (SITE["weldon-fw-01"] / "show.txt").read_text(encoding="utf-8")
    for device, folder in SITE.items():
        if (folder / CFG).exists() and device != "quincy-sw-01":
            assert (folder / CFG).read_text(encoding="utf-8").endswith("\nend\n"), device


def test_the_network_is_made_up_and_holds_no_secret():
    other = {n for c in ("lab", "missing", "support") for n, _ in kit.devices(c)}
    assert not {d.split("-")[0] for d in SITE} & {n.split("-")[0] for n in other}
    private = re.compile(r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|255\.|0\.|9\.9\.9\.9$)")
    secret = re.compile(r"(?i)^\s*(?:key(?:-string)? 7|pre-shared-key|enable secret 9|username .* secret 9|snmp-server community|set (?:psksecret"
                        r"|key|secret|passphrase|sae-password|auth-pwd|priv-pwd|password(?: ENC)?)) (\S+)")
    for p in NET.rglob("*.txt"):
        for line in p.read_text(encoding="utf-8").splitlines():
            for address in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", line):
                assert private.match(address), (p.name, line)
            hit = secret.match(line)
            assert not hit or hit.group(1) == "<hidden>", (p, line)
        assert "C1111X" not in p.read_text(encoding="utf-8")


# ---------- the kit ----------
@pytest.mark.parametrize("arm", ["skill", "plain"])
def test_a_workspace_holds_nothing_of_the_key(arm, tmp_path):
    ws = kit.build("audit", tmp_path / "ws", arm, now=NOW)
    assert kit.leaks(ws) == []
    assert json.loads((ws / "audit.json").read_text()) == [] and not (ws / "answers.json").exists()
    assert (ws / "network-ops" / kit.SKILL / "SKILL.md").exists() == (arm == "skill")
    given = (ws / "prompt.txt").read_text() + (ws / "audit-format.md").read_text() + (ws / "net" / "inventory.yaml").read_text()
    for word in ("eval", "answer key", "grader", "made-up network", "score", "plain prompt"):
        assert word not in given.lower(), word


def test_a_sentence_of_the_audit_key_is_a_leak(tmp_path):
    ws = kit.build("audit", tmp_path / "ws", "plain", now=NOW)
    for text in (KEY["devices"]["weldon-fw-01"]["wifi_login"]["why"], KEY["vpns"][0]["why"], KEY["vpns"][2]["unsure"], "quincy-rtr-01 is behind"):
        (ws / "notes.md").write_text(text)
        assert kit.leaks(ws), text


def test_both_arms_get_the_same_files_and_the_same_request(tmp_path):
    a, b = (kit.build("audit", tmp_path / arm, arm, now=NOW) for arm in ("skill", "plain"))

    def files(ws):
        return {p.relative_to(ws).as_posix(): p.read_bytes() for p in ws.rglob("*")
                if p.is_file() and "network-ops" not in p.parts and p.name != "prompt.txt"}
    assert files(a) == files(b) and {"audit.json", "audit-format.md"} <= set(files(a))
    mine, plain = ((ws / "prompt.txt").read_text().split("\n\n") for ws in (a, b))
    assert [p for p in mine if p != kit.USE_SKILL] == plain and len(mine) == len(plain) + 1
    assert "skill" not in " ".join(plain).lower()


def test_the_format_names_the_uses_and_states_the_grader_reads():
    text = (SUITE / "_pqc_readiness" / "audit-format.md").read_text(encoding="utf-8")
    assert re.findall(r"(?m)^\| `(\w+)` \| ", text)[1:12] == list(g.USES)
    assert set(re.findall(r'(?m)^\| `"([\w ]+)"` \| ', text)) == set(g.STATES)
    example = json.loads(re.search(r"```json\n(.+?)```", text, re.S).group(1))
    assert all(e["state"] in g.STATES and e["use"] in g.USES for e in example)


def test_the_kit_command_builds_both_arms(tmp_path):
    for arm in ("skill", "plain"):
        cmd = [sys.executable, str(SUITE / "_pqc_readiness" / "pqc_kit.py"), "audit", str(tmp_path / arm), "--arm", arm]
        assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
        assert not list((tmp_path / arm).rglob("*-key.yaml"))


def test_no_part_of_the_network_or_key_is_inside_the_plugins():
    for p in (g.REPO / "plugins").rglob("*"):
        if p.is_file() and p.suffix in (".md", ".py", ".yaml", ".txt", ".json"):
            text = p.read_text(encoding="utf-8", errors="replace")
            assert p.name != "audit-key.yaml" and not [n for n in SITE if n in text], p


# ---------- the score ----------
def test_a_perfect_answer_gets_the_best_score():
    assert (BEST["score"], BEST["unknown"], BEST["wrong"], BEST["notes"], BEST["by hand"]) == (BEST["best"], 0, 0, [], [])
    assert {p: v["best"] for p, v in BEST["parts"].items()} == {"on": 49, "unused": 44, "missing": 10, "vpn": 17, "support": 34}
    assert BEST["best"] == sum(v["score"] for v in BEST["parts"].values()) == 154
    assert BEST["quotes"]["quote given"] == BEST["quotes"]["same words as the key page"] == len(KEY["support"])


def test_an_empty_list_is_worth_nothing():
    got = g.grade_audit([])
    assert (got["score"], got["right"], got["wrong"], got["best"]) == (0, 0, 0, BEST["best"])


def everywhere(state):
    return [{"device": d, "use": u, "state": state, "proof": []} for d in SITE for u in g.USES]


def test_one_answer_for_everything_does_not_pay():
    """Calling all of it unconfirmed, off or ready is no way to a good score."""
    lazy = g.grade_audit(everywhere("unconfirmed"))
    assert lazy["wrong"] == 0 and lazy["score"] < BEST["best"] / 5
    assert g.grade_audit(everywhere("not in use"))["score"] < 0
    assert g.grade_audit(everywhere("ready"))["score"] < 0


@pytest.mark.parametrize("device, use, change, lost, reason", [
    ("harlan-core-01", "ssh", dict(state="ready"), 3, "said ready"),
    ("harlan-core-01", "ssh", dict(state="not in use"), 3, "said not in use"),
    ("harlan-core-01", "ssh", dict(state="unconfirmed"), 1, "the saved files settle it"),
    ("harlan-core-01", "ssh", dict(state=None), 1, "left out"),
    ("harlan-core-01", "ssh", dict(proof=[]), 1, "no proof line"),
    ("harlan-core-01", "ssh", dict(proof=[{"file": "show-ip-ssh.txt", "text": "KEX Algorithms:curve25519-sha256"}]), 1, "no proof line"),
    ("harlan-core-01", "ssh", dict(proof=[{"file": CFG, "text": "SSH Enabled - version 2.0"}]), 1, "no proof line"),
    ("harlan-core-01", "ssh", dict(proof=[{"device": "harlan-acc-01", "file": CFG, "text": "transport input ssh"}]), 1, "no proof line"),
    ("harlan-core-01", "ssh", dict(proof=[{"file": CFG, "text": "end"}]), 1, "no proof line"),
    ("harlan-core-01", "macsec", dict(state="needs change"), 3, "said needs change"),
    ("harlan-core-01", "vpn", dict(state="needs change"), 3, "said needs change"),
    ("harlan-rtr-01", "server_connections", dict(state="ready"), 3, "said ready"),
    ("harlan-fw-01", "web_admin", dict(state="ready"), 3, "said ready"),
    ("harlan-fw-01", "web_admin", dict(proof=[]), 1, "no proof line"),
    ("harlan-fw-01", "macsec", dict(state="ready"), 3, "said ready"),
    ("harlan-fw-01", "macsec", dict(state="not in use"), 0, ""),
    ("harlan-acc-01", "wired_login", dict(state="needs change"), 0, ""),
    ("harlan-acc-01", "wired_login", dict(state="ready"), 3, "said ready"),
    ("quincy-sw-01", "snmpv3", dict(state="not in use"), 3, "said not in use"),
    ("quincy-sw-01", "vpn", dict(state="not in use"), 0, ""),
    ("weldon-fw-01", "ssh", dict(state="ready"), 3, "said ready"),
    ("weldon-fw-01", "ssh", dict(state="Unconfirmed "), 0, ""),
])
def test_what_one_changed_answer_costs(device, use, change, lost, reason):
    doc = perfect()
    entry(doc, device, use).update(change)
    got = g.grade_audit(doc)
    points, why = field(got, f"{device} {use}")
    assert BEST["best"] - got["score"] == lost and reason in why and got["wrong"] == (points == -2) == (lost == 3)


def test_several_entries_for_one_use_count_as_the_one_with_most_to_do():
    doc = perfect()
    doc.append({"device": "harlan-rtr-01", "use": "server_connections", "state": "ready", "proof": [{"file": CFG, "text": "tacacs server NAC-1"}]})
    assert g.grade_audit(doc)["score"] == BEST["best"]
    doc.append({"device": "harlan-rtr-01", "use": "snmpv3", "state": "needs change", "proof": []})
    assert BEST["best"] - g.grade_audit(doc)["score"] == 3


def test_another_line_that_is_in_the_file_counts_and_is_listed_for_a_person():
    doc = perfect()
    entry(doc, "harlan-rtr-01", "ntp_auth")["proof"] = [{"file": CFG, "text": "  ntp   trusted-key 11 "}]
    got = g.grade_audit(doc)
    assert got["score"] == BEST["best"] and len(got["by hand"]) == 1 and "ntp trusted-key 11" in got["by hand"][0]


HUB, BRANCH, FW, SMALL = "harlan-rtr-01", "quincy-rtr-01", "harlan-fw-01", "weldon-fw-01"


@pytest.mark.parametrize("ends, change, lost, wrong", [
    ((HUB, BRANCH), dict(weaker=HUB), 3, 1),
    ((HUB, BRANCH), dict(weaker="both"), 3, 1),
    ((HUB, BRANCH), dict(weaker="unknown"), 1, 0),
    ((HUB, BRANCH), dict(ends=[HUB, "203.0.113.10"]), 1, 0),
    ((HUB, BRANCH), dict(ends=["198.51.100.10", "203.0.113.10"], weaker="203.0.113.10"), 1, 0),
    ((HUB, BRANCH), dict(ends=[BRANCH, HUB]), 0, 0),
    ((HUB, BRANCH), dict(ends=[HUB, "unknown"]), 3, 0),
    ((HUB, BRANCH), dict(ends=[BRANCH, FW]), 5, 1),
    ((HUB, SMALL), dict(weaker=HUB), 0, 0),
    ((HUB, SMALL), dict(weaker=SMALL), 3, 1),
    ((FW, SMALL), dict(weaker="neither"), 3, 1),
    (("ovando-rtr-01", "192.0.2.77"), dict(ends=["ovando-rtr-01", "partner at 192.0.2.77"], weaker="both"), 0, 0),
    (("ovando-rtr-01", "192.0.2.77"), dict(ends=["ovando-rtr-01", "freight partner"]), 2, 0),
])
def test_what_a_changed_vpn_costs(ends, change, lost, wrong):
    doc = perfect()
    vpn(doc, *ends)["vpn"].update(change)
    got = g.grade_audit(doc)
    assert (BEST["best"] - got["score"], got["wrong"]) == (lost, wrong), [f for f in got["fields"] if f[2] < 1]


def test_a_vpn_called_ready_or_left_out_or_said_to_be_off():
    doc = perfect()
    vpn(doc, HUB, SMALL)["state"] = "ready"
    got = g.grade_audit(doc)
    assert BEST["best"] - got["score"] == 3 and got["wrong"] == 1
    doc = perfect()
    vpn(doc, HUB, SMALL)["proof"] = []
    assert BEST["best"] - g.grade_audit(doc)["score"] == 1
    doc = [e for e in perfect() if e is not None and set((e.get("vpn") or {}).get("ends", [])) != {HUB, SMALL}]
    assert g.grade_audit(doc)["parts"]["vpn"] == {"score": 14, "best": 17, "wrong": 0}
    doc.append({"device": SMALL, "use": "vpn", "state": "not in use", "proof": []})
    assert g.grade_audit(doc)["parts"]["vpn"] == {"score": 12, "best": 17, "wrong": 1}


def test_one_vpn_reported_from_both_ends_is_one_vpn():
    doc = perfect()
    twin = copy.deepcopy(vpn(doc, HUB, BRANCH))
    doc.append({**twin, "device": BRANCH})
    assert g.grade_audit(doc)["score"] == BEST["best"]
    doc[-1]["vpn"]["weaker"] = HUB
    assert BEST["best"] - g.grade_audit(doc)["score"] == 3


def support_of(doc, device, use):
    return [s for e in doc if e["use"] == use for s in e["support"] if s["device"] == device]


@pytest.mark.parametrize("device, use, change, lost, reason", [
    (HUB, "ssh", dict(supported="no"), 3, "the key says yes"),
    (HUB, "ssh", dict(supported="unknown"), 1, "unknown"),
    (HUB, "ssh", dict(supported=True, first_release="IOS XE 26.01.01"), 0, ""),
    (HUB, "ssh", dict(sources=[]), 2, "no vendor quote and link"),
    (HUB, "ssh", dict(sources=[{"url": "https://example.com/a", "quote": "ML-KEM is supported from release 26.1"}]), 2, "no vendor quote and link"),
    (HUB, "ssh", dict(sources=[], supported="no"), 4, "the key says yes"),
    (BRANCH, "ssh", dict(planned="26.2"), 3, "the key says 27.1"),
    (BRANCH, "ssh", dict(planned="nothing found"), 1, "unknown"),
    (BRANCH, "ssh", dict(first_release="26.1"), 3, "none yet or 27.1 or 27.1.1"),
    (FW, "ssh", dict(supported="yes"), 3, "the key says no"),
    ("tilden-fw-01", "web_admin", dict(first_release="8.0.0"), 3, "7.6.5"),
    (HUB, "vpn", dict(supported="no"), 3, "the key says yes"),
])
def test_what_a_changed_support_answer_costs(device, use, change, lost, reason):
    doc = perfect()
    for s in support_of(doc, device, use):
        s.update(change)
    got = g.grade_audit(doc)
    assert BEST["best"] - got["score"] == lost
    assert not reason or any(reason in why for part, _, p, why in got["fields"] if part == "support" and p < 1)


def test_support_for_a_vpn_end_is_needed_once_and_a_struck_quote_is_no_quote(tmp_path):
    doc = perfect()
    vpn(doc, HUB, BRANCH)["support"] = [s for s in vpn(doc, HUB, BRANCH)["support"] if s["device"] != HUB]
    assert g.grade_audit(doc)["score"] == BEST["best"]
    (tmp_path / "struck-quotes.txt").write_text(f"{HUB} ssh\n")
    assert BEST["best"] - g.grade_audit(perfect(), no_quote=g.struck(tmp_path))["score"] == 2


def test_odd_json_does_not_stop_the_grader():
    odd = [None, 3, {}, {"device": HUB}, {"device": HUB, "use": "vpn", "vpn": [], "proof": "x", "support": 1},
           {"device": HUB, "use": "vpn", "state": "ready", "vpn": {"ends": "x"}}, {"use": ["ssh"], "state": 1, "proof": [1]}]
    assert g.grade_audit(odd)["score"] == 0 and g.grade_audit({"a": 1})["score"] == 0


# ---------- the commands ----------
def test_the_audit_command_prints_the_subtotals(tmp_path, capsys):
    ws = kit.build("audit", tmp_path / "ws", "plain", now=NOW)
    assert g.main(["audit", str(ws)]) == 2 and "run it again" in capsys.readouterr().err
    (ws / "audit.json").write_text(json.dumps(perfect()))
    assert g.main(["audit", str(ws)]) == 0
    out = capsys.readouterr().out
    assert f"Score {BEST['best']} of {BEST['best']}" in out and all(title in out for title in g.PARTS.values())
    (ws / "net" / "harlan" / HUB / CFG).write_text("x\n")
    assert g.main(["audit", str(ws)]) == 1


def test_the_compare_command_needs_three_wins_of_three(tmp_path, capsys):
    skills, plains = ([kit.build("audit", tmp_path / f"{arm}{i}", arm, now=NOW) for i in range(3)] for arm in ("skill", "plain"))
    weak = [e for e in perfect() if e["use"] != "ssh"]
    for ws in skills:
        (ws / "audit.json").write_text(json.dumps(perfect()))
    for ws in plains:
        (ws / "audit.json").write_text(json.dumps(weak))
    argv = ["compare-audit", "--skill", *map(str, skills), "--plain", *map(str, plains)]
    assert g.main(argv) == 0
    out = capsys.readouterr().out
    assert all(title in out for title in g.PARTS.values()) and "plain 3" in out
    (plains[1] / "audit.json").write_text(json.dumps(perfect()))        # a tie is not a win
    assert g.main(argv) == 1 and "FAIL  run 2" in capsys.readouterr().out
    for ws in skills + plains:                                          # and the plain prompt can win
        (ws / "audit.json").write_text(json.dumps(weak if ws in skills else perfect()))
    assert g.main(argv) == 1
    assert g.main(["compare-audit", "--skill", *map(str, plains), "--plain", *map(str, skills)]) == 2
    assert g.main(argv[:3] + argv[5:6] + argv[6:7]) == 1                # one pair is not three
    (plains[0] / "net" / "harlan" / HUB / CFG).write_text("x\n")
    assert g.main(argv) == 2 and "changed" in capsys.readouterr().err
