# The release eval "pqc-ranking" (issue #119): the five-step order, on a small network that has something in
# every step. No model: the skill's own command ranks (pqcrank.py), so this runs with the other tests.
#
# The expected steps are reasoned from the spec (issue #98, "Ranking") with the order issue #133 gave steps 2 and 3, not from the
# script's output:
#   1  unprotected, crosses the internet, private for more than 5 years: the VPN to Tulsa (yes) and the one to
#      Mesa. Mesa's answer is "not sure", and the spec says that ranks as yes
#   2  other unprotected links that cross the internet: the VPN to Ogden, whose data need not stay private
#   3  set up but not proven: the VPN to Provo has ML-KEM at this end, and nothing shows it was used
#   4  inside the network: SSH on a switch with private addresses only
#   5  certificates and host keys, on their own list
# SNMPv3 needs no change, so it has no place. The spec says nothing about the order inside a step.
# The configs are HAND-WRITTEN. Offline, clock pinned.
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "plugins/network-ops/skills/network-pqc-readiness/tests"))
import pqc_lab as lab  # noqa: E402

CFG = "show-running-config-view-full.txt"
HUB, SWITCH = "boise-rtr-01", "boise-sw-01"
FAR = {"Tulsa": (1, "203.0.113.1", "yes"), "Mesa": (2, "203.0.113.2", "not sure"), "Provo": (3, "203.0.113.3", "yes"),
       "Ogden": (4, "203.0.113.4", "no")}
EXPECTED = {1: {"Tunnel1", "Tunnel2"}, 2: {"Tunnel4"}, 3: {"Tunnel3"}, 4: {"ssh"}, 5: {"certificates"}}


def files():
    """One router's IKEv2 policy serves all of its VPNs, so the VPN with ML-KEM is on a second router."""
    def router(name, own, tunnels, pqc):
        text = (f"hostname {name}\ncrypto ikev2 proposal P\n encryption aes-cbc-256\n integrity sha512\n group 21\n"
                + (" pqc mlkem768\n" if pqc else "") + "crypto ikev2 policy P\n proposal P\ncrypto ikev2 profile P\n"
                " match identity remote address 0.0.0.0\ncrypto ipsec profile P\n set pfs" + ("" if pqc else " group21")
                + f"\n set ikev2-profile P\ninterface GigabitEthernet1\n ip address {own} 255.255.255.0\n")
        for n, far in tunnels:
            text += (f"interface Tunnel{n}\n ip address 10.9.{n}.1 255.255.255.252\n tunnel source GigabitEthernet1\n"
                     f" tunnel destination {far}\n tunnel protection ipsec profile P\n")
        return {CFG: text + "end\n", "show-version.txt": "Cisco IOS XE Software, Version 26.1.1\n"}
    switch = ("hostname boise-sw-01\ninterface Vlan10\n ip address 10.1.10.2 255.255.255.0\nsnmp-server group NMS v3 priv\n"
              "line vty 0 4\n transport input ssh\nend\n")
    return {HUB: router(HUB, "198.51.100.7", [FAR[c][:2] for c in ("Tulsa", "Mesa", "Ogden")], False),
            "boise-rtr-02": router("boise-rtr-02", "198.51.100.8", [FAR["Provo"][:2]], True),
            SWITCH: {CFG: switch, "show-version.txt": "Cisco IOS XE Software, Version 26.1.1\n", "show-ip-ssh.txt": lab.KEX + "\n"}}


def vpn(device, n, far, on):
    pages = {"answer": "nothing found", "pages_checked": [lab.SSH_PAGE, lab.BLOG]}
    said = "configured" if on else "not configured"
    proof = ("pqc mlkem768", "set pfs") if on else ("group 21", "set pfs group21")
    support = {"release": "26.1.1", "running": {"answer": "yes", "sources": [lab.source(lab.ONLY_26_1, lab.SSH_PAGE)]},
               "first_release": pages, "planned": pages}
    return {"device": device, "use": "vpn", "name": f"Tunnel{n} to {far}", "answer": "found", "reasoning": "Read.", "support": support,
            **({} if on else {"how": "Set ML-KEM in both key exchanges."}),
            **{p: {"post_quantum": said, "evidence": [{"file": CFG, "text": t}]}
               for p, t in zip(("first_exchange", "data_tunnel"), proof)}}


def test_pqc_ranking_follows_the_five_steps_of_the_spec(tmp_path, monkeypatch, capsys):
    lab.serve(monkeypatch)
    repo = lab.network(tmp_path, files(), only=())
    base = ["--repo", repo, "--folder", tmp_path / "network-pqc-readiness"]

    def go(*argv):
        code, got, err = lab.command(monkeypatch, capsys, *base, *argv)
        assert code == 0, (err, got)
        return got
    first = go()
    found = [vpn("boise-rtr-02" if city == "Provo" else HUB, n, far, city == "Provo") for city, (n, far, _) in FAR.items()]
    found += [lab.ssh(SWITCH, support=lab.support("26.1.1", running={"answer": "yes", "sources": [lab.source(lab.ONLY_26_1, lab.SSH_PAGE)]})),
              {"device": SWITCH, "use": "snmpv3", "answer": "found", "post_quantum": "not needed", "reasoning": "Shared keys.",
               "evidence": [{"file": CFG, "text": "snmp-server group NMS v3 priv"}]},
              {"device": SWITCH, "use": "certificates", "answer": "unconfirmed", "reasoning": "Not saved.", "settled_by": "Read them."}]
    done = {(f["device"], f["use"]) for f in found}
    found += [{"device": d["name"], "use": a["use"], "answer": "not in use", "reasoning": "Searched.",
               "absent": [{"file": CFG, "text": "words that are not there"}]}
              for d in first["devices"] for a in d["answer_for"] if (d["name"], a["use"]) not in done and a["use"] != "vpn"]
    found += [{"device": SWITCH, "use": "vpn", "answer": "not in use", "reasoning": "Searched.",
               "absent": [{"file": CFG, "text": "tunnel protection"}]}]
    path, orders = Path(first["findings_file"]), []
    for seed in range(3):                       # the order in the model's file must not matter
        random.Random(seed).shuffle(found)
        path.write_text(json.dumps({"findings": found}), encoding="utf-8")
        got = go("--judged")
        if got["status"] == "question":
            number = {v["name"].split()[0]: str(v["number"]) for v in got["vpns"]} if "name" in got["vpns"][0] else \
                {v["id"].split("/")[1].split()[0]: str(v["number"]) for v in got["vpns"]}
            flags = {"yes": "--private-yes", "no": "--private-no", "not sure": "--private-not-sure"}
            argv = [x for flag, said in ((flags[s], s) for s in flags)
                    for x in [flag] + [number[f"Tunnel{n}"] for n, _, s in FAR.values() if s == said]]
            assert go("--judged", *argv)["status"] == "question"            # it shows what it would save
            got = go("--judged", "--no-save-privacy")
        ranked = [f for f in got["findings"] if f["rank"]]
        steps = {}
        for f in ranked:
            steps.setdefault(f["rank_step"], set()).add(f["name"].split()[0] if f["use"] == "vpn" else f["use"])
        assert steps == EXPECTED
        assert [f["rank_step"] for f in ranked] == sorted(f["rank_step"] for f in ranked)
        assert [f["rank"] for f in ranked] == list(range(1, len(ranked) + 1))
        assert all(f["rank"] is None for f in got["findings"] if f["use"] == "snmpv3")
        assert not any("ertificate" in i["what"] for i in got["top_five"])
        orders.append([(f["device"], f["use"], f["name"]) for f in ranked])
    assert orders[0] == orders[1] == orders[2]
