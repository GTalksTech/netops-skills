"""network-diagram end to end: the draw.io file (pages, valid links), the reports, the tag command,
spreadsheet-only runs, the git commit, and the contract with network-snapshot (the commands the
diagram reads are the ones snapshot saves), and --open (with every launcher replaced: no test
ever starts a real app or browser)."""
import base64
import json
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
LIB = HERE.parents[2] / "lib"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(LIB / "tests"))
import topo_fixture  # noqa: E402
import pluginlib  # noqa: E402,F401
import snapshotfiles  # noqa: E402
import topology  # noqa: E402
import diagram  # noqa: E402

SNAPSHOT_PLATFORMS = HERE.parents[1] / "network-snapshot" / "platforms"


def run(*args, cwd=None):
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), *args], capture_output=True, text=True, cwd=cwd)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.fixture
def repo(tmp_path):
    return topo_fixture.build(tmp_path / "snapshots")


def pages(path):
    mx = ET.parse(path).getroot()
    return {d.get("name").split(": ", 1)[1]: d for d in mx.iter("diagram")}


def test_run_writes_every_file_and_three_pages(repo):
    rep = run("run", "--repo", str(repo), "--no-export", "--no-commit", "--title", "Test")
    out = repo / "diagrams"
    for name in ("network-diagram.drawio", "network-diagram-preview.svg", "report.md", "report.json", "links.csv"):
        assert (out / name).exists(), name
    assert list(pages(out / "network-diagram.drawio")) == ["Physical (L1)", "Subnets (L3)", "VLANs (L2)"]
    assert rep["links_by_kind"] == {"neighbor": 3, "subnet": 2, "tunnel": 1}
    assert rep["unlinked_devices"] == ["lonely-sw-01"] and rep["unknown_neighbors"] == ["mystery-ap"]


def test_every_edge_joins_cells_on_its_own_page(repo):
    run("run", "--repo", str(repo), "--no-export", "--no-commit")
    for name, page in pages(repo / "diagrams" / "network-diagram.drawio").items():
        ids = [el.get("id") for el in page.iter() if el.get("id")]
        assert len(ids) == len(set(ids)), f"duplicate ids on {name}"
        for c in page.iter("mxCell"):
            for end in ("source", "target"):
                if c.get(end):
                    assert c.get(end) in ids, f"{name}: dangling {end}"


def test_subnet_links_are_dashed_and_labelled(repo):
    run("run", "--repo", str(repo), "--no-export", "--no-commit")
    l1 = pages(repo / "diagrams" / "network-diagram.drawio")["Physical (L1)"]
    dashed = [o for o in l1.iter("object") if "dashed=1" in (o.find("mxCell").get("style") or "")
              and o.find("mxCell").get("edge") == "1"]
    assert sorted(o.get("label") for o in dashed) == ["10.0.0.12/30", "10.0.1.0/30", "198.51.100.8/30"]


def test_port_channel_shows_member_count(repo):
    run("run", "--repo", str(repo), "--no-export", "--no-commit")
    text = (repo / "diagrams" / "network-diagram.drawio").read_text(encoding="utf-8")
    assert "Po1 (2 links)" in text


def test_report_lists_gaps_roles_and_mermaid(repo):
    run("run", "--repo", str(repo), "--no-export", "--no-commit")
    md = (repo / "diagrams" / "report.md").read_text(encoding="utf-8")
    for want in ("Links neighbor discovery can't see", "Device roles to confirm", "lonely-sw-01: no role",
                 "--device dist-sw-01 --role distribution", "Unknown neighbors", "```mermaid", "app.diagrams.net"):
        assert want in md, want
    assert "core-sw-01: **core**" not in md         # set in the inventory: nothing to confirm


SVG = "{http://www.w3.org/2000/svg}"


def preview_svg(repo):
    rep = run("run", "--repo", str(repo), "--no-export", "--no-commit")
    return rep, ET.parse(rep["files"]["preview"]).getroot()


def test_preview_draws_every_device_and_link(repo):
    rep, root = preview_svg(repo)
    names = {t.text for g in root.iter(f"{SVG}g") for t in g.findall(f"{SVG}text")}
    assert names == {"edge-rtr-01", "fw-01", "core-sw-01", "dist-sw-01", "acc-sw-01", "mystery-ap",
                     "br1-rtr-01", "lonely-sw-01"}
    links = [g for g in root.iter(f"{SVG}g") if g.find(f"{SVG}line") is not None]
    assert len(links) == rep["links"] == 6
    assert rep["files"]["preview"].endswith("network-diagram-preview.svg")


def test_preview_line_styles_labels_and_legend_match_the_drawio(repo):
    _rep, root = preview_svg(repo)
    lines = {g.find(f"{SVG}title").text: g.find(f"{SVG}line") for g in root.iter(f"{SVG}g")
             if g.find(f"{SVG}line") is not None}
    tunnel = next(l for t, l in lines.items() if "(tunnel)" in t)
    assert tunnel.get("stroke") == "#8E44AD" and tunnel.get("stroke-dasharray")
    subnet = [l for t, l in lines.items() if "(subnet)" in t]
    assert len(subnet) == 2 and all(l.get("stroke") == "#C0392B" and l.get("stroke-dasharray") for l in subnet)
    assert all(not l.get("stroke-dasharray") for t, l in lines.items() if "(neighbor)" in t)
    po = next(l for t, l in lines.items() if "Po1" in t)
    assert po.get("stroke-width") == "4"
    texts = [t.text for t in root.iter(f"{SVG}text")]
    for want in ("198.51.100.8/30", "10.0.0.12/30", "tunnel Tu0 10.0.1.0/30", "Neighbor link (CDP / LLDP)",
                 "Subnet link (shared /30 or /31, no CDP/LLDP)", "Tunnel (shared tunnel subnet)"):
        assert want in texts, want
    assert "From your spreadsheet" not in texts        # the legend lists only the kinds drawn
    fw = next(g for g in root.iter(f"{SVG}g") if (g.find(f"{SVG}text") is not None
                                                   and g.find(f"{SVG}text").text == "fw-01"))
    assert fw.find(f"{SVG}rect").get("fill") == "#FDEDEC"


def test_report_points_at_the_preview(repo):
    run("run", "--repo", str(repo), "--no-export", "--no-commit")
    md = (repo / "diagrams" / "report.md").read_text(encoding="utf-8")
    assert "![Physical (L1) preview](network-diagram-preview.svg)" in md
    assert "linkStyle" in md and "class " in md       # Mermaid keeps the .drawio colours and the firewall tint


def test_skill_shows_the_preview_every_run():
    text = (HERE.parent / "SKILL.md").read_text(encoding="utf-8")
    assert "Show the Physical (L1) preview, every run" in text and "files.preview" in text


def test_spreadsheet_only(tmp_path):
    f = tmp_path / "links.csv"
    f.write_text("device_a,port_a,port_b,device_b\nsw-a,Gi1/0/1,Gi1/0/1,sw-b\n", encoding="utf-8")
    rep = run("run", "--repo", str(tmp_path / "none"), "--links", str(f), "--out", str(tmp_path / "out"), "--no-export")
    assert rep["links_by_kind"] == {"spreadsheet": 1}
    assert "not committed" in rep["git"]


def test_tag_shows_then_writes_with_approval(repo):
    dry = run("tag", "--repo", str(repo), "--device", "lonely-sw-01", "--role", "access")
    assert dry["written"] is False and "role" not in yaml.safe_load((repo / "inventory.yaml").read_text())["devices"][6]
    run("tag", "--repo", str(repo), "--device", "lonely-sw-01", "--role", "access", "--write")
    assert yaml.safe_load((repo / "inventory.yaml").read_text())["devices"][6]["role"] == "access"


def test_commits_into_the_snapshot_repo(repo):
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    assert run("run", "--repo", str(repo), "--no-export")["git"] == "committed"
    files = subprocess.run(["git", "-C", str(repo), "show", "--name-only", "--format=", "HEAD"],
                           capture_output=True, text=True).stdout.split()
    assert sorted(files) == ["diagrams/links.csv", "diagrams/network-diagram-preview.svg",
                             "diagrams/network-diagram.drawio", "diagrams/report.json", "diagrams/report.md"]


def test_snapshot_saves_every_command_the_diagram_reads():
    """The contract with network-snapshot: on Cisco IOS (the lab-tested platform) every command
    lib/topology reads is in the snapshot profile, so the saved file names match."""
    profile = yaml.safe_load((SNAPSHOT_PLATFORMS / "cisco_ios.yaml").read_text(encoding="utf-8"))
    saved = {snapshotfiles.slug(c["cmd"]) for c in profile["commands"]}
    for key in ("cdp", "lldp", "config", "descriptions", "trunks", "vlans", "etherchannel"):
        cmds = topology.CMD[key] if isinstance(topology.CMD[key], tuple) else (topology.CMD[key],)
        assert any(snapshotfiles.slug(c) in saved for c in cmds), f"network-snapshot no longer saves {key}"
    forti = yaml.safe_load((SNAPSHOT_PLATFORMS / "fortinet.yaml").read_text(encoding="utf-8"))
    assert snapshotfiles.slug(topology.CMD["fortios"]) in {snapshotfiles.slug(c["cmd"]) for c in forti["commands"]}


def test_run_names_its_snapshot_repo_and_tag_finds_the_saved_one(repo, tmp_path):
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), "run", "--repo", str(repo), "--no-export",
                        "--no-commit"], capture_output=True, text=True)
    assert f"Snapshot repo: {repo} (network: unnamed)" in r.stderr and json.loads(r.stdout)["repo"] == str(repo)
    import snapshotrepo
    snapshotrepo.set_repo(repo, "lab")
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), "tag", "--device", "lonely-sw-01",
                        "--role", "access"], capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode == 0 and f"Snapshot repo: {repo} (network: lab)" in r.stderr
    assert json.loads(r.stdout)["network"] == "lab"


def stopped(*args, cwd=None):
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), *args], capture_output=True, text=True, cwd=cwd,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 3 and r.stdout == ""
    return json.loads(r.stderr.strip().splitlines()[-1])


def test_nothing_collected_yet_offers_a_snapshot_not_setup(tmp_path):
    empty = tmp_path / "snapshots"
    empty.mkdir()
    (empty / "inventory.yaml").write_text("devices:\n  - {name: r1, host: 10.0.0.1, site: hq}\n", encoding="utf-8")
    err = stopped("run", "--repo", str(empty), "--no-export")
    assert err["error"] == "no_snapshot" and "network-snapshot" in err["message"]
    assert "network-setup" not in err["message"] and not (empty / "diagrams").exists()
    f = tmp_path / "links.csv"
    f.write_text("sw-a,Gi1/0/1,Gi1/0/1,sw-b\n", encoding="utf-8")
    assert run("run", "--repo", str(empty), "--links", str(f), "--no-export")["links_by_kind"] == {"spreadsheet": 1}


def test_a_snapshot_is_drawn_without_an_inventory_but_a_tag_needs_one(repo):
    (repo / "inventory.yaml").unlink()
    assert run("run", "--repo", str(repo), "--no-export", "--no-commit")["links_by_kind"]["neighbor"]
    err = stopped("tag", "--repo", str(repo), "--device", "r1", "--role", "access")
    assert err["error"] == "no_inventory" and "/network-ops:network-setup" in err["message"]


def test_no_snapshot_repo_is_a_clear_error_unless_spreadsheet_only(tmp_path):
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), "run", "--no-export"],
                       capture_output=True, text=True, cwd=tmp_path)
    err = json.loads(r.stderr.strip().splitlines()[-1])
    assert r.returncode == 3 and err["error"] == "no_snapshot_repo" and "settings" in err
    assert err["message"].startswith("network-diagram needs") and "/network-ops:network-setup" in err["message"]
    f = tmp_path / "links.csv"
    f.write_text("sw-a,Gi1/0/1,Gi1/0/1,sw-b\n", encoding="utf-8")
    # a spreadsheet with no --out is asked for a folder, never sent to setup
    err = stopped("run", "--links", str(f), "--no-export", cwd=tmp_path)
    assert err["needs"] == "--out" and "--out DIR" in err["message"] and "network-setup" not in err["message"]
    rep = run("run", "--links", str(f), "--out", str(tmp_path / "out"), "--no-export", cwd=tmp_path)
    assert rep["repo"] is None and rep["git"] == "not committed (no snapshot repo)"


# ---------- --open ----------
def decode_link(link):
    """What draw.io does with a #create= link: the reverse of diagram.drawio_link."""
    assert link.startswith(diagram.APP_URL + "#create=")
    create = json.loads(urllib.parse.unquote(link.split("#create=", 1)[1]))
    assert create["type"] == "xml" and create["compressed"] is True
    return urllib.parse.unquote(zlib.decompress(base64.b64decode(create["data"]), -15).decode("utf-8"))


@pytest.fixture
def launchers(monkeypatch, tmp_path):
    """Records every launch instead of doing it. No draw.io Desktop unless a test sets `desktop`."""
    calls = {"popen": [], "browser": [], "desktop": None}

    def browser(url, *a, **kw):
        calls["browser"].append(url)
        return True
    monkeypatch.setattr(diagram, "find_drawio", lambda: calls["desktop"])
    monkeypatch.setattr(diagram.subprocess, "Popen", lambda cmd, **kw: calls["popen"].append(cmd))
    monkeypatch.setattr(webbrowser, "open", browser)
    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))     # the launcher page lands here
    return calls


def run_here(monkeypatch, capsys, *args):
    """diagram.py in this process, so the replaced launchers apply."""
    monkeypatch.setattr(sys, "argv", ["diagram.py", *args])
    diagram.main()
    return json.loads(capsys.readouterr().out)


def test_link_round_trips_to_the_same_xml(repo):
    run("run", "--repo", str(repo), "--no-export", "--no-commit", "--title", "Test")
    xml = (repo / "diagrams" / "network-diagram.drawio").read_text(encoding="utf-8")
    link = diagram.drawio_link(xml)
    assert decode_link(link) == xml
    assert not any(c in link.split("#", 1)[1] for c in '{}":, ')        # the JSON is URL-encoded
    odd = '<mxfile><diagram name="Größe &amp; 100% +/="/></mxfile>'
    assert decode_link(diagram.drawio_link(odd)) == odd


def test_desktop_is_preferred_over_the_browser(repo, launchers, monkeypatch, capsys):
    launchers["desktop"] = "C:/fake/draw.io.exe"
    rep = run_here(monkeypatch, capsys, "run", "--repo", str(repo), "--no-export", "--no-commit", "--open")
    out = repo / "diagrams"
    assert launchers["popen"] == [["C:/fake/draw.io.exe", str(out / "network-diagram.drawio")]]
    assert launchers["browser"] == [] and rep["opened"]["how"] == "desktop"
    assert json.loads((out / "report.json").read_text(encoding="utf-8"))["opened"]["how"] == "desktop"
    assert "Opened in draw.io Desktop." in (out / "report.md").read_text(encoding="utf-8")


def test_browser_when_no_desktop(repo, launchers, monkeypatch, capsys):
    rep = run_here(monkeypatch, capsys, "run", "--repo", str(repo), "--no-export", "--no-commit", "--open")
    assert launchers["popen"] == [] and len(launchers["browser"]) == 1 and rep["opened"]["how"] == "browser"
    page = Path(urllib.request.url2pathname(urllib.parse.urlparse(launchers["browser"][0]).path))
    link = json.loads(page.read_text(encoding="utf-8").split("location.replace(", 1)[1].split(");", 1)[0])
    out = repo / "diagrams"
    assert decode_link(link) == (out / "network-diagram.drawio").read_text(encoding="utf-8")
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "Opened in your browser" in md and "which browsers never send to the server" in md


def test_too_long_link_opens_nothing(tmp_path, launchers, monkeypatch):
    monkeypatch.setattr(diagram, "LINK_LIMIT", 100)
    f = tmp_path / "d.drawio"
    f.write_text("<mxfile>" + "x" * 500 + "</mxfile>", encoding="utf-8")
    opened = diagram.open_diagram(f)
    assert opened["how"] is None and "too big to pass in a link" in opened["why"]
    assert "File > Open from > Device" in opened["why"] and "install draw.io Desktop" in opened["why"]
    assert launchers["browser"] == [] and launchers["popen"] == []
    assert diagram.opened_lines(opened)[0].startswith("Not opened: ")


def test_no_open_flag_opens_nothing(repo, launchers, monkeypatch, capsys):
    launchers["desktop"] = "C:/fake/draw.io.exe"
    rep = run_here(monkeypatch, capsys, "run", "--repo", str(repo), "--no-export", "--no-commit")
    assert launchers["popen"] == [] and launchers["browser"] == []
    assert rep["opened"] == {"how": None, "why": diagram.NOT_ASKED}
    md = (repo / "diagrams" / "report.md").read_text(encoding="utf-8")
    assert "Opened in" not in md and "Not opened" not in md


# ---------- spreadsheet layouts ----------
def test_unknown_sheet_fails_and_writes_nothing(tmp_path):
    """The field bug: a sheet with columns the reader doesn't know exited 0 and drew header words
    as devices. Now it exits 2, says which columns are missing and the layout it takes, and writes
    nothing."""
    f = tmp_path / "my-cabling.csv"
    f.write_text("Notes,Remote Name,Uplink,Site,Box,Far Port\nx,sw-b,Gi1/0/1,hq,sw-a,Gi1/0/2\n", encoding="utf-8")
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), "run", "--repo", str(tmp_path / "none"),
                        "--links", str(f), "--out", str(out), "--no-export", "--no-commit"],
                       capture_output=True, text=True)
    assert r.returncode == 2 and r.stdout == ""
    assert not out.exists()
    err = json.loads(r.stderr.strip().splitlines()[-1])
    assert err["error"] == "bad_spreadsheet" and err["missing_columns"] == ["device A", "port A", "port B"]
    assert err["headers_found"] == ["Notes", "Remote Name", "Uplink", "Site", "Box", "Far Port"]
    assert "device,port,port,device" in r.stderr and "Headers found:" in r.stderr


def test_missing_sheet_is_a_clear_error(tmp_path):
    r = subprocess.run([sys.executable, str(SCRIPTS / "diagram.py"), "run", "--repo", str(tmp_path / "none"),
                        "--links", str(tmp_path / "nope.csv"), "--out", str(tmp_path / "out"), "--no-export"],
                       capture_output=True, text=True)
    assert r.returncode == 2 and "links spreadsheet not found" in r.stderr and not (tmp_path / "out").exists()


def test_field_sheet_draws_only_real_devices(tmp_path):
    f = tmp_path / "my-cabling.csv"
    f.write_text("Notes, Remote Hostname, Local Interface, Site, Local Device, Remote Port\n"
                 "uplink,hq-dist-sw-01,Et0/2,hq,hq-core-sw-01,Et0/1\n"
                 "ap,branch1-ap-01,Et0/3,branch1,branch1-sw-01,eth0\n", encoding="utf-8")
    rep = run("run", "--repo", str(tmp_path / "none"), "--links", str(f), "--out", str(tmp_path / "out"),
              "--no-export", "--no-commit")
    assert rep["devices"] == 4 and rep["spreadsheet_rows"] == 2
    assert rep["spreadsheets"][0]["columns"] == {"a": "Local Device", "a_intf": "Local Interface",
                                                 "b": "Remote Hostname", "b_intf": "Remote Port",
                                                 "description": "Notes", "site": "Site"}


# ---------- spanning tree (L2) and routing (L3) ----------
STP_DIST = """VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    4106
             Address     aabb.cc00.7700
             This bridge is the root
  Bridge ID  Priority    4106   (priority 4096 sys-id-ext 10)
             Address     aabb.cc00.7700

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Et1/0               Desg FWD 100       128.5    P2p
"""
STP_ACC = """VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    4106
             Address     aabb.cc00.7700
             Cost        100
             Port        2 (Ethernet0/1)
  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)
             Address     aabb.cc00.0100

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Et0/1               Altn BLK 100       128.2    P2p
"""


def _with_control_plane(repo):
    """The fixture plus saved STP, OSPF and BGP output, as network-snapshot names the files."""
    def put(site, dev, cmd, text):
        (repo / site / dev / snapshotfiles.slug(cmd)).write_text(text, encoding="utf-8")
    put("hq", "dist-sw-01", "show spanning-tree", STP_DIST)
    put("hq", "acc-sw-01", "show spanning-tree", STP_ACC)
    put("hq", "edge-rtr-01", "show ip ospf neighbor",
        "Neighbor ID     Pri   State           Dead Time   Address         Interface\n"
        "10.255.0.9        0   FULL/  -        -- 10.0.1.2        Tunnel0\n")
    put("hq", "edge-rtr-01", "show ip ospf interface brief",
        "Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n"
        "Tu0          1     0               10.0.1.1/30        1000  P2P   1/1\n")
    put("br1", "br1-rtr-01", "show ip ospf neighbor",
        "Neighbor ID     Pri   State           Dead Time   Address         Interface\n"
        "10.255.0.1        0   INIT/  -        -- 10.0.1.1        Tunnel0\n")
    put("hq", "edge-rtr-01", "show bgp all summary",
        "For address family: IPv4 Unicast\nBGP router identifier 10.255.0.1, local AS number 65010\n"
        "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
        "198.51.100.10   4        64500  (counters) -- 3\n")
    return repo


def test_l2_marks_root_bridge_and_blocked_port(repo, tmp_path):
    _with_control_plane(repo)
    rep = run("run", "--repo", str(repo), "--out", str(tmp_path / "o"), "--no-export", "--no-commit")
    l2 = ET.tostring(pages(tmp_path / "o" / "network-diagram.drawio")["VLANs (L2)"], encoding="unicode")
    assert "root: VLAN 10" in l2 and "BLK Et0/1 10" in l2     # root under dist-sw-01, the block under acc-sw-01
    assert ">ALT<" in l2 or 'value="ALT"' in l2               # the tag on the blocking end of the link
    assert "Altn" not in l2 and "VLAN 10 alternate BLK" in l2  # hover: role and state per VLAN
    assert rep["spanning_tree"]["roots"] == {"VLAN 10": "dist-sw-01"}
    assert rep["spanning_tree"]["blocked_ports"] == ["acc-sw-01 Et0/1: VLAN 10"]


def test_l3_puts_adjacencies_on_their_subnet_and_flags_one_not_up(repo, tmp_path):
    _with_control_plane(repo)
    rep = run("run", "--repo", str(repo), "--out", str(tmp_path / "o"), "--no-export", "--no-commit")
    pg = pages(tmp_path / "o" / "network-diagram.drawio")
    l3 = ET.tostring(pg["Subnets (L3)"], encoding="unicode")
    assert "OSPF area 0 (INIT)" in l3                          # one end is stuck in INIT: shown, in red
    assert "eBGP 65010-64500" in l3                            # edge-rtr-01 to fw-01's /30
    assert "Static routes are not drawn" in l3
    l1 = ET.tostring(pg["Physical (L1)"], encoding="unicode")
    assert "eBGP 65010-64500 on 198.51.100.8/30" in l1        # hover the edge-to-firewall link: BGP, not only the /30
    labels = {a["label"]: a["up"] for a in rep["routing"]["adjacencies"]}
    assert labels == {"OSPF area 0 (INIT)": False, "eBGP 65010-64500": True}
    svg = (tmp_path / "o" / "network-diagram-preview.svg").read_text(encoding="utf-8")
    assert "eBGP 65010-64500 on 198.51.100.8/30" in svg       # the preview's hover says the same
    md = (tmp_path / "o" / "report.md").read_text(encoding="utf-8")
    assert "## Routing (Subnets page)" in md and "(NOT UP)" in md and "## Spanning tree (VLANs page)" in md
    assert "· eBGP 65010-64500" in md                          # Mermaid has no hover: in the label


def test_switch_without_stp_output_is_a_gap_and_says_not_read(repo, tmp_path):
    rep = run("run", "--repo", str(repo), "--out", str(tmp_path / "o"), "--no-export", "--no-commit")
    assert {"device": "dist-sw-01", "gap": "no spanning-tree output saved",
            "fix": "root bridge and blocked ports are unknown on this switch; network-snapshot saves show "
                   "spanning-tree on Cisco IOS/IOS-XE"} in rep["coverage_gaps"]
    l2 = ET.tostring(pages(tmp_path / "o" / "network-diagram.drawio")["VLANs (L2)"], encoding="unicode")
    assert "STP: not read" in l2 and rep["spanning_tree"]["not_read"] == ["acc-sw-01", "dist-sw-01"]


def test_snapshot_saves_every_control_plane_command_the_diagram_reads():
    """STP and routing: every command lib/topology reads is in the Cisco IOS profile, and the
    FortiOS routing commands are in the FortiGate profile (same file names both sides)."""
    for platform, keys in (("cisco_ios.yaml", ("stp", "ospf", "ospf_areas", "bgp", "eigrp")),
                           ("fortinet.yaml", ("ospf", "ospf_areas", "bgp"))):
        profile = yaml.safe_load((SNAPSHOT_PLATFORMS / platform).read_text(encoding="utf-8"))
        saved = {snapshotfiles.slug(c["cmd"]) for c in profile["commands"]}
        for key in keys:
            cmds = topology.CMD[key] if isinstance(topology.CMD[key], tuple) else (topology.CMD[key],)
            assert any(snapshotfiles.slug(c) in saved for c in cmds), f"{platform} no longer saves {key}"
