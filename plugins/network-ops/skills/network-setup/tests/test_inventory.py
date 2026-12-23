"""network-setup's inventory writer: what it would add is shown first, saved only with --write, and
nothing that was already in the file changes. Runs the real script and reads its JSON and the file.
Run: python -m pytest (repo root)."""
import io
import json
import sys
import types
from pathlib import Path

import pytest
import yaml

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS.parents[1] / "network-snapshot" / "scripts"))
import inventory  # noqa: E402
import snapshot  # noqa: E402
import snapshotrepo  # noqa: E402

RO = "svc-netops-ro"
PASTED = "core-01 10.0.0.1 cisco ios\nfw-01 10.0.0.2 fortigate\n"
NEW = "sw-09 10.0.0.9 nexus"
NEW_LINE = "- {name: sw-09, host: 10.0.0.9, site: hq, device_type: cisco_nxos}"


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "snapshots"
    snapshotrepo.set_repo(folder)
    return folder


@pytest.fixture
def add(repo, monkeypatch, capsys):
    """Run `inventory.py add` on a list given on stdin; the report."""
    def call(text, *extra, site="hq", username=RO, source="-"):
        raw = text if isinstance(text, bytes) else text.encode("utf-8")
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(raw)))
        inventory.main(["add", "--from", source, "--site", site, "--username", username, *extra])
        return json.loads(capsys.readouterr().out)
    return call


def refused(add, capsys, *args, **kw):
    with pytest.raises(SystemExit) as e:
        add(*args, **kw)
    out = capsys.readouterr()
    assert e.value.code == 3 and out.out == ""
    return json.loads(out.err)


def put(repo, text):
    (repo / "inventory.yaml").write_bytes(text.encode("utf-8"))


def got(repo):
    return (repo / "inventory.yaml").read_bytes().decode("utf-8")


def names(items):
    return [i["name"] for i in items]


# ---------- show, then save ----------
def test_a_pasted_list_is_shown_and_saved_only_with_write(repo, add):
    shown = add(PASTED)
    assert shown["kind"] == "inventory-plan" and shown["written"] is False
    assert shown["add"] == [
        {"name": "core-01", "host": "10.0.0.1", "site": "hq", "device_type": "cisco_ios"},
        {"name": "fw-01", "host": "10.0.0.2", "site": "hq", "device_type": "fortinet"}]
    assert list(repo.iterdir()) == []
    assert add(PASTED) == shown
    saved = add(PASTED, "--write")
    assert saved == {**shown, "written": True}
    assert got(repo) == "\n".join(shown["preview"]) + "\n"
    assert yaml.safe_load(got(repo)) == {"defaults": {"username": RO}, "devices": shown["add"]}
    assert [p.name for p in repo.iterdir()] == ["inventory.yaml"]


def test_running_it_again_changes_nothing(repo, add):
    add(PASTED, "--write")
    before = got(repo)
    again = add(PASTED, "--write")
    assert again["add"] == [] and again["preview"] == [] and again["written"] is False
    assert names(again["already"]) == ["core-01", "fw-01"]
    assert got(repo) == before


def test_the_result_is_an_inventory_network_snapshot_reads(repo, add, monkeypatch, capsys):
    add(PASTED + "sw-02 sw-02.example.net aruba cx\n", "--write")
    asked = []

    def connect(**kw):
        asked.append((kw["host"], kw["username"], kw["device_type"]))
        raise OSError("no route in a test")
    monkeypatch.setitem(sys.modules, "netmiko", types.SimpleNamespace(ConnectHandler=connect))
    monkeypatch.setattr(snapshot.devicelogin.fortigate_guard, "connection_class", lambda: connect)
    monkeypatch.setenv("NETOPS_SECRET_SVC_NETOPS_RO", "pw")
    monkeypatch.setattr(sys, "argv", ["snapshot.py", "--repo", str(repo)])
    try:
        snapshot.main()
    except SystemExit:
        pass
    assert sorted(asked) == [("10.0.0.1", RO, "cisco_ios"), ("10.0.0.2", RO, "fortinet"),
                             ("sw-02.example.net", RO, "aruba_aoscx")]


# ---------- reading the list ----------
SAME = [("core-01", "10.0.0.1", "hq", "cisco_ios"), ("sw-02", "10.0.0.2", "lab", "cisco_nxos")]


@pytest.mark.parametrize("text", [
    "Hostname,Management IP,Device_Type,Location\ncore-01,10.0.0.1,cisco_ios,hq\nsw-02,10.0.0.2,Nexus 9000,lab\n",
    "SITE,Vendor,OS,Address,NAME\n,Cisco,IOS XE,10.0.0.1,core-01\nlab,Cisco,NX-OS,10.0.0.2,sw-02\n",
    "Host,IP Address,Type,Site\r\ncore-01,10.0.0.1,ios,\r\nsw-02,10.0.0.2,nxos,lab\r\n",
    "# mine\n\ncore-01, 10.0.0.1, cisco ios\n\nsw-02, 10.0.0.2, nexus, lab\n",
    "10.0.0.1\tcore-01\tcisco ios\n10.0.0.2\tsw-02\tnexus\tlab",
    "\ufeffname;ip;platform;site\r\ncore-01;10.0.0.1;ios;hq\r\nsw-02;10.0.0.2;nxos;lab\r\n",
    '"core-01","10.0.0.1","ios"\n"sw-02","10.0.0.2","nxos","lab"\n',
])
def test_every_way_to_write_the_list_gives_the_same_devices(add, text):
    rep = add(text)
    assert [(d["name"], d["host"], d["site"], d["device_type"]) for d in rep["add"]] == SAME
    assert rep["problems"] == rep["ask_platform"] == rep["clashes"] == []


def test_whitespace_lines_may_have_a_header_and_the_address_first(add):
    rep = add("Name  IP-Address  Platform\n10.0.0.1  core-01  Cisco IOS XE 17.9\n  sw-02 10.0.0.2 nexus\n")
    assert [(d["name"], d["host"], d["device_type"]) for d in rep["add"]] == [
        ("core-01", "10.0.0.1", "cisco_ios"), ("sw-02", "10.0.0.2", "cisco_nxos")]
    assert rep["problems"] == []


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig", "cp1252"])
def test_a_file_saved_by_windows_programs_is_read(tmp_path, add, encoding):
    path = tmp_path / "devices.csv"
    path.write_bytes("name,ip,platform,note\r\ncore-01,10.0.0.1,ios,café\r\n".encode(encoding))
    assert names(add("", source=str(path))["add"]) == ["core-01"]


def test_a_line_that_cannot_be_used_is_listed_and_the_rest_goes_on(add):
    rep = add('core-01\ncore-02 10.0.0.256 ios\na,10.0.0.3,ios,hq,x\n"b,10.0.0.4,ios\ncore-05 10.0.0.5 ios\n')
    assert [p["line"] for p in rep["problems"]] == [1, 2, 3, 4]
    assert all(p["why"] and p["text"] for p in rep["problems"])
    assert names(rep["add"]) == ["core-05"]


def test_a_password_column_never_reaches_the_report(repo, add):
    rep = add('name,ip,platform,password\na,10.0.0.1,ios,S3cret!\nb,nope!,ios,S3cret!\nc,10.0.0.3,cisco,S3cret!\n'
              'd,10.0.0.4,ios,"S3cret!\n', "--write")
    assert names(rep["add"]) == ["a"] and len(rep["problems"]) == 2
    assert "S3cret!" not in json.dumps(rep) and "S3cret!" not in got(repo)


def test_a_header_without_an_address_and_a_missing_file_say_so(add, capsys, tmp_path):
    assert "address" in refused(add, capsys, "Hostname,Platform\ncore-01,ios\n")["message"]
    assert refused(add, capsys, "", source=str(tmp_path / "none.csv"))["error"] == "bad_list"


# ---------- what is asked, not guessed ----------
def test_an_unknown_platform_is_asked_about(repo, add):
    rep = add("a 10.0.0.1 cisco\nb 10.0.0.2\nc 10.0.0.3 ios xr\nd 10.0.0.4 ios\n", "--write")
    assert [(d["name"], d["host"], d["platform"]) for d in rep["ask_platform"]] == [
        ("a", "10.0.0.1", "cisco"), ("b", "10.0.0.2", ""), ("c", "10.0.0.3", "ios xr")]
    assert names(yaml.safe_load(got(repo))["devices"]) == ["d"]
    assert "cisco_ios" in rep["platforms"]


@pytest.mark.parametrize("vendor, os_name", [("Cisco", "EOS"), ("Extreme", "EOS"), ("Fortinet", "FortiSwitch"),
                                             ("Cisco", "")])
def test_a_vendor_and_an_os_that_do_not_fit_are_asked_about(add, vendor, os_name):
    rep = add(f"name,ip,vendor,os\na,10.0.0.1,{vendor},{os_name}\n")
    assert names(rep["ask_platform"]) == ["a"] and rep["add"] == []


def test_clashes_with_the_inventory_are_shown_never_merged(repo, add):
    put(repo, "defaults: {username: svc-netops-ro}\ndevices:\n"
              "  - {name: core-01, host: 10.0.0.1, site: hq, device_type: cisco_ios}\n"
              "fmc:\n  - {name: hq-fmc, host: 10.0.0.50}\n")
    before = got(repo)
    rep = add("CORE-01 10.0.0.7 ios\nother 10.0.0.1 ios\nhq-fmc 10.0.0.8 ios\nCore-01 10.0.0.1 ios\n", "--write")
    assert [(c["name"], c["with"][0]["name"], c["with"][0]["same"]) for c in rep["clashes"]] == [
        ("CORE-01", "core-01", ["name"]), ("other", "core-01", ["address"]), ("hq-fmc", "hq-fmc", ["name"])]
    assert names(rep["already"]) == ["Core-01"]
    assert rep["add"] == [] and got(repo) == before


def test_clashes_within_the_list_add_neither(add):
    rep = add("a 10.0.0.1 ios\nA 10.0.0.2 ios\nb 2001:db8::1 ios\nc 2001:DB8:0::1 ios\n"
              "d 10.0.0.4 ios\nd 10.0.0.4 nexus\ne 10.0.0.5 ios\ne 10.0.0.5\n")
    assert names(rep["clashes"]) == ["a", "A", "b", "c", "d", "d"]
    assert all(w["where"] == "list" for c in rep["clashes"] for w in c["with"])
    assert names(rep["add"]) == ["e"]
    assert [(d["name"], d["where"]) for d in rep["already"]] == [("e", "list")]


# ---------- hostile text ----------
HOSTILE_NAMES = ["../../etc", "..", "a/b", "a\\b", "x}", "x, role: core", "{a: b}", "&x", "*x", "!!python/object:os.system",
                 "a\nb", "a\n", "a: b", "a#b", "-", "con", "NUL.txt", "com1", "a.", "é", "a" * 64, "a\u2028b", "a\x00"]
HOSTILE_HOSTS = ["10.0.0.1}", "10.0.0.1\n- {name: evil}", "10.0.0.1/24", "a b", "-oProxyCommand=x", "h;reboot", "h#x",
                 "fe80::1%}, role: core", "10.0.0", "http://h", "h..x", "../h", "10.0.0.1:22", "a" * 64]


def test_hostile_names_and_addresses_never_reach_the_file(repo):
    devices = [{"name": n, "host": f"10.0.1.{i}", "platform": "ios"} for i, n in enumerate(HOSTILE_NAMES)]
    devices += [{"name": f"d{i}", "host": h, "platform": "ios"} for i, h in enumerate(HOSTILE_HOSTS)]
    devices += [{"name": "s", "host": "10.0.0.2", "platform": "ios", "site": "../x"},
                {"name": "ok", "host": "10.0.0.3", "platform": "ios", "site": None}]
    rep = inventory.write(inventory.plan(repo, devices, "hq", RO, None))
    # a trailing newline or NUL-free name that is clean once trimmed is the plain name
    accepted = [e["name"] for e in rep["add"]]
    assert accepted == ["a", "ok"]
    assert len(rep["problems"]) == len(devices) - 2
    assert yaml.safe_load(got(repo))["devices"] == rep["add"]


def test_hostile_lines_in_a_pasted_list_are_problems(repo, add):
    rep = add("x},evil:{ 10.0.0.1 ios\n../../x 10.0.0.2 ios\nok 10.0.0.3 ios\ny 10.0.0.4}\u2028- ios\n", "--write")
    assert names(rep["add"]) == ["ok"] and len(rep["problems"]) == 3
    assert names(yaml.safe_load(got(repo))["devices"]) == ["ok"]


def test_names_yaml_would_read_as_something_else_stay_text(repo, add):
    words = ["on", "null", "123", "1e5", "0x10", "2026-01-01", "yes", "1_000"]
    add("".join(f"{w} 10.0.0.{i} ios\n" for i, w in enumerate(words, 1)), "--write", site="2026", username="no: #x")
    inv = yaml.safe_load(got(repo))
    assert names(inv["devices"]) == words and {d["site"] for d in inv["devices"]} == {"2026"}
    assert inv["defaults"] == {"username": "no: #x"}
    assert len(add("".join(f"{w} 10.0.0.{i} ios\n" for i, w in enumerate(words, 1)))["already"]) == len(words)


@pytest.mark.parametrize("kw", [{"site": "../x"}, {"site": "con"}, {"username": ""}, {"username": "a\nb"}])
def test_a_bad_site_or_username_is_refused(repo, add, capsys, kw):
    assert refused(add, capsys, PASTED, "--write", **kw)["error"] == "bad_value"
    assert list(repo.iterdir()) == []


# ---------- what is already in the file ----------
D = "defaults: {username: svc-netops-ro}   # the account\n"
# (the file, up to where the new device goes; the rest of it; the new device's line)
LAYOUTS = {
    "one-line entries": (D + "devices:\n  - {name: a,  host: 10.0.0.1, role: core}   # keep\n", "", "  " + NEW_LINE),
    "comments and keys after": (
        "# top\n\n" + D + "devices:   # mine\n  # core\n  - {name: a, host: 10.0.0.1}\n",
        "\n  # - {name: old, host: 10.0.0.5}\n# below\ncredentials:\n  command: bw get password {name}\n", "  " + NEW_LINE),
    "block entries": (D + "devices:\n  - name: a\n    host: 10.0.0.1   # keep\n    tags: [x, y]\n    # role: core\n",
                      "\nfmc: []\n", "  " + NEW_LINE),
    "a last key with no value": (D + "devices:\n  - name: a\n    host: 10.0.0.1\n    credential:\n", "x: 1\n", "  " + NEW_LINE),
    "not indented": (D + "devices:\n- name: a\n  host: 10.0.0.1\n- {name: b, host: 10.0.0.2}\n", "x: 1\n", NEW_LINE),
    "deeply indented": (D + "devices:\n      - {name: a, host: 10.0.0.1}\n", "", "      " + NEW_LINE),
    "an entry over two lines": (D + "devices:\n  - {name: a,\n     host: 10.0.0.1}  # keep\n", "x: 1\n", "  " + NEW_LINE),
    "a block of text": (D + "devices:\n  - name: a\n    host: 10.0.0.1\n    note: |\n      one\n      # two\n", "x: 1\n",
                        "  " + NEW_LINE),
    "anchors": ("defaults: &d {username: svc-netops-ro, port: &p 22}\ndevices:\n  - &a {name: a, host: 10.0.0.1}\n"
                "  - name: b\n    host: 10.0.0.2\n    port: *p\n", "x: *a\n", "  " + NEW_LINE),
    "devices with nothing under it": (D + "devices:   # none yet\n", "x: 1\n", "  " + NEW_LINE),
    "no devices key": (D + "x: 1\n# end\n", "", "devices:\n  " + NEW_LINE),
    "a byte order mark": ("\ufeff" + D + "devices:\n  - {name: a, host: 10.0.0.1}\n", "", "  " + NEW_LINE),
}


@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("layout", LAYOUTS)
def test_existing_content_is_untouched(repo, add, layout, eol):
    before, after, line = (t.replace("\n", eol) for t in LAYOUTS[layout])
    put(repo, before + after)
    old = yaml.safe_load(before + after)
    shown = add(NEW)
    assert got(repo) == before + after
    assert add(NEW, "--write")["written"] is True
    assert got(repo) == before + line + eol + after
    assert shown["preview"] == line.split(eol)
    assert yaml.safe_load(got(repo)) == {**old, "devices": (old.get("devices") or []) + shown["add"]}


@pytest.mark.parametrize("layout", ["one-line entries", "block entries", "devices with nothing under it", "no devices key"])
def test_a_file_with_no_final_newline(repo, add, layout):
    before, _, line = LAYOUTS[layout]
    put(repo, before[:-1])
    add(NEW, "--write")
    assert got(repo) == before + line + "\n"


@pytest.mark.parametrize("empty", ["[]", "null", "~"])
@pytest.mark.parametrize("tail", ["", "\n", "   # none yet\nx: 1\n"])
def test_an_empty_list_gives_way_to_the_new_one(repo, add, empty, tail):
    put(repo, D + f"devices: {empty}{tail}")
    add(NEW, "--write")
    comment, _, rest = tail.partition("\n")
    assert got(repo) == D + f"devices:{comment}\n  {NEW_LINE}\n{rest}"


@pytest.mark.parametrize("before, after", [
    ("devices: [{name: a, host: 10.0.0.1}", "]  # keep\n"),
    ("devices: [\n  {name: a, host: 10.0.0.1}", ",  # keep\n]\nx: 1\n"),
])
def test_a_list_in_brackets(repo, add, before, after):
    trailing = after.startswith(",")
    put(repo, D + before + after)
    add(NEW, "--write")
    new = NEW_LINE[2:]
    assert got(repo) == D + before + (", " + new + after[1:] if trailing else ", " + new + after)
    assert names(yaml.safe_load(got(repo))["devices"]) == ["a", "sw-09"]


def test_an_empty_file_and_one_with_only_comments(repo, add):
    for text in ("", "# later\n"):
        put(repo, text)
        add(NEW, "--write")
        assert got(repo) == text + "devices:\n  " + NEW_LINE[:-1] + f", username: {RO}}}\n"


@pytest.mark.parametrize("broken", ["devices: [oops\n", "- a\n- b\n", "devices: {a: 1}\n", "devices:\n  - core-01\n",
                                    "a: 1\n---\nb: 2\n", "when: 2026-13-45\n", "defaults: x\n"])
def test_an_inventory_that_cannot_be_read_is_reported_and_left_alone(repo, add, capsys, broken):
    put(repo, broken)
    err = refused(add, capsys, NEW, "--write")
    assert err["error"] == "bad_inventory" and "inventory.yaml" in err["message"]
    assert got(repo) == broken


@pytest.mark.parametrize("text", ["{defaults: {username: x}}\n", "x: &d [{name: a, host: 10.0.0.1}]\ndevices: *d\n",
                                  "devices:\n  - {name: a, host: 10.0.0.1}\n...\n# end\n" + "", "a: 1\n...\n"])
def test_a_layout_it_cannot_add_to_is_never_half_edited(repo, add, capsys, text):
    put(repo, text)
    try:
        rep = add(NEW, "--write")
    except SystemExit:
        assert json.loads(capsys.readouterr().err)["error"] == "cannot_edit"
        assert got(repo) == text
    else:
        assert yaml.safe_load(got(repo))["devices"][-1] == rep["add"][0]


# ---------- the account ----------
@pytest.mark.parametrize("defaults, extra, account", [
    ("{username: svc-netops-ro}", [], {}),
    ("{username: other}", [], {"username": RO}),
    ("{device_type: cisco_ios}", [], {"username": RO}),
    ("{username: svc-netops-ro}", ["--credential", "hq-ro"], {"credential": "hq-ro"}),
    ("{username: svc-netops-ro, credential: hq-ro}", ["--credential", "hq-ro"], {}),
    # another account must not be sent the default account's password
    ("{username: other, credential: other-pw}", [], {"username": RO, "credential": RO}),
])
def test_the_account_is_on_the_entry_only_when_the_defaults_differ(repo, add, defaults, extra, account):
    put(repo, f"defaults: {defaults}\n")
    entry, = add("a 10.0.0.1 ios", *extra)["add"]
    assert entry == {"name": "a", "host": "10.0.0.1", "site": "hq", "device_type": "cisco_ios", **account}


# ---------- saving ----------
def test_a_plan_is_refused_once_the_file_changed(repo):
    put(repo, D)
    plan = inventory.plan(repo, [{"name": "a", "host": "10.0.0.1", "platform": "cisco_ios", "site": "hq"}], "hq", RO, None)
    put(repo, D + "devices:\n  - {name: b, host: 10.0.0.1}\n")
    before = got(repo)
    with pytest.raises(inventory.InventoryError) as e:
        inventory.write(plan)
    assert e.value.code == "inventory_changed" and got(repo) == before


def test_a_failed_save_leaves_the_old_file(repo, add, capsys, monkeypatch):
    put(repo, D)

    def fail(*a):
        raise PermissionError(13, "in use by another program")
    monkeypatch.setattr(inventory.os, "replace", fail)
    assert refused(add, capsys, NEW, "--write")["error"] == "write_failed"
    assert got(repo) == D and [p.name for p in repo.iterdir()] == ["inventory.yaml"]


def test_a_repo_folder_that_is_not_there_is_not_created(tmp_path, add, capsys):
    err = refused(add, capsys, NEW, "--write", "--repo", str(tmp_path / "typo"))
    assert err["error"] == "no_snapshot_repo" and not (tmp_path / "typo").exists()
