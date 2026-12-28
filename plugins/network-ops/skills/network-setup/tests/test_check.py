"""network-setup's check: what is ready, what is missing, and nothing changed or leaked by asking.
Runs the real script and reads its JSON report; the OS credential store is a dict.
Run: python -m pytest (repo root)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import check  # noqa: E402
import credentials  # noqa: E402
import snapshotrepo  # noqa: E402

SECRET = "s3cr3t-Pa55"
INVENTORY = """# my devices
defaults: {username: svc-netops-ro}
devices:
  - {name: core-01, host: 10.0.0.1, site: hq, device_type: cisco_ios}
"""


@pytest.fixture
def store(monkeypatch):
    saved = {}
    monkeypatch.setattr(credentials.keyring, "get_password", lambda s, u: saved.get((s, u)))
    for k in list(os.environ):
        if k.startswith("NETOPS_SECRET_") or k == "NVD_API_KEY":
            monkeypatch.delenv(k)
    return saved


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "snapshots"
    snapshotrepo.set_repo(folder)
    return folder


def run(capsys, *argv):
    check.main(list(argv))
    text = capsys.readouterr().out
    assert SECRET not in text
    rep = json.loads(text)
    return rep, {i["id"]: i for i in rep["items"]}


def logged_in(repo, *names, status="ok", host="10.0.0.1"):
    """What access.py leaves behind (tests/test_access.py checks the two together)."""
    folder = repo / ".snapshot" / "setup"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "access.json").write_text(json.dumps({"devices": {n: {
        "host": host, "credential": "svc-netops-ro", "username": "svc-netops-ro", "status": status,
        "reason": None if status == "ok" else "why"} for n in names}}), encoding="utf-8")


def files(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def test_a_new_computer_is_told_about_the_packages_before_any_is_installed():
    # -S leaves out site-packages: only the standard library is there
    out = subprocess.run([sys.executable, "-S", str(SCRIPTS / "check.py")], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    rep = json.loads(out.stdout)
    items = {i["id"]: i for i in rep["items"]}
    assert (rep["ready"], rep["next"]) == (False, "packages")
    for package in ("netmiko", "keyring", "pyyaml"):
        assert package in items["packages"]["detail"]
    assert sys.executable in items["packages"]["fix"] and "pip install" in items["packages"]["fix"]
    assert [items[i]["status"] for i in ("snapshot_repo", "inventory", "password", "login")] == ["waiting"] * 4


def test_with_the_packages_in_place_the_snapshot_repo_is_next(store, capsys):
    rep, items = run(capsys)
    assert rep["next"] == "snapshot_repo"
    assert "--set-repo PATH" in items["snapshot_repo"]["fix"]
    assert items["inventory"]["status"] == "waiting"


def test_a_missing_git_is_reported(store, monkeypatch, capsys):
    monkeypatch.setattr(check.shutil, "which", lambda name: None)
    rep, items = run(capsys)
    assert items["git"]["status"] == "missing" and rep["next"] == "git"


def test_an_empty_repo_needs_an_inventory(store, repo, capsys):
    rep, items = run(capsys)
    assert items["snapshot_repo"]["status"] == "ready" and str(repo) in items["snapshot_repo"]["detail"]
    assert rep["next"] == "inventory"


def test_a_password_can_be_checked_before_the_inventory_exists(store, repo, capsys):
    _, items = run(capsys, "--credential", "svc-netops-ro")
    assert items["password"]["status"] == "missing"
    assert "--set-credential svc-netops-ro" in items["password"]["fix"]
    store[("netops-skills", "svc-netops-ro")] = SECRET
    rep, items = run(capsys, "--credential", "svc-netops-ro")
    assert items["password"]["status"] == "ready"
    assert "OS credential store" in items["password"]["detail"]
    assert rep["ready"] is False  # there is still no inventory


def test_everything_in_place_is_ready_and_checking_again_changes_nothing(store, repo, capsys, isolated_settings):
    (repo / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    store[("netops-skills", "svc-netops-ro")] = SECRET
    logged_in(repo, "core-01")
    before = files(repo), files(isolated_settings)
    first, items = run(capsys)
    second, _ = run(capsys)
    assert first["ready"] is True and first["next"] is None
    assert first == second
    assert (files(repo), files(isolated_settings)) == before
    assert all(i["status"] == "ready" for i in items.values() if i["required"])


def test_a_password_from_an_environment_variable_counts(store, repo, monkeypatch, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    monkeypatch.setenv("NETOPS_SECRET_SVC_NETOPS_RO", SECRET)
    logged_in(repo, "core-01")
    rep, items = run(capsys)
    assert rep["ready"] is True
    assert "NETOPS_SECRET_SVC_NETOPS_RO" in items["password"]["detail"]


def test_one_missing_password_of_two_does_not_block(store, repo, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY + "  - {name: fw-01, host: 10.0.0.2, site: hq, "
                                         "device_type: fortinet, credential: fw-ro}\n", encoding="utf-8")
    store[("netops-skills", "svc-netops-ro")] = SECRET
    logged_in(repo, "core-01")
    rep, items = run(capsys)
    assert rep["ready"] is True
    assert items["password"]["not_found"] == ["fw-ro"]


def test_an_inventory_that_cannot_be_read_is_reported_and_left_alone(store, repo, capsys):
    broken = "devices: [oops\n"
    (repo / "inventory.yaml").write_text(broken, encoding="utf-8")
    rep, items = run(capsys)
    assert rep["next"] == "inventory" and "can't be read" in items["inventory"]["detail"]
    assert (repo / "inventory.yaml").read_text(encoding="utf-8") == broken


def test_the_repo_of_an_older_version_is_recognized(store, capsys):
    legacy = Path(os.environ["HOME"]) / "network-snapshots"
    legacy.mkdir()
    (legacy / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    _, items = run(capsys)
    assert items["snapshot_repo"]["status"] == "ready" and items["inventory"]["status"] == "ready"


def test_a_saved_repo_whose_folder_is_gone_is_missing(store, repo, capsys):
    repo.rmdir()
    rep, _ = run(capsys)
    assert rep["next"] == "snapshot_repo"
    assert not repo.exists()


def test_optional_extras_fit_the_inventory_and_never_block(store, repo, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY.replace("cisco_ios", "arista_eos"), encoding="utf-8")
    store[("netops-skills", "svc-netops-ro")] = SECRET
    logged_in(repo, "core-01")
    rep, items = run(capsys)
    optional = {i for i, v in items.items() if not v["required"]}
    assert rep["ready"] is True and optional == {"openpyxl", "nvd_key"}
    (repo / "inventory.yaml").write_text(INVENTORY + "  - {name: fw-01, host: 10.0.0.2, site: hq, "
                                         "device_type: fortinet}\n", encoding="utf-8")
    _, items = run(capsys)
    optional = {i for i, v in items.items() if not v["required"]}
    assert optional == {"openpyxl", "cisco_psirt_key", "nvd_key", "fortigate_api_user"}
    assert all(items[i]["for"].startswith("vulnerability scan") for i in optional)


CHECK_POINT = "  - {name: cp-01, host: 10.0.0.3, site: hq, device_type: checkpoint_gaia}\n"
SERVER = "checkpoint_mgmt:\n  - {name: cp-mgmt, host: 10.0.0.4, username: api-ro}\n"


def test_a_check_point_asks_for_its_management_server(store, repo, capsys):
    store[("netops-skills", "svc-netops-ro")] = SECRET
    logged_in(repo, "core-01")
    (repo / "inventory.yaml").write_text(INVENTORY + CHECK_POINT, encoding="utf-8")
    rep, items = run(capsys)
    found = items["checkpoint_mgmt"]
    assert rep["ready"] is True and (found["status"], found["required"]) == ("missing", False)
    assert "not on the gateway" in found["for"]
    (repo / "inventory.yaml").write_text(INVENTORY + CHECK_POINT + SERVER, encoding="utf-8")
    rep, items = run(capsys)
    assert items["checkpoint_mgmt"]["status"] == "ready" and rep["ready"] is True
    assert items["password"]["not_found"] == ["api-ro"]          # the snapshot will need it


def test_the_management_servers_password_alone_lets_no_device_in(store, repo, capsys):
    store[("netops-skills", "api-ro")] = SECRET
    (repo / "inventory.yaml").write_text(INVENTORY + CHECK_POINT + SERVER, encoding="utf-8")
    rep, items = run(capsys)
    assert items["password"]["status"] == "missing" and "svc-netops-ro" in items["password"]["fix"] and rep["next"] == "password"


def test_a_login_is_needed_and_comes_after_the_password(store, repo, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    rep, items = run(capsys)
    assert rep["next"] == "password" and items["login"]["status"] == "waiting"
    store[("netops-skills", "svc-netops-ro")] = SECRET
    rep, items = run(capsys, "--repo", str(repo))
    assert (rep["ready"], rep["next"]) == (False, "login")
    assert "no login tried yet" in items["login"]["detail"]
    assert "access.py" in items["login"]["fix"] and str(repo) in items["login"]["fix"]


def test_one_working_login_is_enough_and_the_others_are_listed(store, repo, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY + "  - {name: sw-02, host: 10.0.0.1, site: hq, "
                                         "device_type: cisco_ios}\n", encoding="utf-8")
    store[("netops-skills", "svc-netops-ro")] = SECRET
    logged_in(repo, "core-01", "sw-02", status="timed_out")
    rep, items = run(capsys)
    assert rep["next"] == "login" and items["login"]["detail"].startswith("0 of 2")
    assert [f["device"] for f in items["login"]["failed"]] == ["core-01", "sw-02"]
    saved = repo / ".snapshot" / "setup" / "access.json"
    data = json.loads(saved.read_text(encoding="utf-8"))
    data["devices"]["core-01"]["status"] = "ok"
    saved.write_text(json.dumps(data), encoding="utf-8")
    rep, items = run(capsys)
    assert rep["ready"] is True and "sw-02: timed out" in items["login"]["detail"]


def test_a_login_to_an_old_address_or_a_removed_device_does_not_count(store, repo, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    store[("netops-skills", "svc-netops-ro")] = SECRET
    logged_in(repo, "core-01", host="10.0.0.99")
    assert run(capsys)[0]["next"] == "login"
    logged_in(repo, "gone-01")
    assert run(capsys)[0]["next"] == "login"


def test_an_inventory_with_only_an_fmc_becomes_ready(store, repo, capsys):
    (repo / "inventory.yaml").write_text("fmc:\n  - {name: fmc-01, host: 10.0.0.9, username: api-ro, site: hq}\n",
                                         encoding="utf-8")
    rep, items = run(capsys)
    assert rep["next"] == "password" and "'api-ro' not found" in items["password"]["detail"]
    store[("netops-skills", "api-ro")] = SECRET
    rep, items = run(capsys)
    assert rep["ready"] is True and "FMC" in items["inventory"]["detail"] and "API" in items["login"]["detail"]


def test_an_optional_key_says_where_to_get_it(store, repo, capsys):
    (repo / "inventory.yaml").write_text(INVENTORY, encoding="utf-8")
    _, items = run(capsys)
    assert "https://apiconsole.cisco.com" in items["cisco_psirt_key"]["detail"]
    assert "https://nvd.nist.gov/developers/request-an-api-key" in items["nvd_key"]["detail"]
