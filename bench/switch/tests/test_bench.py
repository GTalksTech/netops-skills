"""The Switch Bench command, run the way a person runs it: bench.main(["up"]) and friends.

Only the edges are faked: wsl.exe, free memory, the SSH wait and the OS credential store. Expected
values come from the ticket (own address, port 22, read-only login, nothing left behind)."""
import importlib.util
import ipaddress
import re
from pathlib import Path

import keyring
import keyring.backend
import pytest
import yaml

SWITCH = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("switch_bench", SWITCH / "bench.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class MemoryKeyring(keyring.backend.KeyringBackend):
    priority = 1

    def __init__(self):
        self.saved = {}

    def get_password(self, service, name):
        return self.saved.get((service, name))

    def set_password(self, service, name, secret):
        self.saved[(service, name)] = secret

    def delete_password(self, service, name):
        if (service, name) not in self.saved:
            raise keyring.errors.PasswordDeleteError(name)
        del self.saved[(service, name)]


class FakeWsl:
    """Stands in for wsl.exe: remembers every call, holds the files written into the distro."""

    def __init__(self):
        self.distros = ["Ubuntu", "netops-bench"]
        self.awake = {"Ubuntu"}
        self.images = "ceos:4.36.4M\n"
        self.nodes_up = 0
        self.fail_deploy = False
        self.fail_destroy = False
        self.docker_broken = False
        self.calls = []
        self.files = {}

    def __call__(self, args, stdin="", check=True):
        self.calls.append((list(args), stdin))
        line = " ".join(args)
        if args[:2] == ["--list", "--running"]:
            return "\n".join(sorted(self.awake))
        if args[0] == "--list":
            return "\n".join(self.distros)
        if args[0] == "--terminate":
            self.awake.discard(args[1])
            return ""
        assert args[:2] == ["-d", "netops-bench"], f"touched something that is not the bench: {args}"
        self.awake.add("netops-bench")
        if self.docker_broken and "docker" in line and check:
            raise bench.BenchError("docker is not answering")
        if "docker images" in line:
            return self.images
        if "openssl passwd" in line:
            return "$6$salt$" + "h" * 8 + str(len(self.calls)) + "\n"
        if "containerlab deploy" in line:
            if self.fail_deploy:
                raise bench.BenchError("deploy failed")
            self.nodes_up = 2
        if "containerlab destroy" in line and not self.fail_destroy:
            self.nodes_up = 0
        if "docker ps" in line and "containerlab destroy" not in line:
            return "id\n" * self.nodes_up
        if "ip -4 -o addr" in line:
            return "2: eth0    inet 172.26.119.150/20 brd 172.26.127.255 scope global eth0\\ valid_lft forever\n"
        if "cat >" in line:
            self.files[re.search(r"cat > (\S+)", line).group(1)] = stdin
        return ""

    def sent(self, text):
        return [c for c in self.calls if text in " ".join(c[0])]


@pytest.fixture
def lab(monkeypatch, tmp_path):
    fake = FakeWsl()
    ring, before = MemoryKeyring(), keyring.get_keyring()
    keyring.set_keyring(ring)
    fake.ring = ring
    fake.home = tmp_path / "bench-home"
    monkeypatch.setenv("NETOPS_BENCH_HOME", str(fake.home))
    monkeypatch.setattr(bench, "run_wsl", fake)
    monkeypatch.setattr(bench, "keep_awake", lambda: fake.awake.add("netops-bench"))
    monkeypatch.setattr(bench, "free_mb", lambda: 9000)
    monkeypatch.setattr(bench, "CACHE_WAIT", 0)
    monkeypatch.setattr(bench, "wait_for_ssh", lambda hosts: None)
    yield fake
    keyring.set_keyring(before)


def test_files_in_the_repo_hold_no_account_or_password():
    files = [SWITCH / "arista.clab.yml", *sorted((SWITCH / "configs").iterdir())]
    assert len(files) == 3
    for f in files:
        assert not re.search(r"^\s*(username|enable (secret|password)|snmp-server community)\b|\$6\$",
                             f.read_text(encoding="utf-8"), re.M | re.I), f.name


def test_up_gives_each_switch_its_own_address_on_the_network_windows_shares_with_wsl(lab):
    assert bench.main(["up"]) == 0
    inv = yaml.safe_load((lab.home / "arista" / "inventory.yaml").read_text(encoding="utf-8"))
    hosts = {d["name"]: ipaddress.ip_address(d["host"]) for d in inv["devices"]}
    assert set(hosts) == {"bench-sw-01", "bench-sw-02"}
    assert len(set(hosts.values()) | {ipaddress.ip_address("172.26.119.150")}) == 3
    assert all(h in ipaddress.ip_network("172.26.112.0/20") for h in hosts.values())
    assert inv["defaults"] == {"username": "bench-ro", "device_type": "arista_eos"}
    topo = yaml.safe_load(next(t for p, t in lab.files.items() if p.endswith("arista.clab.yml")))
    for name, host in hosts.items():
        assert topo["topology"]["nodes"][name]["ports"] == [f"{host}:22:22"]


def test_up_makes_a_read_only_account_apart_from_admin_and_never_shows_a_password(lab, capsys):
    assert bench.main(["up"]) == 0
    ro = lab.ring.saved[("netops-skills", "bench-ro")]         # where the skills look
    admin = lab.ring.saved[("netops-bench", "admin")]          # where they never look
    assert ro != admin and len(ro) >= 20 and len(admin) >= 20
    cfgs = [t for p, t in lab.files.items() if p.endswith(".cfg")]
    assert len(cfgs) == 2
    for cfg in cfgs:
        assert re.search(r"^username bench-ro privilege 15 role bench-ro secret sha512 \$6\$", cfg, re.M)
        assert re.search(r"^username admin privilege 15 role network-admin secret sha512 \$6\$", cfg, re.M)
        assert cfg.rstrip().endswith("end")
    out = capsys.readouterr()
    written = "".join(p.read_text(encoding="utf-8") for p in lab.home.rglob("*") if p.is_file())
    argv = " ".join(" ".join(c[0]) for c in lab.calls)
    for secret in (ro, admin):
        assert secret not in out.out + out.err + written + argv + "".join(lab.files.values())


def test_up_refuses_when_the_desktop_would_run_short_of_memory(lab, monkeypatch, capsys):
    monkeypatch.setattr(bench, "free_mb", lambda: 7035)
    assert bench.main(["up"]) == 1
    assert "memory" in capsys.readouterr().err
    assert not lab.sent("containerlab deploy")
    assert "netops-bench" not in lab.awake


def test_up_twice_leaves_the_running_lab_and_its_password_alone(lab):
    bench.main(["up"])
    before = dict(lab.ring.saved)
    assert bench.main(["up"]) == 0
    assert lab.ring.saved == before
    assert len(lab.sent("containerlab deploy")) == 1


def test_a_failed_bring_up_is_taken_down_again(lab, capsys):
    lab.fail_deploy = True
    assert bench.main(["up"]) == 1
    assert "deploy failed" in capsys.readouterr().err
    assert lab.awake == {"Ubuntu"} and lab.ring.saved == {}


def test_down_leaves_nothing_running_and_touches_no_other_distro(lab):
    bench.main(["up"])
    assert bench.main(["down"]) == 0
    assert lab.nodes_up == 0
    assert lab.awake == {"Ubuntu"}
    assert lab.ring.saved == {}
    assert not lab.sent("--shutdown")


def test_down_says_so_when_the_lab_would_not_go_away(lab, capsys):
    bench.main(["up"])
    lab.fail_destroy = True
    assert bench.main(["down"]) == 1
    assert "still" in capsys.readouterr().err


def test_the_distro_is_stopped_even_when_docker_is_broken(lab, monkeypatch, capsys):
    bench.main(["up"])
    lab.docker_broken = True
    assert bench.main(["down"]) == 1
    assert lab.awake == {"Ubuntu"} and lab.ring.saved == {}

    lab.docker_broken, lab.nodes_up = False, 0

    def dies(hosts):
        lab.docker_broken = True
        raise bench.BenchError("bench-sw-01 did not answer SSH")
    monkeypatch.setattr(bench, "wait_for_ssh", dies)
    capsys.readouterr()
    assert bench.main(["up"]) == 1
    assert "did not answer SSH" in capsys.readouterr().err
    assert lab.awake == {"Ubuntu"}


def test_down_deletes_the_passwords_even_when_the_distro_is_gone(lab):
    bench.main(["up"])
    lab.distros = ["Ubuntu"]
    assert bench.main(["down"]) == 0
    assert lab.ring.saved == {}


def test_setup_will_not_stop_a_running_lab(lab, tmp_path, capsys):
    bench.main(["up"])
    image = tmp_path / "cEOS64-lab-4.36.4M.tar.xz"
    image.write_bytes(b"")
    assert bench.main(["setup", "--image", str(image)]) == 1
    assert "down" in capsys.readouterr().err
    assert "netops-bench" in lab.awake


def test_up_before_setup_says_what_to_run(lab, capsys):
    lab.distros = ["Ubuntu"]
    assert bench.main(["up"]) == 1
    assert "setup" in capsys.readouterr().err
    lab.distros, lab.images = ["Ubuntu", "netops-bench"], ""
    assert bench.main(["up"]) == 1
    assert "setup" in capsys.readouterr().err


def test_setup_refuses_an_image_the_topology_does_not_use(lab, tmp_path, capsys):
    other = tmp_path / "cEOS64-lab-4.30.0F.tar.xz"
    other.write_bytes(b"")
    assert bench.main(["setup", "--image", str(other)]) == 1
    assert "4.36.4M" in capsys.readouterr().err
    assert not lab.sent("docker import")
