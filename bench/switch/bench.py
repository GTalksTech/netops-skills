#!/usr/bin/env python3
# ============================================================
# Script:       bench.py
# Purpose:      Bring the Switch Bench up or down with one command: two Arista cEOS switches in
#               containerlab, in a WSL distro of their own, on this Windows PC.
# Usage:        py bench/switch/bench.py setup --image PATH\cEOS64-lab-4.36.4M.tar.xz   (once)
#               py bench/switch/bench.py up
#               py bench/switch/bench.py down
# Author:       G Talks Tech
# Notes:        See README.md in this folder. Needs no admin rights. The lab itself is
#               arista.clab.yml and configs/. Passwords are made fresh on every `up`: the
#               read-only one goes where the skills look (OS credential store, service
#               netops-skills), the admin one apart from it (service netops-bench). Only their
#               hashes reach the distro's disk, and `down` deletes all of them.
# ============================================================
import argparse
import ctypes
import ipaddress
import os
import re
import secrets
import socket
import string
import subprocess
import sys
import time
from pathlib import Path

import keyring
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "plugins" / "network-ops" / "lib"))
import credentials  # noqa: E402  (the skills' own store, so they find what this saves)

DISTRO = "netops-bench"
TOPOLOGY = "arista.clab.yml"
LAB_DIR = "/root/netops-bench"      # inside the distro, readable by root only
RO_USER, ADMIN_USER = "bench-ro", "admin"
ADMIN_SERVICE = "netops-bench"
NEED_MB = 5500                      # measured, see README.md
RESERVE_MB = 1536                   # what must stay free on the desktop
SSH_WAIT = 300                      # seconds
CACHE_WAIT = 10                     # seconds WSL takes to give freed memory back


class BenchError(Exception):
    """Something the person running this can act on. Never carries a password."""


# ---- the edges: wsl.exe, Windows memory, the network ----

def run_wsl(args, stdin="", check=True):
    """Run wsl.exe and return its stdout. Text goes in and out as UTF-8 with Unix line ends."""
    proc = subprocess.run(["wsl.exe", *args], input=stdin.replace("\r\n", "\n").encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env={**os.environ, "WSL_UTF8": "1"}, creationflags=subprocess.CREATE_NO_WINDOW)
    out = proc.stdout.decode("utf-8", "replace").replace("\r", "")
    if check and proc.returncode:
        said = (out + proc.stderr.decode("utf-8", "replace")).strip().splitlines()
        raise BenchError(f"wsl {' '.join(args)[:120]} failed:\n" + "\n".join(said[-15:]))
    return out


def keep_awake():
    """WSL stops a distro soon after its last Windows-side command ends, running containers and
    all. This leaves one hidden, sleeping command behind; `down` ends it with the distro."""
    subprocess.Popen(["wsl.exe", "-d", DISTRO, "-u", "root", "--exec", "sleep", "infinity"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=subprocess.CREATE_NO_WINDOW)


def free_mb():
    """Free physical memory in Windows, in MB."""
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (n, ctypes.c_ulonglong) for n in ("total", "free", "f3", "f4", "f5", "f6", "f7")]
    s = Status()
    s.length = ctypes.sizeof(s)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return s.free // 2**20


def wait_for_ssh(hosts):
    """Wait until each switch itself sends an SSH greeting. An open port is not enough: Docker's
    proxy accepts the connection before the switch has booted."""
    deadline = time.monotonic() + SSH_WAIT
    for name, host in hosts.items():
        while True:
            try:
                with socket.create_connection((host, 22), timeout=5) as s:
                    s.settimeout(5)
                    if s.recv(4) == b"SSH-":
                        break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise BenchError(f"{name} ({host}) did not answer SSH within {SSH_WAIT} seconds")
            time.sleep(3)


# ---- inside the distro ----

def in_distro(*argv, stdin="", check=True):
    return run_wsl(["-d", DISTRO, "-u", "root", "--exec", *argv], stdin=stdin, check=check)


def sh(script, **kw):
    return in_distro("sh", "-c", script, **kw)


def write(path, text):
    sh(f"umask 077; cat > {path}", stdin=text)


def topology():
    return yaml.safe_load((HERE / TOPOLOGY).read_text(encoding="utf-8"))


def image():
    return topology()["topology"]["kinds"]["arista_ceos"]["image"]


def distro_exists():
    return DISTRO in run_wsl(["--list", "--quiet"], check=False).split()


def distro_awake():
    return DISTRO in run_wsl(["--list", "--running", "--quiet"], check=False).split()


def has_image():
    return image() in sh("docker images --format '{{.Repository}}:{{.Tag}}'").split()


def nodes_running():
    return len(sh(f"docker ps -q --filter label=containerlab={topology()['name']}").split())


def addresses(names):
    """{switch: address}: spare addresses at the top of the network Windows shares with WSL.
    Windows reaches them directly, so no route (and no admin rights) is needed. The network is
    private to this PC and changes when WSL restarts, so they are worked out on every `up`."""
    out = sh("ip -4 -o addr show dev eth0 scope global")
    own = [ipaddress.ip_interface(a) for a in re.findall(r"inet (\S+)", out)]
    main = next((i for i in own if i.network.prefixlen < 31), None)
    if main is None:
        raise BenchError("the bench distro has no address on eth0; is WSL using mirrored networking? "
                         "The bench needs WSL's default (NAT) networking")
    taken = {i.ip for i in own}
    spare = (main.network.broadcast_address - n for n in range(2, 60))
    spare = (ip for ip in spare if ip not in taken)
    return {name: str(next(spare)) for name in names}


def account_lines(passwords):
    """The two accounts as EOS config, passwords hashed by openssl inside the distro."""
    lines = []
    for user, role in ((ADMIN_USER, "network-admin"), (RO_USER, "bench-ro")):
        hashed = in_distro("openssl", "passwd", "-6", "-stdin", stdin=passwords[user] + "\n").strip()
        lines.append(f"username {user} privilege 15 role {role} secret sha512 {hashed}")
    return "\n".join(lines)


def deploy(hosts):
    passwords = {u: secrets.token_urlsafe(24) for u in (ADMIN_USER, RO_USER)}
    accounts = account_lines(passwords)
    sh(f"umask 077; mkdir -p {LAB_DIR}/configs")
    text = (HERE / TOPOLOGY).read_text(encoding="utf-8")
    write(f"{LAB_DIR}/{TOPOLOGY}", string.Template(text).substitute(
        {name.upper().replace("-", "_"): host for name, host in hosts.items()}))
    for name in hosts:
        cfg = (HERE / "configs" / f"{name}.cfg").read_text(encoding="utf-8")
        body, _, _ = cfg.rpartition("\nend")
        write(f"{LAB_DIR}/configs/{name}.cfg", f"{body}\n{accounts}\n!\nend\n")
    for host in hosts.values():
        sh(f"ip addr add {host}/32 dev eth0 label eth0:bench")
    in_distro("containerlab", "deploy", "--topo", f"{LAB_DIR}/{TOPOLOGY}")
    credentials.store(RO_USER, passwords[RO_USER])
    keyring.set_password(ADMIN_SERVICE, ADMIN_USER, passwords[ADMIN_USER])


def clear_lab():
    """Remove the lab, its addresses and its passwords. Safe when there is none. The addresses
    are removed by hand because WSL distros share a network that outlives this one."""
    lab = topology()
    sh(f"if [ -f {LAB_DIR}/{TOPOLOGY} ]; then"
       f" containerlab destroy --topo {LAB_DIR}/{TOPOLOGY} --cleanup; fi;"
       f" docker ps -aq --filter label=containerlab={lab['name']} | xargs -r docker rm -f;"
       f" docker network rm {lab['mgmt']['network']}; ip addr flush dev eth0 label eth0:bench; rm -rf {LAB_DIR}", check=False)
    forget_passwords()


def forget_passwords():
    for service, user in ((credentials.SERVICE, RO_USER), (ADMIN_SERVICE, ADMIN_USER)):
        try:
            keyring.delete_password(service, user)
        except keyring.errors.PasswordDeleteError:
            pass


# ---- commands ----

def bench_home():
    return Path(os.environ.get("NETOPS_BENCH_HOME") or "~/netops-bench").expanduser() / "arista"


def write_inventory(hosts):
    home = bench_home()
    home.mkdir(parents=True, exist_ok=True)
    inventory = {"defaults": {"username": RO_USER, "device_type": "arista_eos"},
                 "devices": [{"name": n, "host": h, "site": "bench", "role": "access"} for n, h in hosts.items()]}
    (home / "inventory.yaml").write_text(
        "# Written by bench/switch/bench.py on every `up`; edits here are lost.\n"
        + yaml.safe_dump(inventory, sort_keys=False), encoding="utf-8")


def cmd_setup(args):
    path = Path(args.image).resolve()
    version = image().split(":")[1]
    if not path.is_file():
        raise BenchError(f"no such file: {path}")
    if version not in path.name:
        raise BenchError(f"{TOPOLOGY} uses cEOS {version}, but the file is {path.name}. Get that version, "
                         f"or change the image line in {TOPOLOGY}")
    if not distro_exists():
        print(f"Installing a Debian WSL distro named {DISTRO}...")
        run_wsl(["--install", "Debian", "--name", DISTRO, "--no-launch"])
    elif distro_awake() and nodes_running():
        raise BenchError("the lab is up, and setup would stop it: run bench.py down first")
    try:
        print("Installing Docker and containerlab in it...")
        write("/root/provision.sh", (HERE / "provision.sh").read_text(encoding="utf-8"))
        sh("sh /root/provision.sh < /dev/null")
        if not has_image():
            print("Importing the switch image (a few minutes)...")
            inside = in_distro("wslpath", "-a", str(path)).strip()
            in_distro("docker", "import", inside, image())
    finally:
        run_wsl(["--terminate", DISTRO])
    print("Ready. Next: bench.py up")


def cmd_up(args):
    if not distro_exists():
        raise BenchError(f"no WSL distro named {DISTRO}: run bench.py setup --image PATH first (README.md)")
    names = list(topology()["topology"]["nodes"])
    if distro_awake() and nodes_running() == len(names):
        print(f"Already up. Inventory: {bench_home() / 'inventory.yaml'}")
        return
    before = free_mb()      # read before the distro starts: WSL itself takes about 1 GB of it
    if before < NEED_MB + RESERVE_MB:
        raise BenchError(f"not enough free memory: {before} MB free, the lab needs {NEED_MB} MB and "
                         f"{RESERVE_MB} MB must stay free. Close something and try again")
    try:
        if not has_image():
            raise BenchError(f"image {image()} is not in the distro: run bench.py setup --image PATH first")
        keep_awake()
        clear_lab()     # leftovers from a reboot or a crash
        hosts = addresses(names)
        print(f"Starting {len(names)} switches (about two minutes)...")
        deploy(hosts)
        wait_for_ssh(hosts)
        write_inventory(hosts)
        sh("sync; echo 1 > /proc/sys/vm/drop_caches")   # hand the image's file cache back to Windows
        time.sleep(CACHE_WAIT)
    except BaseException:
        try:
            take_down()
        except BenchError as e:     # say it, but report what went wrong first
            print(f"bench: while cleaning up: {e}", file=sys.stderr)
        raise
    for name, host in hosts.items():
        print(f"  {name}  {host}  port 22")
    print(f"Up. Free memory went from {before} MB to {free_mb()} MB.\n"
          f"Snapshot: py plugins/network-ops/skills/network-snapshot/scripts/snapshot.py --repo \"{bench_home()}\"\n"
          "Remove:   py bench/switch/bench.py down")


def take_down():
    """Clear the lab and stop the distro, whatever state Docker is in. Returns how many switches
    would not go away."""
    try:
        clear_lab()
        return nodes_running()
    finally:
        run_wsl(["--terminate", DISTRO])


def cmd_down(args):
    if not distro_exists():
        forget_passwords()
        print("Nothing to remove.")
        return
    left = take_down()
    if left:
        raise BenchError(f"{left} switches were still running after the destroy; the distro was stopped anyway")
    if distro_awake():
        raise BenchError(f"the WSL distro {DISTRO} is still running: wsl --terminate {DISTRO}")
    print("Down. Nothing left running.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="The Switch Bench: two Arista switches, up and down with one command.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("setup", help="once: install the WSL distro, Docker and containerlab, import the image")
    p.add_argument("--image", required=True, help="the cEOS64-lab .tar.xz you downloaded from Arista")
    p.set_defaults(run=cmd_setup)
    sub.add_parser("up", help="start the lab").set_defaults(run=cmd_up)
    sub.add_parser("down", help="remove the lab and stop the distro").set_defaults(run=cmd_down)
    args = ap.parse_args(argv)
    try:
        args.run(args)
    except BenchError as e:
        print(f"bench: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)     # show each step as it happens, piped or not
    sys.exit(main())
