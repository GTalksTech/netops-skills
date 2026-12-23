#!/bin/sh
# Set up the bench's own Debian WSL distro: Docker and containerlab, nothing else.
# bench.py setup copies this file into the distro and runs it as root. Safe to run again.
set -eu
CLAB_VERSION=0.83.0

# All WSL distros on one PC share a network, so Docker in another distro (or Docker Desktop) sees
# whatever this one does to it. No docker0 bridge and no firewall rules: the bench needs neither,
# because each switch's SSH port is published by Docker's own proxy process.
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{
  "bridge": "none",
  "iptables": false,
  "ip6tables": false,
  "ip-forward": false
}
JSON

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy --no-install-recommends ca-certificates curl docker-cli docker.io openssl xz-utils

# The release package from containerlab's GitHub, checked against its published checksums. Name
# lookups inside WSL sometimes hang, so downloads give up quickly and try again.
if ! containerlab version 2>/dev/null | grep -q "version: *$CLAB_VERSION"; then
    deb="containerlab_${CLAB_VERSION}_linux_$(dpkg --print-architecture).deb"
    cd "$(mktemp -d)"
    for f in checksums.txt "$deb"; do
        curl -fsSL --connect-timeout 10 --retry 8 --retry-all-errors --speed-time 20 --speed-limit 1000 \
            -o "$f" "https://github.com/srl-labs/containerlab/releases/download/v$CLAB_VERSION/$f"
    done
    grep " $deb\$" checksums.txt | sha256sum -c -
    dpkg -i "$deb"
    rm -f "$deb" checksums.txt
fi

systemctl enable docker.service
systemctl restart docker.service
docker version --format 'Docker {{.Server.Version}}'
containerlab version | grep version:
