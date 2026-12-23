#!/usr/bin/env bash
# Runs once, as root, inside the VM, while it still has internet access.
set -euo pipefail
GVISOR_RELEASE=20261214
PYTHON_IMAGE=python:3.14-slim
export DEBIAN_FRONTEND=noninteractive

systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
apt-get update -q
apt-get install -yq ca-certificates curl gnupg nftables postgresql python3-psycopg python3-jwt python3-cryptography

. /etc/os-release
arch=$(dpkg --print-architecture)
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /etc/apt/keyrings/gvisor.gpg
echo "deb [arch=$arch signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
echo "deb [arch=$arch signed-by=/etc/apt/keyrings/gvisor.gpg] https://storage.googleapis.com/gvisor/releases $GVISOR_RELEASE main" > /etc/apt/sources.list.d/gvisor.list
apt-get update -q
apt-get install -yq docker-ce docker-ce-cli containerd.io
apt-get install -yq runsc
runsc install
systemctl restart docker
docker pull -q "$PYTHON_IMAGE"
docker tag "$PYTHON_IMAGE" blast-python:local

# The tool server's own account: no sudo, no docker group (either one is root).
id toolsrv >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --no-create-home toolsrv
install -d -m 0755 /opt/blast /etc/blast
echo setup-complete
