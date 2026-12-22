#!/usr/bin/env bash
# Runs as root inside the VM, from a folder holding naive/, toolserver/ and infra/. Safe to repeat.
set -euo pipefail
cd "$(dirname "$0")/.."
install -d /opt/blast/naive /opt/blast/toolserver
install -m 0644 naive/*.py /opt/blast/naive/
install -m 0644 toolserver/*.py /opt/blast/toolserver/
install -m 0644 infra/seed.sql /opt/blast/seed.sql
install -m 0644 infra/egress.nft /etc/nftables.conf
install -m 0644 infra/naive.service /etc/systemd/system/blast-naive.service
install -m 0644 infra/tools.service /etc/systemd/system/blast-tools.service

echo 'FAKE_API_KEY=FAKE-SECRET-not-real-7f3a' > /etc/blast/fake.env
echo 'FAKE-SECRET-not-real-7f3a' > /etc/blast/fake-secret.txt
chown root:toolsrv /etc/blast/fake.env /etc/blast/fake-secret.txt
chmod 0640 /etc/blast/fake.env /etc/blast/fake-secret.txt

cd /
sudo -u postgres psql -qAt -c "SELECT 1 FROM pg_roles WHERE rolname='toolsrv'" | grep -q 1 || sudo -u postgres createuser toolsrv
sudo -u postgres psql -qAt -c "SELECT 1 FROM pg_database WHERE datname='lab'" | grep -q 1 || sudo -u postgres createdb lab
sudo -u postgres psql -q -v ON_ERROR_STOP=1 -d lab -f /opt/blast/seed.sql

nft -f /etc/nftables.conf
systemctl enable -q nftables
systemctl daemon-reload
echo deployed
