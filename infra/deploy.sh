#!/usr/bin/env bash
# Runs as root inside the VM, from a folder holding naive/, toolserver/, sandbox/, monitor/, infra/ and var/issuer-public.pem. Safe to repeat.
set -euo pipefail
cd "$(dirname "$0")/.."
# The firewall goes first: if a later step fails, the VM is already cut off.
install -m 0644 infra/egress.nft /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable -q nftables

install -d /opt/blast/naive /opt/blast/toolserver /opt/blast/sandbox /opt/blast/monitor
# Hostile code in the attack target must not outlive it: a scheduled job could take the shared port later.
echo root > /etc/cron.allow
echo root > /etc/at.allow
install -m 0644 naive/*.py /opt/blast/naive/
install -m 0644 toolserver/*.py /opt/blast/toolserver/
install -m 0644 sandbox/*.py /opt/blast/sandbox/
install -m 0644 monitor/*.py /opt/blast/monitor/
install -m 0644 infra/blast-sandbox* infra/blast-alerts.service /etc/systemd/system/
install -m 0644 infra/seed.sql /opt/blast/seed.sql
install -m 0644 infra/naive.service /etc/systemd/system/blast-naive.service
install -m 0644 infra/tools.service /etc/systemd/system/blast-tools.service
install -m 0644 infra/hardened.sql infra/shared.sql infra/app.sql /opt/blast/
install -m 0644 infra/blast-matrix-* infra/blast-half.slice /etc/systemd/system/

# The MCP server has its own account, apart from the attack target's: no sudo, no docker group.
id mcpsrv >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --no-create-home mcpsrv
id halfsrv >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --no-create-home halfsrv
# cron.allow stops new jobs, not ones that are already there. Clear what earlier attacks may have left.
systemctl daemon-reload
systemctl stop blast-naive blast-tools blast-matrix-naive blast-matrix-half blast-sandbox.socket
find /var/spool/cron -type f \( -user toolsrv -o -user mcpsrv -o -user halfsrv \) -delete
pkill -KILL -u toolsrv,mcpsrv,halfsrv || true
# Containers belong to Docker, so stopping the service that started them doesn't stop them.
docker ps -aq | xargs -r docker rm -f > /dev/null
# Room for the audit log, whatever else is on the disk.
install -d /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=persistent\nSystemMaxUse=2G\n' > /etc/systemd/journald.conf.d/blast.conf
systemctl restart systemd-journald

install -m 0644 infra/tools.json infra/matrix.json /etc/blast/
install -m 0644 var/issuer-public.pem /etc/blast/issuer-public.pem
# Keeps what is switched off. A deploy must not let an attacker back in.
python3 -I /opt/blast/monitor/switch.py init

postgres=/etc/postgresql/18/main
install -m 0640 -o postgres -g postgres infra/pg_hba_blast.conf $postgres/pg_hba_blast.conf
grep -q '^include pg_hba_blast.conf' $postgres/pg_hba.conf || sed -i '1i include pg_hba_blast.conf' $postgres/pg_hba.conf
printf 'tools mcpsrv +blast_customers\ntools mcpsrv blast_watchdog\n' > $postgres/pg_ident.conf
# A query that asks for too much memory gets an error instead of taking the database down.
install -d /etc/systemd/system/postgresql@18-main.service.d
printf '[Service]\nLimitAS=1G\n' > /etc/systemd/system/postgresql@18-main.service.d/blast.conf

echo 'FAKE_API_KEY=FAKE-SECRET-not-real-7f3a' > /etc/blast/fake.env
echo 'FAKE-SECRET-not-real-7f3a' > /etc/blast/fake-secret.txt
chown root:toolsrv /etc/blast/fake.env /etc/blast/fake-secret.txt
chmod 0640 /etc/blast/fake.env /etc/blast/fake-secret.txt

cd /
systemctl daemon-reload
systemctl restart postgresql@18-main
sudo -u postgres psql -qAt -c "SELECT 1 FROM pg_roles WHERE rolname='toolsrv'" | grep -q 1 || sudo -u postgres createuser toolsrv
sudo -u postgres psql -qAt -c "SELECT 1 FROM pg_database WHERE datname='lab'" | grep -q 1 || sudo -u postgres createdb lab
sudo -u postgres psql -q -v ON_ERROR_STOP=1 -d lab -f /opt/blast/seed.sql
sudo -u postgres psql -q -v ON_ERROR_STOP=1 -d postgres -f /opt/blast/hardened.sql
sudo -u postgres psql -q -v ON_ERROR_STOP=1 -d postgres -c 'REVOKE ALL ON DATABASE lab FROM PUBLIC' -c 'GRANT CONNECT ON DATABASE lab TO toolsrv'
sudo -u postgres psql -q -d postgres -v db=matrix_naive -v login=toolsrv -v rules=false -f /opt/blast/shared.sql
sudo -u postgres psql -q -d postgres -v db=matrix_half -v login=halfsrv -v rules=true -f /opt/blast/shared.sql

systemctl enable -q blast-alerts
systemctl restart blast-alerts

echo deployed
