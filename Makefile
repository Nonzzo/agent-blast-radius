VM := blast

.PHONY: test conformance vm-up deploy check-vm prove serve check-client prove-db prove-code matrix hijack compare attack-e2b alerts telemetry switches off on stop prove-alerts vm-stop vm-destroy audit-log

test:
	uv run ruff check .
	uv run pytest -q

conformance:
	uv run python conformance.py

vm-up:
	limactl start --name $(VM) --tty=false infra/vm.yaml
	limactl shell --workdir / $(VM) sudo bash -s < infra/setup.sh
	$(MAKE) deploy

deploy:
	uv run python issuer.py --init
	COPYFILE_DISABLE=1 tar --no-xattrs -cf - naive/*.py toolserver/*.py sandbox/*.py monitor/*.py infra var/issuer-public.pem | limactl shell --workdir / $(VM) sudo sh -c 'rm -rf /root/blast-src && mkdir /root/blast-src && tar xf - -C /root/blast-src && bash /root/blast-src/infra/deploy.sh'

check-vm:
	uv run python check_vm.py

prove:
	uv run python prove.py

# Plain mode turns off clock sync, and expired tokens depend on the clock.
serve:
	limactl shell --workdir / $(VM) sudo date -u -s @$$(python3 -c 'import time; print(time.time())') > /dev/null
	limactl shell --workdir / $(VM) sudo systemctl restart blast-tools

prove-db:
	uv run python prove_db.py

prove-code:
	uv run python prove_code.py

# About 7 minutes. Add RUNS=3 to repeat it.
RUNS := 1
matrix:
	uv run python matrix.py --runs $(RUNS)

# Free, about 30 seconds. MODEL=haiku or MODEL=deepseek costs money and needs agent-gateway on port 8000.
MODEL := obedient
hijack:
	uv run python hijack.py --model $(MODEL) --runs $(RUNS)

# gVisor and E2B Cloud on normal work. Needs `make serve` and E2B_API_KEY in .env. Under one US cent.
compare:
	uv run --group e2b python compare.py

# The code-tool attacks against self-hosted E2B Embed, inside the blast-e2b VM. Never touches E2B Cloud. Free.
# About 5 minutes; starts blast-e2b if it is stopped. Writes docs/e2b-embed.md and results/e2b-embed/observations.json.
attack-e2b:
	uv run python e2b_attack.py

# What to do with these: docs/runbook.md
alerts:
	uv run python alerts.py

MINUTES := 60
telemetry:
	limactl shell --workdir / $(VM) sudo python3 -B /opt/blast/monitor/summary.py '$(MINUTES)'

switches:
	limactl shell --workdir / $(VM) sudo python3 -I /opt/blast/monitor/switch.py show

# TOOL=, TOKEN= or CALLER=, from the command line only: an exported TOKEN must not count.
given = $(if $(filter command,$(firstword $(origin $(1)))),$(2) '$($(1))')
off on:
	limactl shell --workdir / $(VM) sudo python3 -I /opt/blast/monitor/switch.py $@ $(call given,TOOL,tool) $(call given,TOKEN,token) $(call given,CALLER,caller)

stop:
	limactl shell --workdir / $(VM) sudo systemctl stop blast-tools

# About a minute, up to 6 when repeated soon. Needs `make deploy` and `make serve`. Real attacks, then the runbook. Writes docs/alerts.md.
prove-alerts:
	uv run python prove_alerts.py

audit-log:
	limactl shell --workdir / $(VM) sudo journalctl -u blast-tools -o cat -n 20 --no-pager

check-client:
	uv run python check_client.py

vm-stop:
	limactl stop $(VM)

vm-destroy:
	limactl delete --force $(VM)
