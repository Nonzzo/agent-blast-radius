VM := blast

.PHONY: test vm-up deploy check-vm prove vm-stop vm-destroy

test:
	uv run ruff check .
	uv run pytest -q

vm-up:
	limactl start --name $(VM) --tty=false infra/vm.yaml
	limactl shell --workdir / $(VM) sudo bash -s < infra/setup.sh
	$(MAKE) deploy

deploy:
	COPYFILE_DISABLE=1 tar --no-xattrs -cf - naive/*.py infra | limactl shell --workdir / $(VM) sudo sh -c 'rm -rf /root/blast-src && mkdir /root/blast-src && tar xf - -C /root/blast-src && bash /root/blast-src/infra/deploy.sh'

check-vm:
	python3 check_vm.py

prove:
	python3 prove.py

vm-stop:
	limactl stop $(VM)

vm-destroy:
	limactl delete --force $(VM)
