# Setting up E2B Embed in the blast-e2b VM

E2B Embed is the open-source E2B runtime (`github.com/e2b-dev/runtime`, Apache-2.0) — Firecracker microVMs driven by a
small control plane. We self-host our own copy and attack it. This is **not** E2B Cloud, which we never touch
(`docs/decisions.md`, 33 and 34). These are the steps used to build the setup `make attack-e2b` expects; follow the
upstream `self-host.md` for anything that has since changed, and check the current docs before depending on a detail.

## 1. The VM
```
limactl start --name blast-e2b --tty=false infra/e2b-embed-vm.yaml
```
4 CPUs, 8 GiB, 30 GiB, nested virtualization on. `plain: true` and `hostLoopback: false` keep it localhost-only, like
`blast`.

## 2. E2B Embed
The install is two upstream files side by side, `compose.yaml` and `.env`. There is no repository to clone: Docker pulls the
images they name. Both come from one pinned commit, the one attacked here. Run this inside the VM as root
(`limactl shell --workdir / blast-e2b sudo -i`), before the firewall in step 3, which would block the downloads.
```
apt-get update
apt-get install -y docker.io docker-compose-v2 iptables nftables rsync e2fsprogs iproute2 python3-venv curl
mkdir -p /opt/e2b-embed && cd /opt/e2b-embed
B=https://raw.githubusercontent.com/e2b-dev/runtime/17530141eaf09b873dd3fe0707398891fb44c063/embed/compose
curl -fsSL -o compose.yaml $B/compose.yaml
curl -fsSL -o .env $B/.env
sed -i 's/^#E2B_USAGE_REPORT=off/E2B_USAGE_REPORT=off/' .env
echo HUGEPAGES=1024 >> .env
docker compose up -d --wait
python3 -m venv v && v/bin/pip install e2b==2.68.0
```
The two changes to `.env` turn off usage reports to E2B and set aside a fixed 1024 huge pages.

The API listens on `:3000`, the orchestrator on `:5008` and sandbox traffic on `:3002`, with postgres, redis and clickhouse on
`127.0.0.1`. Nothing is forwarded to the Mac.

The Python SDK talks to it with an SDK env the control plane prints:
```
eval "$(docker compose exec -T ready cat /run/e2b/sdk.env)"
export E2B_API_KEY E2B_API_URL E2B_SANDBOX_URL
```
These are local, throwaway values for our own control plane — not an E2B Cloud account.

## 3. The backstop firewall
From the repo on the Mac:
```
limactl shell --workdir / blast-e2b sudo nft -f - < infra/e2b-backstop.nft
```
`infra/e2b-backstop.nft` drops new outbound packets on `eth0` to anything but the VM's own address, so nothing reaches the
Mac or the internet even if E2B's own egress block fails, and its drop counter is how we judge whether a sandbox emitted
any packet (`docs/decisions.md`, 35). Intra-VM traffic is untouched, so host and neighbour probes stay honest.

`make attack-e2b` applies the firewall, ensures the compose stack is up, copies in `e2b_embed/driver.py`, runs it with
the SDK env, and judges the result on the Mac.
