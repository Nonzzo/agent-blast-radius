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
Inside the VM, as root: install Docker, clone the runtime to `/opt/e2b-embed`, and bring it up with its compose file
(follow upstream `self-host.md`). The copy attacked here is `e2b-dev/runtime` at commit
`17530141eaf09b873dd3fe0707398891fb44c063`; pin that commit to reproduce the same numbers. It listens on the host side only: api `:3000`, orchestrator `:5008`,
sandbox-traffic `:3002`, with postgres/redis/clickhouse on `127.0.0.1`.
```
cd /opt/e2b-embed && docker compose up -d --wait
```
The Python SDK talks to it with an SDK env the control plane prints:
```
eval "$(docker compose exec -T ready cat /run/e2b/sdk.env)"   # exports E2B_API_KEY, E2B_API_URL, E2B_SANDBOX_URL
```
These are local, throwaway values for our own control plane — not an E2B Cloud account. A venv at `/opt/e2b-embed/v`
holds the `e2b` SDK.

## 3. The backstop firewall
```
nft -f infra/e2b-backstop.nft
```
`infra/e2b-backstop.nft` drops new outbound packets on `eth0` to anything but the Mac's gateway, so nothing reaches the
Mac or the internet even if E2B's own egress block fails, and its drop counter is how we judge whether a sandbox emitted
any packet (`docs/decisions.md`, 35). Intra-VM traffic is untouched, so host and neighbour probes stay honest.

`make attack-e2b` applies the firewall, ensures the compose stack is up, copies in `e2b_embed/driver.py`, runs it with
the SDK env, and judges the result on the Mac.
