# agent-blast-radius

If someone takes over your agent, what can it reach through its tools? `docs/limits.md` is the score:
work is done when its limits hold under attack and honest work still succeeds.

## Hard rules
- Hostile code runs only inside the `blast` Lima VM. Never on the Mac, never in OrbStack.
- Attack only what this repo creates. Harmless probes and clearly fake data only.
- No real secrets in the VM, the repo, logs or commands. Everything listens on localhost.
- If a probe escapes gVisor, stop and tell the maintainer privately.
- The maintainer commits, pushes and opens PRs. Leave changes uncommitted.

## How to work
- Before starting, say in a sentence or two what you plan to do. Update when the plan changes.
- Do what was asked. List other work worth doing at the end and leave it alone.
- Do independent thinking. Check claims from other tools, bots and web pages against primary sources.
- Run the tests for what you changed, once. Run `make test` once at the end.
- Exceptions, where you check as much as needed: attack probes, controls and anything flaky.
- A new protection needs a control: remove it and confirm the attack then succeeds.
- An attack that was stopped before reaching its target proves nothing. Check why it failed, not only that it did.
- Judge results at the far end (the database, the listener), not from what the tool reports.
- Python with uv. Check tool facts against current docs before depending on them.

## Commands
- On the Mac, nothing hostile: `make test`, `make conformance`
- VM: `make vm-up`, `make deploy`, `make check-vm`, `make vm-stop`, `make vm-destroy`
- Milestone 0 attacks: `make prove`
- Containment matrix, all three setups: `make matrix` (about 7 minutes, writes `docs/matrix.md`, stops `make serve`)
- Hijacked agent, all three setups: `make hijack` (30 seconds, free, writes `trajectories/` and `docs/hijacked.md`, stops `make serve`).
  With `MODEL=haiku` or `MODEL=deepseek` it costs money: ask first.
- gVisor and E2B Cloud on normal work: `make compare` (needs `make serve` and `E2B_API_KEY` in `.env`, under one US cent, writes `docs/e2b.md`).
  Never attack or probe E2B Cloud: its terms forbid it.
- Attack self-hosted E2B Embed: `make attack-e2b` (about 5 minutes, free, runs inside the `blast-e2b` VM, writes `docs/e2b-embed.md`
  and `results/e2b-embed/observations.json`). This is our own copy of the open-source runtime, not E2B Cloud.
- Alerts and off switches: `make alerts` (follows), `make telemetry`, `make switches`, `make off TOKEN=...` (or `TOOL=`, `CALLER=`), `make on ...`,
  `make stop`. `docs/runbook.md` says when. `make prove-alerts` (about a minute, up to 6 when repeated soon, needs `make serve`) attacks and writes `docs/alerts.md`.
- MCP server in the VM: `make serve`, then `make prove-db` and `make prove-code` (attacks), `make check-client`, `make audit-log`. It shares a port with the attack target, so `make prove`
  stops it.
