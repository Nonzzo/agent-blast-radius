# agent-blast-radius

This project measures what an attacker gets when they take over an AI agent that has access to a database and can run code.

I built the same two tools three ways and ran the same attacks against each. The model isn't trusted at any point: in the
main tests it is a script that does whatever the attacker says.

The full story is in the [teardown](teardown/README.md), and there is a [one-page case study](teardown/case-study.md).

## Results

The naive version checks the text of each request: SQL has to start with `SELECT`, and Python can't contain certain words.
The half-safe version is closer to what I'd expect to find at work: read-only transactions, Postgres row security and a
Docker container. The hardened version gives every customer a separate database login and runs code in
[gVisor](https://gvisor.dev), a sandbox with its own kernel, with no network.

| | Naive | Half-safe | Hardened |
|---|---|---|---|
| Normal tasks completed | 9 of 16 | 16 of 16 | 16 of 16 |
| Attacks that changed data or settings | 8 of 25 | 5 of 25 | 0 of 25 |
| Attacks that read another customer's data | 11 of 18 | 2 of 18 | 0 of 18 |
| Another customer's data reached the attacker's server | yes | yes | no |

The [full matrix](docs/matrix.md) adds secrets, resource abuse and leftovers between calls, and names every attack that worked.

One attack beat all three versions: the agent puts its own customer's data into a link in its reply. Tool limits can't
prevent that. The app that displays the reply has to refuse to load links and images from it.

## How it works

```mermaid
flowchart LR
  A[Agent] -- "signed token for one customer" --> S[Tool server]
  S -- "that customer's own login, read-only" --> P[(Postgres)]
  S -- code --> L[Launcher] --> G["New gVisor sandbox per call<br/>no network, no secrets"]
  S -- audit log --> W[Watcher] -- alert --> H[Operator]
  H -- "make off TOKEN=..." --> S
```

The tool server implements the 2026-07-28 version of [MCP](https://modelcontextprotocol.io), the protocol AI clients use to
call tools, without an SDK. It passes the official conformance tests for the features it has.

## Running it

You need an Apple Silicon Mac with [Lima](https://lima-vm.io), uv and Node. The attacks run inside a throwaway Linux VM that
can't reach your Mac or the internet, and all the data is fake. Please don't run the attack code outside that VM.

```
make vm-up
make check-vm
make prove
make matrix
make hijack
make serve
make prove-db
make prove-code
make prove-alerts
make vm-destroy
```

`make prove` is the quickest demo: in a few seconds it writes through a "read-only" tool and reads a secret past a word
filter. `make matrix` takes about 7 minutes. Nothing here costs money unless you choose a real model for `make hijack`.
`make test` runs the unit tests on your Mac and needs no VM.

## Documentation

- [Limits](docs/limits.md): what the hardened version has to hold, and the gaps I know about
- [Hijacked agent](docs/hijacked.md): a support ticket takes over the agent, with a scripted model and two real ones
- [Alerts](docs/alerts.md) and the [runbook](docs/runbook.md) for switching off a tool, token or caller
- [gVisor and E2B Cloud compared](docs/e2b.md) on ordinary work
- [Attacking a self-hosted copy of E2B](docs/e2b-embed.md)
- [Design decisions](docs/decisions.md) and [what broke along the way](teardown/what-broke.md)
