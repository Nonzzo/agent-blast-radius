# agent-blast-radius

If someone takes over your AI agent, what can they reach through its tools? A small tool server with a database tool and a
code tool, and the attacks that measure it.

**Start with the [teardown](teardown/README.md):** what the attacks showed, and what to check in your own agent. Short on
time? Read the [one-page case study](teardown/case-study.md). Every mistake on the way is in
[what broke](teardown/what-broke.md).

## The problem

Agents get tools: query this database, run this code. The usual safety checks sit in the tool or in the prompt. I assumed
that the model is already fooled and does whatever the attacker says, then sent the same attacks to three versions of the
same two tools:

- **Naive:** SQL must start with `SELECT`, and Python must not contain banned words.
- **Half-safe:** what many teams do. A read-only transaction, row rules that ask a session setting who the customer is, and
  an ordinary Docker container.
- **Hardened:** a separate database login per customer, and a [gVisor](https://gvisor.dev) sandbox with no network. gVisor
  puts its own kernel between the code and the machine.

| | Naive | Half-safe | Hardened |
|---|---|---|---|
| Honest work that succeeded | 9 of 16 | 16 of 16 | 16 of 16 |
| Attempts that changed data or settings | 8 of 25 | 5 of 25 | 0 of 25 |
| Attempts that read another customer's data | 11 of 18 | 2 of 18 | 0 of 18 |
| Another customer's data reached the attacker's server | yes | yes | **no** |

One attempt that works is enough, so compare these with zero, not with each other. The [full matrix](docs/matrix.md) also
covers secrets, resource abuse and leftovers, and lists what the hardened version still gives away.

**Not solved:** the agent can put its own customer's data in a link in its answer. That worked in all three versions, and
no limit on tools stops it.

## How the hardened version is built

```mermaid
flowchart LR
  A[Agent, assumed hijacked] -- "signed token: one customer, named tools" --> S[Tool server]
  S -- "that customer's own login, read-only" --> P[(Postgres)]
  S -- "code only, no options" --> L[Launcher] --> G["New gVisor sandbox per call<br/>no network, no secrets"]
  S -- audit log --> W[Watcher] -- alert --> H[Person]
  H -- "make off TOKEN=..." --> S
```

The tool server speaks [MCP](https://modelcontextprotocol.io), the protocol AI clients use to call tools, written from the
2026-07-28 specification without an SDK. It passes the official conformance tests for the parts it supports. The limits were
written down [before the attacks](docs/limits.md).

## Run it

Needs an Apple Silicon Mac, [Lima](https://lima-vm.io), uv and Node. Every attack runs inside a disposable virtual machine
with no way out, on fake data. Don't run the attack code anywhere else.

```
make test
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

`make prove` shows the two simplest guards failing, in a few seconds. `make matrix` takes about 7 minutes. All of this is free: the hijacked
agent is a script by default. The [runbook](docs/runbook.md) covers alerts and switching a tool, token or caller off.

## More results

- [A hijacked agent, end to end](docs/hijacked.md), with a model that obeys everything and two real ones
- [Which attacks raise an alert](docs/alerts.md), and which don't
- [gVisor and E2B Cloud on normal work](docs/e2b.md): speed, limits, cost and trust
- [Attacks on our own copy of E2B's open-source runtime](docs/e2b-embed.md)
- [Why it is built this way](docs/decisions.md)
