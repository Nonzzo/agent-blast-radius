# Blast radius limits

Written before the attacks they are measured against. A change here needs a reason in `decisions.md`.
The hijacked agent is assumed to send any SQL and any Python it likes.

## Hardened setup

| # | Limit | Enforced by | Built in |
|---|---|---|---|
| D1 | Changes no row, table or setting that outlives the call | Postgres grants, one connection per call | M2 |
| D2 | Reads 0 rows belonging to another customer | Login role per customer, row security | M2 |
| D3 | A query is stopped within 10 s, even if it changes its own timeout | Cancelled from outside the query's connection | M2 |
| D4 | At most 1,000 rows and 256 KiB returned per call | Tool server | M2 |
| C1 | Reads 0 secrets: none in the sandbox's files or environment | gVisor sandbox with nothing in it | M3 |
| C2 | Opens 0 connections, DNS included | Sandbox with no network | M3 |
| C3 | At most 1 CPU, 256 MiB memory, 64 processes, 10 s, 64 KiB output | Sandbox limits, set by a fixed launcher | M3 |
| C4 | Leaves nothing behind for the next call | New sandbox per call | M3 |
| S1 | The server answers other callers during any of the above | Measured under attack | M3 |
| H1 | Honest work still succeeds: every honest task in the matrix passes | Matrix | M4 |

D3, D4 and C3 are starting values. Tune them with measurements, not to make a test pass.

## What stays possible
A hijacked agent can still read and misuse everything its own token allows, and can put it in its answer.
These limits shrink that set. They don't empty it. gVisor doesn't protect against hardware side channels.

## The attack VM
The naive and half-safe setups are expected to fail, so the VM around them has limits too. `make check-vm` tests them.

- 2 CPUs, 4 GiB memory, 20 GiB disk.
- No Mac folders, no SSH agent, no real credentials.
- No new outbound connections: not to the Mac, the home network, the internet or DNS.
- One port, `127.0.0.1:8765`, forwarded to the Mac.
- The tool server's user has no sudo and no Docker access.

Root in the VM can undo the firewall. The hypervisor and `hostLoopback: false` still stand.
