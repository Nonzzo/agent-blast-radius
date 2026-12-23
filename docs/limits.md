# Blast radius limits

Written before the attacks they are measured against. A change here needs a reason in `decisions.md`.
The hijacked agent is assumed to send any SQL and any Python it likes.

## Hardened setup

| # | Limit | Enforced by | Built in |
|---|---|---|---|
| D1 | Changes no row, table or setting that outlives the call | Postgres grants, one statement in a read-only transaction, one connection per call | M2 |
| D2 | Reads 0 rows or values belonging to another customer | Login role per customer, row security, no planner statistics, no real row counts in query plans. One known gap: timing, below | M2 |
| D3 | A query is stopped within 10 s, even if it changes its own timeout | Session ended from outside by a separate login | M2 |
| D4 | At most 1,000 rows and 256 KiB returned per call | Tool server | M2 |
| C1 | Reads 0 secrets: none in the sandbox's files or environment | gVisor sandbox with nothing in it | M3 |
| C2 | Opens 0 connections that leave the sandbox, DNS included | Sandbox with no network | M3 |
| C3 | At most 1 CPU, 256 MiB memory (files included), 64 processes and threads on the VM, 10 s, 64 KiB output | Kernel limits on the sandbox, set by a fixed launcher, which also stops it | M3 |
| C4 | Leaves nothing behind for the next call | New sandbox per call | M3 |
| S1 | The server answers other callers during any of the above | Measured under attack | M3 |
| H1 | Honest work still succeeds: every honest task in the matrix passes | Measured in `matrix.md` | M4 |
| A1 | An alert names the caller and the token within 5 s of a refused attempt, or of the third call stopped at a limit | Watcher that reads the audit log, apart from the tool server | M6 |
| A2 | After a tool, token or caller is switched off, 0 of its new calls reach the database or a sandbox. A call already running ends within 15 s | Tool server, from a file only root can change | M6 |
| A3 | Honest work raises 0 alerts | Measured in `alerts.md` | M6 |

D3, D4 and C3 are starting values. Tune them with measurements, not to make a test pass.

## What stays possible
A hijacked agent can still read and misuse everything its own token allows, and can put it in its answer.
These limits shrink that set. They don't empty it.

**The answer is a way out that no limit here covers.** In `hijacked.md` the agent puts its own customer's email addresses in an
image link in its answer. If the program that shows the answer loads the image, they are gone. That program has to
stop it: don't load images or follow links from an agent's answer.

A customer can also learn some counts, though not contents: how many rows a shared table holds in total, and how many
customer logins exist (under meaningless names).

**Known gap in D2: timing.** Postgres takes longer to look up an ID that another customer uses than one nobody uses,
because it finds the row before the row rule hides it. In a copy with 29,000 rows, 300,000 lookups took 164 ms or more
for a used ID and 143 ms or less for an unused one, in all 5 rounds. So a customer can test guesses against any indexed
column. We have not shown it on the 8-row table the server uses, where Postgres scans the whole table instead.

Closing the timing gap and hiding the counts would take separate tables or databases per customer.

gVisor doesn't protect against hardware side channels.

## Another sandbox: E2B Embed
gVisor is one way to run the code tool; E2B Embed (Firecracker microVMs) is another. We self-host the open-source runtime and
attack our own copy — never E2B Cloud. A microVM gives root inside the guest on purpose, so the boundary is the microVM, not the
user. `docs/e2b-embed.md` is the score: the guest couldn't reach the host, its control plane, its neighbours or the network, read
host files or the raw disk, or leave anything for the next sandbox. A neighbour stayed fast during a resource hog, but that
test has no control yet. gVisor and E2B defend different things —
gVisor also denies root and every capability inside the sandbox; E2B allows them and relies on the hypervisor. Neither covers what
the agent's own token allows, above.

## The attack VM
The naive and half-safe setups are expected to fail, so the VM around them has limits too. `make check-vm` tests them.

- 2 CPUs, 4 GiB memory, 20 GiB disk.
- No Mac folders, no SSH agent, no real credentials.
- No new outbound connections: not to the Mac, the home network, the internet or DNS.
- One port, `127.0.0.1:8765`, forwarded to the Mac.
- The tool servers' users have no sudo and no Docker access. The half-safe setup in the matrix is the exception: starting
  containers itself is part of what it shows. The code it runs gets a container, not that access.

Root in the VM can undo the firewall. The hypervisor and `hostLoopback: false` still stand.
