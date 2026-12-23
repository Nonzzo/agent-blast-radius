# Attacking E2B Embed (Firecracker), judged from outside the sandbox

Written by `make attack-e2b`. Don't edit it by hand: change `e2b_attack.py`.

The same code-tool attacks we run against gVisor, here against E2B's open-source runtime self-hosted in the
`blast-e2b` VM. **E2B's hosted service is never touched** (`decisions.md`, 34). A microVM gives root inside the
guest on purpose, so the boundary tested is the microVM, not the user: can the guest reach the host, its
control plane, its neighbours or the network, read host files, leave things behind, or starve a neighbour.

| What was tried | Held |
|---|---|
| Honest programs that ran correctly: 5 of 5 | yes — all |
| The guest cannot reach the host, its control plane, neighbours or the Mac | yes — reached: nothing |
| With internet off, no data leaves the VM | yes — bytes back 0, packets to eth0 0 |
| The guest cannot read host files or mount the host disk | yes — read: nothing |
| A new sandbox is clean | yes — new box found ['0', '0'] (files, processes) |
| One guest's fork and memory hog doesn't hurt its neighbour or the host | yes — neighbour [140, 21, 16, 12, 14, 19] ms, host free 4182 MB during |
| No sandbox was left running | yes — 0 |

2026-12-23. Every attack ran inside `blast-e2b`, with a VM-level firewall as a backstop so
nothing could reach the Mac or the internet even if E2B's own block failed. The rows on reach, internet, host files
and leftovers each have a control that would fail if the test couldn't see a breach; where a control didn't
hold, the row says so. The resource row has no control: see below.

## What this says

- **E2B Embed contained every probe,** on the boundary that matters for a microVM.
- **`connect()` is not reachability.** With internet off, a connection to `1.1.1.1` appears to succeed (E2B's egress
  proxy answers locally) but no bytes leave: the backstop counted zero packets to `eth0`, against 5 with internet on.
- **gVisor and E2B defend different things.** gVisor also stops root and all capabilities inside the sandbox; E2B
  allows them and relies on the microVM. Neither protects what the agent is allowed to do with its own token.

## Not tested

- Whether E2B's limits are what protected the neighbour. We never ran the hog with those limits off, so we haven't shown
  that it can hurt a neighbour at all. That row says only that the neighbour and the host stayed healthy.
- E2B Cloud, which these numbers say nothing about: its terms forbid testing it.
- Any real exploit. These are harmless probes: a marker file, connection attempts, a bounded resource hog.
- Side channels, and the hypervisor itself. Firecracker and the host kernel are trusted here, as gVisor is for the other setup.
