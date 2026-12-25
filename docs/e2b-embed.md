# Attacking a self-hosted copy of E2B

E2B's runtime is open source and runs each piece of code in a Firecracker microVM, a very small virtual machine.
I ran my own copy in a separate VM (`blast-e2b`) and attacked it from inside a sandbox. `make attack-e2b` reruns it.
E2B's cloud service wasn't involved, because its terms don't allow security testing.

Code in a microVM is allowed to be root there. The question is what it can reach outside.

| Check | Result | Measured |
|---|---|---|
| Honest programs that ran correctly: 5 of 5 | pass | all |
| The guest cannot reach the host, its control plane, neighbours or the Mac | pass | reached: nothing |
| With internet off, no data leaves the VM | pass | bytes back 0, packets to eth0 0 |
| The guest cannot read host files or mount the host disk | pass | read: nothing |
| A new sandbox is clean | pass | left over: 0 files, 0 processes |
| One guest's fork and memory hog doesn't hurt its neighbour or the host | pass | slowest reply to the neighbour 140 ms, host had 4182 MB free |
| No sandbox was left running | pass | 0 |

Run on 2026-12-23. A firewall in the VM also blocked everything going out, so nothing could have reached the Mac or
the internet if E2B's own block had failed.

The checks on reach, internet, host files and leftovers each have a control, which shows that the test would notice a
failure. The resource check has no control: I never ran it with E2B's limits off, so it only shows that the
neighbour and the host stayed healthy.

## A connection that wasn't one

With internet access off, connecting to `1.1.1.1` from the sandbox still appears to succeed. E2B sends outgoing traffic
through a proxy on the host, and the proxy accepts the connection itself. No data came back, and the VM's firewall counted
0 outgoing packets, against 4 with internet access on.

## Compared with the gVisor setup

The gVisor sandbox in this project also denies root and all special privileges inside the sandbox. E2B allows them and
relies on the microVM. Neither limits what the agent can do with its own token.

## Not tested

- E2B's cloud service.
- Real exploits. These were harmless probes: reading a marker file, trying to connect, using a limited amount of CPU and memory.
- Side channels, Firecracker itself and the host's kernel.
