# gVisor and E2B Cloud, on normal work

Written by `make compare`. Don't edit it by hand: change `compare.py`.

**This says nothing about how secure E2B is.** Its terms forbid testing that, so we didn't. Everything here is harmless work,
with internet access turned off.

| | gVisor, in our VM | An ordinary container, same VM | E2B Cloud |
|---|---|---|---|
| From this Mac: ask, start a sandbox, run one line, get the answer | 158 ms (141–180) |  | 1,113 ms (1,044–8,333) |
| On the machine itself: start, run one line, remove | 105 ms (94–190) | 97 ms (89–105) | not visible to us |
| 5 million steps of arithmetic | 109 ms (107–112) | 108 ms (106–110) | 207 ms (166–224) |
| 500 small files written, read, deleted | 34 ms (32–63) | 7 ms (6–7) | 14 ms (14–17) |
| 20 Python processes started | 290 ms (246–311) | 122 ms (121–133) | 115 ms (108–118) |
| Honest programs that worked | 7 of 7 |  | 7 of 7 |

The middle of 20 starts and 5 rounds of work, with the lowest and highest. 2026-12-23.

## What the numbers can and can't say

- **Columns 1 and 2 are the fair comparison:** the same machine, image and limits, and only the runtime differs. The gap is what gVisor costs.
- **The E2B column is another machine, another processor and the internet in between.** It shows what we'd get from here,
  not how fast Firecracker is. Creating the sandbox was 521 ms (454–2,179) of its first row.
- **The sizes differ.** gVisor: 1 CPU, 256 MiB. E2B's default: 2 CPUs, 512 MiB, Python 3.11.6, x86_64, Linux 6.1.190+.
  The work uses one CPU at a time.

## Limits, cost and trust

| | gVisor, our setup | E2B Cloud, free plan |
|---|---|---|
| Time | 10 s per call | up to 1 hour per sandbox, then it must pause |
| At once | 2 | 10 |
| Size | 1 CPU, 256 MiB, fixed by us | up to 8 CPUs and 8 GiB |
| Network | none | on by default, off with one setting |
| Files and packages | 16 MB in memory, standard library only | a full disk and, with internet on, any package |
| Price | the machine it runs on | $0.0000303 a second at this size, so $0.11 for an hour |
| You must trust | gVisor, the VM's kernel, Docker, our launcher and its settings | E2B's staff, setup and suppliers, and their microVMs |
| Your code and data | stay on your machine | go to E2B |
| Who patches and watches it | you | E2B |

This run used 26 sandboxes for 50 seconds in total: about $0.0015. We calculated that from the listed price,
not from a bill. Limits and prices are from e2b.dev/pricing and e2b.dev/docs/billing, read 2026-12-23.

## Which one

- **gVisor** when the data may not leave, calls are short, and someone can look after the machine.
- **E2B** when code needs packages, a disk, or minutes instead of seconds, and sending the data to them is acceptable.
- **Neither fixes the tools around it.** Turn the internet off in both, and keep secrets out of both.
