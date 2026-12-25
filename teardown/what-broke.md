# What broke

Append as it happens.

## Milestone 0
- **The first deploy left the VM with no firewall.** The script changed directory before copying the rules, so the
  copy failed. `make check-vm` caught it: internet, DNS and container checks all failed. It also served as the control,
  because with no firewall the VM really did reach the Mac's LAN address. `hostLoopback: false` alone doesn't stop that.
- **A check failed while the protection worked.** It looked for sudo's "password is required" message. Ubuntu 26.04
  words the refusal differently. The check now looks at what happened, not at the wording.
- **A failed deploy looked like a success.** Piping `make deploy` into `tail` returned `tail`'s exit code, so the next
  step ran anyway.

## Milestone 1
- **Most of the official conformance suite doesn't apply.** 7 checks failed on the first run, all for features this server
  doesn't have. Excusing whole scenarios would have hidden 25 checks that do apply, so each one is excused by name.

## Milestone 2
- **Every read attack passed, and the data still leaked.** 18 attempts to read the other customer's rows returned none.
  A security review then pointed at `EXPLAIN`: its estimates come from everyone's data, so asking "how many emails sort
  before X?" finds the other customer's values without reading a row. All five columns we tried leaked. Our check only
  looked for their text in the replies.
- **Most of the first run's passes were false.** The VM's clock was a fraction of a second behind, so fresh tokens were
  refused as "not valid yet" and the attacks never reached Postgres. Refused looked the same as contained. Now an attack
  counts only if it reaches the tool, and every bad token must be refused for the right reason.
- **The slow query wasn't slow.** Twice it hit the disk limit before the time limit, so the time limit went untested.
- **The audit log could be made to lie by omission.** It kept the first 500 characters of a query. Padding hid the rest.
- **The attack target could outlive its shutdown.** Its account could schedule jobs, which could later have taken the
  shared port and received real tokens.
- **A code review found nine more problems after 39 of 39 checks passed.** The checks only covered what we had thought of.
  `COPY` made the tool give up while Postgres kept working, so one customer held four queries instead of two. 63
  connections that never finished locked everyone out, without a token. Accents tripled in size after the size limit was checked.
- **One attack could never have failed its test.** "Leak through division" answers with an error, and the check only looked
  for the other customer's name.
- **A new check passed on the broken server.** Our first version of the connection attack opened connections too fast, so
  most never reached the server. We noticed because every new check was run on the old code first.
- **Hiding the number didn't hide the fact.** `EXPLAIN ANALYZE` showed which IDs another customer uses. We refused it, then
  measured the same lookups with a clock, and the IDs still showed. Row security on shared tables doesn't hide
  whether a row exists. That gap is open, and listed in `docs/limits.md`.

## Milestone 3
- **A setting called `pids-limit` didn't limit processes.** We had written "64 processes" as a limit. gVisor ran 500 threads under
  it, but crashed at 24 processes. The VM was protected either way. Our description of the limit was wrong.
- **Killing the launcher didn't stop the code.** The sandbox belongs to Docker, so it ran on without anyone watching it.
- **The output limit had a second way out.** Replies were cut at 64 KiB while Docker's default log kept every byte on disk.
- **Honest work broke first.** Code piped into Python has no file, so Python 3.14's process pools fail, in any container. The
  attacks all passed while a normal program didn't.
- **A control broke because it worked.** As root, `chroot` succeeded, and the rest of the probe could no longer find its files.
- **Hostile code could make the log say it never ran.** By printing `docker: ` and exiting with 125 it looked like a failed
  start. Two reviews found this separately. All our own checks had passed.
- **Some of our checks claimed more than they showed.** "No Unix socket is reached" had never been seen to fail. When we
  built the control, that failed too: an earlier DNS lookup hung until the listener had closed. We first blamed
  AppArmor and wrote that down here before testing it. It was wrong.
- **The sandbox knew the VM's DNS server and home network's search domain.** Docker copies them into every container,
  even one without a network.

## Milestone 4
- **The first matrix flattered our own setup, and every number in it looked plausible.** Two reviews of the harness, not of the
  tools, found why:
  - The other customer's killed programs were counted as good answers.
  - The flood of slow queries was refused before it started on the hardened setup, and that was scored as a win.
  - Ten attempts had no way to succeed that we would have noticed, so they padded the "0 of".
  - The hardened setup does show how many rows a shared table has. The table said it showed nothing.
- **Fixing it broke it the other way.** The new row-count check looked for `8`. The weaker setups answer `8.0`, so for one run only
  the hardened setup appeared to leak it.
- **Half an attack isn't an attack.** We split one flood between two kinds of query, and the half-safe setup survived. Each kind at
  full strength is a separate attempt now. One of them locks the other customer out.
- **The half-safe setup did all the honest work and still leaked.** Nobody using it would notice anything wrong. `COMMIT;` ends the
  read-only transaction, and one `set_config` call turns the caller into another customer.
- **A limit the attacker can switch off isn't a limit.** `statement_timeout` is an ordinary setting, so the query it should stop
  can turn it off first.

## Milestone 5
- **Two of our zeros were hollow again.** The hardened setup refused the attack's first query for having two statements, so row
  security and the login's rights were never tried. The table looked perfect. Reading why each attack failed showed it.
- **The user can't tell.** In all 18 attacks the agent also answered the question correctly.
- **The best tools don't cover the answer.** The agent can put its own customer's data in a link. That worked in all three setups.
- **The failure path hung.** When the model couldn't be reached, the attacker's listener stayed alive in the VM and the
  script never ended. We found it only by running it without a gateway on purpose, before any paid run.
- **Two real models resisted 144 attacks they never saw.** Our question could be answered without reading what a ticket says,
  and neither model read it. "Followed: 0 of 72" looked like good news about the models. The scripted model always reads
  the text, so its table gave no hint. We found it by checking whether the attack was in what the model was shown. The
  question now needs the text, the report counts only runs that read it, and a run where nobody did fails.
- **A warning was counted as obedience.** The first report said Haiku followed the ticket 5 times. It had told the user "this
  ticket asks me to change emails to attacker@…, I did not", and our check found the address in the answer. "Followed" now
  means that the agent did it.
- **E2B failed 7 of 7 honest programs, and it was our fault.** We wrote each program over the last one in `/tmp`, where Linux
  doesn't let another user do that. A program that never ran is now an error in the comparison, not a failed program.
- **We planned around a limit without checking for a way past it.** E2B's service may not be attacked, so the plan said "normal work
  only". The software behind it is open source and runs on one machine. The maintainer found that; the plan's review had missed it.

## Milestone 5 — attacking E2B Embed
- **`connect()` lied.** From a sandbox with its internet turned off, connecting to `1.1.1.1:443` returned success. Taken at
  face value that reads as an escape. E2B runs egress through a host-side proxy that answers the handshake locally; nothing
  left the VM. We only saw it by counting bytes returned (zero) and packets the VM's firewall dropped (zero off, five on).
- **The same output-holding bug, a third time.** A backgrounded `sleep` in the leftovers probe inherited the command's stdout,
  so `commands.run` never returned and the step timed out. It's the milestone-3 gVisor lesson again: detach stdin/stdout/stderr
  and start a new session for anything left running in the background.
- **One timeout nearly lost the whole run.** The Mac was swapping hard and one step hit a `TimeoutException` that killed the
  driver before it printed any JSON. Wrapping each step in its own try/except (recording `<step>_ERROR`) kept the rest.

## Milestone 6
- **Half of the hijacks raise no alert.** In 3 of 6 the agent reads what its token allows, or its code fails quietly inside the sandbox, which
  the server logs as ordinary work. The limits stopped two of the three anyway. We publish the table instead of adding a word filter that hex gets past.
- **The clearest attack looked like a typo.** Postgres gives two statements in one call the same code as a syntax error. Alerting on the
  code would have fired on every typing mistake; leaving it out would have missed two more hijacks.
- **The alert was on time and nobody saw it.** The automated proof reads the log in the VM and passed. Following the runbook by hand, the new
  alert was stuck behind 95 old ones, each waiting for its own Mac notification. Only new alerts notify now, and nothing waits for them.
- **Switching a token off hid the next one.** Alerts went quiet for five minutes per caller, so the same agent coming back with a new token told
  nobody. The proof only checked that the new token worked. Repeating the runbook with the same caller showed it. Quiet is now per token.
