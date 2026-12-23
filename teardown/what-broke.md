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
