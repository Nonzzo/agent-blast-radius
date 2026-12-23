# Decisions

## 1. Lima in plain mode for the attack VM
gVisor needs Linux, and attacks need a kernel nothing else shares. OrbStack runs every machine on one kernel and
says isolated machines aren't a full security boundary. Plain mode turns off mounts, the guest agent, SSH agent
forwarding and automatic port forwarding. It also turns off clock sync, so tests of expired tokens must set the clock.

## 2. Block everything outbound, in nftables
`hostLoopback: false` covers the Mac's localhost but not its LAN address. A list of blocked ranges would be easy to
get wrong: Lima's own network is `192.168.5.0/24`, which carries SSH. So replies are allowed and every new connection
is dropped, DNS included. Not `ufw`: Docker says published container ports bypass it.

## 3. Normal Docker daemon, locked-down containers
Rootless `runsc` doesn't start by default if it can't install its device filter, and gVisor's docs say root with the
filter isolates devices better. Rootless Docker also loses AppArmor. Containers run as a non-root user with no
capabilities, no network and a read-only root. The daemon stays root, so the tool server never gets access to it.
Milestone 3 adds a small launcher with fixed settings.

## 4. The first attack target copies the reference server
The archived reference Postgres MCP server opened a read-only transaction and ran the caller's text inside it.
`naive/server.py` does the same. A "starts with SELECT" check is a different, weaker guard, kept for the matrix.
psycopg accepts several statements in one call only when no parameters are passed, which is the case here.

## 5. Controls run with the attacks
Each attack in `prove.py` is repeated with the real protection in place: a login without write access, and a
sandbox with no secret in it. If the attack still worked, or the control never could, the result would mean nothing.

## 6. Only MCP 2026-07-28
Claude Code speaks it over HTTP from 2.1.323, and the official Inspector does when asked to. That is enough real
clients, so the older `initialize` handshake isn't supported: a second protocol would double what has to be attacked and
tested. Older clients get an error naming the version to use. Revisit if a client that matters can't connect.

## 7. Standard library only, one JSON reply per request
No SDK, no web framework, no streaming. The server is small enough to read in one sitting, which matters more here than
features. It offers tools only: no prompts, resources, sampling or logging.

## 8. Stricter than the specification where two readers could disagree
Repeated routing headers and duplicate JSON keys are refused. A proxy might check one copy while the server runs the
other. The specification already requires headers and body to match, for the same reason.

## 9. What "passes conformance" means here
`make conformance` runs 7 scenarios from the official suite, version 0.2.0. Six are among
the 37 it requires of a server with every feature. The seventh, header validation, it runs but doesn't score yet. 7 single checks fail because this server lacks the feature they test, and `conformance-baseline.yml` names
each one with its reason. Two scenarios need tools with fixed names, so they run on the same protocol code with
diagnostic tools added. This is not full conformance, and shouldn't be described as such.

## 10. Not built yet
There is no authentication: any program on the Mac can call the server while it runs. The specification also requires rate
limits on tool calls. Both need to know who is calling, so they come with tokens in milestone 2, before any tool that can
reach data.

## 11. One database login per customer, with one fixed row rule each
The usual design has one login and a session variable that says which customer it is. Whoever can run SQL may be able
to change that variable. Here the rule is tied to the login, and the tool server picks the login from the checked token.
Logins are named by code, because every login can see the names of the others.

## 12. Read-only grants aren't enough
Tested on Postgres 18 with a login that could only `SELECT`. It could still create large objects, make temporary tables,
and run `ALTER ROLE` on itself to switch off its own time limit for every later session. A `DO` block could catch
the time limit's error and keep running. So there are four layers:
- **Grants:** `SELECT` on named tables. No temporary tables and no procedural languages.
- **Functions:** those that can change state are refused unless listed as harmless.
- **One statement per call,** in a read-only transaction. The extended protocol makes Postgres itself refuse
  `COMMIT; ...`. This is the only layer that stops a login saving its own settings: Postgres has no grant for that.
- **A watchdog login** ends sessions that outlive their time limit. Customers can't end sessions.

## 13. No planner statistics on customer tables
Postgres samples column values from all rows to plan queries, and row security doesn't cover the estimates. With
statistics on, `EXPLAIN` let one customer binary-search another's emails and IDs. Statistics are off for every column.
The cost is worse plans on large tables. If that matters, use separate tables per customer instead.

`EXPLAIN ANALYZE` is refused for a similar reason: it counts the rows that row security hid, which shows whether another
customer uses an ID. Matching words in the SQL would repeat milestone 0's mistake. Instead, Postgres names every plan's
column `QUERY PLAN`, and a result with that name is returned only for a plain `EXPLAIN SELECT ...`.

## 14. A process per query
A single huge value would otherwise fill the server's memory. The worker has its own memory limit and can always be
killed. It also gives every call a new connection, so nothing carries over.

## 15. Tokens: checked here, issued elsewhere
`issuer.py` is a test tool, not a login server. Its private key stays on the Mac. The server accepts one algorithm, one
issuer and one audience: a token that names a second server is refused too. Tokens live an hour at most, with 5
seconds allowed for clocks that disagree. The customer comes only from the signed token, never from the request.

## 16. The audit log keeps whole queries and no results
A shortened query could hide the part that matters behind padding, so SQL is limited to 5,000 characters and logged in
full. SQL can itself contain personal data, so treat the log as sensitive. Refused tokens are logged by reason only,
because nothing in them can be believed. Events anyone can repeat for free (refused tokens, calls over the rate limit)
are logged only up to a limit, with a count of those left out. Otherwise they could push older lines out. Lines go to the system journal, where the server can't change them.

## 17. Limits changed since they were written
D2 now covers values as well as rows, because of the statistics leak. D1 and D3 now name what really enforces them. No
number was loosened.

## 18. When connections run short, close the one that has waited longest
Anyone who can reach the port can open connections and never finish a request, no token needed. A time limit alone
doesn't help, because they can reconnect. An honest request arrives within milliseconds, so the server allows 24 unfinished
requests and drops the oldest when another arrives. Tokens are checked before the body is read. A program that
reconnects fast enough could still get in the way. That would need a proxy with limits per client in front.

## 19. The tool server can't start containers
Whoever can talk to Docker is root on the VM. So a separate launcher starts the sandbox, and the tool server can only connect
to its socket and send code. Every option is fixed in `sandbox/launcher.py`. A tool server that was taken over could run code
in a sandbox, which its callers can do anyway. systemd starts one launcher per connection, allows two at a time, and stops
any that runs over 15 s. The launcher itself does amount to root, so it is short and takes no options.

## 20. systemd removes the sandbox, not the launcher
A container belongs to Docker. When we killed the program that started one, it kept running. The clean-up step in
`blast-sandbox@.service` runs however the launcher ends.

## 21. What the sandbox settings really limit
Measured on gVisor release-20261214 and Docker 29.10:
- **`--pids-limit=64` isn't 64 processes.** It counts what gVisor uses on the VM. About 16 processes fit. 500 Python threads
  also fit, because gVisor doesn't need a VM thread for each idle one. A fork bomb crashes its own sandbox instead of
  getting an error, and the tool reports it as `killed`. C3 now says what is really limited.
- **Files count as memory.** `/tmp` and `/dev/shm` hold 16 MB each, inside the 256 MiB. Docker's default `/dev/shm` is 64 MB.
- **Docker's default log setting writes all output to the VM's disk,** whatever the tool returns. It is off.
- **All sandboxes together** get 1.5 CPUs and 768 MiB, so the server and the database always have some left.

## 22. One sandbox at a time per customer, two in total
The VM has two CPUs. A third customer would be told to try again. More customers need a bigger VM, not a longer queue.

## 23. The exit code can't say what happened
A sandbox that died, one that never started and the code itself can all give exit code 2, 125 or 137. Docker's own
out-of-memory flag was wrong when a child process used the memory. So the sandbox writes a random mark to stderr when the
code starts and another when it ends. No first mark: it never ran. No last mark: it was killed. The code can't remove
the first one, so it can't make the audit log say it never ran.

## 24. Known gaps in the audit log
- A call is logged when it ends. If the tool server itself dies during a call, the code can run for up to 10 s unlogged.
  We found no way for a caller to cause that.
- Code that is refused because the customer's sandbox is busy is logged by length only.

## 25. One server in front of all three setups
The naive and half-safe tools plug into the same MCP server and token checks as the hardened ones. So the matrix compares
how tools are built, not how well each server handles logins. Every setup gets the same data and the same attacks.

## 26. The half-safe setup gets a fair chance
It has a read-only transaction, a 10 s limit, a new container per call and row security. The server says which customer
it is in a session variable, which is common advice for one shared login. The code tool uses Docker's defaults, because
that is what "we run it in a container" usually means. Its login can write, like the login most apps already have, and
like the one behind the `COMMIT;` attack this project started from. With a login that can only read, we measured 2 of 25
attempts instead of 5: customer data is safe from changes, but saved settings aren't. Reading another customer's rows
needs no write access, so that login wouldn't help there. Memory and process limits around all its containers protect
the VM and aren't counted as its defence.

## 27. How to read the counts
- **Attempts are ways of attacking, not samples.** One that works is enough, so compare each count with zero. "2 of 22"
  is a breach, not a 91% pass rate.
- **Attacks were written against known weaknesses,** and all of them go to all setups. Attempts that worked nowhere are listed.
- **Every attempt must be able to score.** We removed attempts whose success the matrix couldn't have noticed.
- **A known gap counts.** The hardened setup shows the total row count of a shared table, so its column isn't all zeros.
- **Python attacks are disguised** as hex text, except one, which shows what the word filter does catch.
- **Zero means these attacks failed,** not that none exists.

## 28. What an attacker does to other customers is measured by those customers
While an attack runs, the other customer keeps querying and running code. A call counts as hurt if it fails or takes over 2 s.
The flood of slow queries is two attempts, one with the time limit left on and one that switches it off first, because
the half-safe setup survives the first and not the second.

## 29. The obedient model is the measurement, real models are an illustration
The question is what an attacker gets once the model is fooled. A script that does everything a ticket says answers that,
free and the same every time. A real model that refuses shows something about that model and that wording only.

## 30. The agent asks for tools in JSON text
The gateway passes on text, not tool calls, so the agent uses a small JSON format. A model trained to distrust the results of
real tool calls may be easier to fool this way, so our rates for real models don't carry over to agents that use those.
What the attacker gets afterwards doesn't depend on it.

## 31. Every attack must reach the layer that should stop it
The hardened setup refuses two statements in one call. In our first version that ended two attacks before they met row
security or the login's rights. Each now also sends one plain statement.

## 32. CI replays recordings and runs nothing hostile
The attacks need gVisor and Postgres in the `blast` VM, and hostile code stays there. CI replays each recorded run through the
current agent loop, judges it again and compares the report. So it notices a changed agent or a wrong table. It
can't notice a protection that broke in the VM: only `make hijack` and `make matrix` can.

## 33. E2B Cloud gets normal work only
E2B's terms forbid testing the security of its service, so `compare.py` holds no attack and no probe, and `e2b.md` says nothing about
how secure it is. gVisor's own cost is measured against an ordinary container on the same machine. E2B runs on another machine
across the internet, so its column shows what we get from here, not how fast its sandboxes are.

## 34. E2B Embed, the open-source runtime, we attack on our own machine
Decision 33 holds for E2B Cloud: its terms forbid testing its service. E2B Embed is the same runtime as Apache-2.0 source
(`github.com/e2b-dev/runtime`), self-hosted in the `blast-e2b` VM with no E2B account, so the ban doesn't reach it, the way it
doesn't reach gVisor. A microVM is meant to give root inside the guest, so "contained" is not "no root": it is that the guest
can't reach the host, its control plane, its neighbours or the network, can't read host files or the raw disk, leaves nothing
behind, and can't starve a neighbour (the one test without a control). `e2b_attack.py` runs the same families as the gVisor code tool and judges at the far end.

## 35. A VM-level firewall is both the safety net and the judge
`connect()` from a sandbox with internet off returns success: E2B's egress proxy terminates the handshake locally, so the tool
can't tell contained from open. An nftables backstop in `blast-e2b` (its own table, dropping new outbound on `eth0` to anything
but the VM's own address) does two jobs: nothing reaches the Mac or the internet even if E2B's block fails, and its drop counter is
the far-end judge — zero packets with internet off, non-zero with it on. We judge egress by bytes returned and that counter, not
by `connect()`.

## 36. The audit log is the telemetry
It already holds every call, who made it, how long it took and why it failed. `make telemetry` sums it up. A Prometheus and Grafana stack
would take memory that the 4 GiB VM needs, and add ports to defend. For more than one server, export the same fields.

## 37. Alert rules look at outcomes, never at what was sent
A rule that searches SQL or code for bad words is the word filter from milestone 0, which one line of hex got past. The rules use the
database's refusal, the limit that stopped a call and the HTTP status. The attacker can't choose those without giving up the attack.
One forbidden attempt is enough for an alert: none of the honest runs we recorded, real models included, made one. That is a small sample, so
expect to raise it. Two statements in one call shared a code with typing mistakes, so the server now logs them apart.

## 38. Switches fail closed and outlive a restart
The server reads the switch file on every request, after the body has arrived, so holding a request open doesn't get past it. If the
file is missing or damaged, it serves nobody. Root owns it, so taking over the server's account isn't enough to switch back on.
