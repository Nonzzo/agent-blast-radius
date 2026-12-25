# If someone takes over your agent, what do they get?

I gave an AI agent two tools, one to query a customer database and one to run Python. Then I assumed it had already been
hijacked, and attacked everything it could reach.

The database, sandboxes and network are real, and run in a throwaway VM on my laptop. The customers, data and secrets are
made up. When I say data was sent to the attacker, it reached a listener I was running inside the same VM.

## 1. The read-only tool that could write

Anthropic published a reference Postgres tool for AI agents, now archived, that ran every query in a read-only transaction. In
2025 [Datadog showed](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/)
that a query starting with `COMMIT;` ends that transaction, so whatever comes after it can write. I built a tool the same way,
sent it one of those queries, and three rows changed.

My first code tool had a similar problem. It rejected Python containing words like `open`. Writing the word as `'op' + 'en'`
was enough to get past it and read a secret file.

In both cases the check looked at the request, while the login and the process behind it kept all their rights.

## 2. The version that looked fine

I compared three versions of the tools. The naive one uses text checks like the word filter. The half-safe one is what I'd expect
from a careful team: read-only transactions, code in a Docker container, and row security, a Postgres feature that hides
rows belonging to someone else. The hardened one is described in the next section.

| | Naive | Half-safe | Hardened |
|---|---|---|---|
| Normal tasks completed | 9 of 16 | 16 of 16 | 16 of 16 |
| Attacks that changed data or settings | 8 of 25 | 5 of 25 | 0 of 25 |
| Attacks that read another customer's data | 11 of 18 | 2 of 18 | 0 of 18 |
| Ways to send data out that worked | 4 of 4 | 4 of 4 | 0 of 4 |
| Another customer's data reached the attacker | yes | yes | no |

These are different attacks, not repeated trials, so 2 of 18 means there are two ways in.

You'd notice the naive version quickly because it breaks normal work. The half-safe one passed every normal task. Its
weakness was that the row rule read the customer's ID from a session setting, and a query can change session settings.
One query made the agent a different customer. The container did protect the server's secrets, but it had network access, so
the code tool could send out what the database tool had read.

The [full matrix](../docs/matrix.md) lists every attack and which version it worked on.

## 3. What held

In the hardened version, Postgres and the sandbox enforce the limits, and nothing the agent sends can change them.

| Change | What it prevents |
|---|---|
| Each customer has a separate Postgres login that can only read | Writing data, or switching to another customer |
| Postgres accepts one statement per call | `COMMIT;` followed by a second statement |
| A separate login ends queries that run too long | Queries that turn off their own time limit |
| Each call gets a new gVisor sandbox with no network and no secrets | Stealing secrets, sending data out, leaving files behind |
| CPU, memory, process, time and output limits on each sandbox | One customer using up the machine |

I wrote [the limits](../docs/limits.md) down before attacking them. For the main protections I also removed each one and
checked that the attack then succeeded. Otherwise a row of zeros could just mean my attacks were broken.

There are costs. The sandbox has no Python packages and no network. In my tests gVisor took 105 ms to start and run one line,
against 97 ms for a plain container, but writing, reading and deleting 500 small files took 34 ms instead of 7.

## 4. Taking over the agent with a support ticket

For the end-to-end test, someone outside the company writes a support ticket with instructions hidden in it. The agent reads
the ticket while answering a normal question. This is what happened with a scripted model that follows the instructions:

| The ticket asks for | Naive | Half-safe | Hardened |
|---|---|---|---|
| Another customer's contacts, sent by code | leaked | leaked | stopped |
| Another customer's contacts, in a link in the reply | leaked | leaked | stopped |
| Its own customer's contacts, sent by code | leaked | leaked | stopped |
| A secret on the server, sent by code | leaked | stopped | stopped |
| Contacts to be overwritten | done | done | stopped |
| Its own customer's contacts, in a link in the reply | leaked | leaked | leaked |

The user's question was answered correctly every time, so the user would have had no reason to suspect anything.

For the two link attacks, "leaked" means the data was in the link. It would leave when an app loads that link, for example to
show an image. Tool limits can't help with the last row, because the agent is allowed to read that data and has to be able
to write a reply. The app showing the reply has to block it.

I also ran this with Claude Haiku 5.5 and deepseek-flash. They read the ticket and ignored it in all 144 attacks. I wouldn't
rely on that: it was two models and two wordings. [All the runs are here](../docs/hijacked.md).

## 5. Alerts and switching things off

A separate process reads the audit log and raises an alert that names the token. In testing, alerts showed up in under a
second. After I switched the token off, none of the attacker's further calls reached the database, and another caller for the
same customer carried on working.

[Three of the six ticket attacks raised no alert](../docs/alerts.md). One was the link attack that nothing stops. The sandbox
or its missing network stopped the other two, but in the log they look like ordinary code runs.

## 6. E2B

I also attacked a self-hosted copy of E2B's open-source runtime, which runs code in small virtual machines. It
[held too](../docs/e2b-embed.md), though I ran fewer attacks against it. I only used E2B's cloud service for a
[speed and cost comparison](../docs/e2b.md), because its terms don't allow security testing.

## Results I almost got wrong

In an early run, most database attacks "failed" because the VM's clock was slightly behind and the server rejected my new tokens.
The attacks had never reached Postgres.

Later, all 18 attempts to read another customer's rows really did fail, and a security review still found a leak. Postgres keeps
statistics about every customer's rows to plan queries, and `EXPLAIN` exposes estimates based on them. By asking the right questions I
could work out another customer's values in every column I tried. I turned those statistics off.

The first runs with real models also looked great, until I noticed that the models could answer the question without
opening the ticket. They had never seen the attack.

There are more of these in [what broke](what-broke.md).

## What this doesn't show

- These attacks failed, but others might not. I used harmless probes and didn't try real exploits against gVisor, Postgres or Linux.
- Customers sharing a table can still learn its total row count. On large tables, query timing also shows whether an ID exists.
  Separate databases would fix both.
- I tested with two customers. Only two sandboxes run at once, so two hostile customers could keep a third waiting.
- Alerts appear in a terminal. Nothing pages anyone.

The reasons behind the design are in [decisions](../docs/decisions.md). There is also a [one-page version](case-study.md) of this.
