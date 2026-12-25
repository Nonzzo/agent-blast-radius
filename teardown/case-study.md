# Case study: what can a hijacked agent reach?

The agent answers support questions using two tools: one queries a customer database, the other runs code the agent writes. I built
it as a test bed, assumed an attacker controls the agent, and attacked it in a throwaway VM. All data is fake.

## Before and after

The "before" version uses read-only transactions, row rules in the database and a Docker container for code. It completed all
16 normal tasks and looked safe.

| Problem | Before | After |
|---|---|---|
| The agent reads another customer's data | Possible after changing one session setting | 0 of 18 attacks |
| The read-only tool changes data or settings | 5 of 25 attacks | 0 of 25 |
| Data is sent to the attacker's server | All 4 methods worked | 0 of 4 |
| A support ticket makes the agent leak another customer's contacts | Yes, and the user still gets a correct answer | No |
| One customer's slow queries lock out another customer | Yes, by turning off the time limit | No |
| Detection and response | Not included | Refused attacks raise an alert in under a second, and one command switches the token off |

The "after" version also completes all 16 tasks. It gives each customer a separate database login that can only read, and runs code
in a new gVisor sandbox with no network. The trade-off is that code can't use Python packages or call other services.

## What I'd tell a team doing this

A read-only transaction is a mode that a query can leave. Give the tool a login that has no write access.

Don't count on the model to refuse. Two real models ignored all 144 attacks I gave them, but a script that follows the
attacker's instructions got another customer's data out of the "before" version both ways I tried.

## Still open

The agent can put its own customer's data in a link in its reply. The app that shows the reply must not load links or images
from it. Also, three of the six ticket attacks raised no alert. Two of those were stopped anyway.

## The same checks on your agent

1. Replace the model with a script that does what an attacker says, and see what gets through.
2. Log in with the tool's own database account and try to write, or to read another customer's rows.
3. From the code tool, try to reach a listener you control, including over DNS.
4. Read something with one tool and try to send it out with another.
5. Remove one protection and check that your tests notice.
6. List the attacks that raised no alert.

Do this on a copy, with permission and fake data.

I tested two tools and two customers on one laptop, with harmless probes. The [full write-up](README.md) covers the limits,
the [matrix](../docs/matrix.md) has every attack, and [what broke](what-broke.md) has the mistakes.
