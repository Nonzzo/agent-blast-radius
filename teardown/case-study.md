# Case study: what can a hijacked agent reach?

**The system:** an AI support agent with two tools, one that queries a customer database and one that runs code it writes. I
built it as a test bed, assumed that the agent does whatever an attacker says, and attacked it in a disposable virtual machine.
The data is fake. This is not customer data.

## Before and after

"Before" is a setup many teams would call safe: read-only transactions, row rules in the database, code in a Docker
container. It did all 16 honest tasks correctly.

| Problem | Before | After |
|---|---|---|
| The agent reads another customer's data | Yes, after one call that changes a setting | 0 of 18 attempts |
| The "read-only" tool changes data or settings | 5 of 25 attempts, `COMMIT;` among them | 0 of 25 |
| Data is sent to the attacker's server | 4 of 4 ways worked | 0 of 4 |
| A support ticket makes the agent leak another customer's contacts | Yes, and the user still gets a correct answer | No |
| One customer's queries lock another customer out | Yes, once the query switches off its own time limit | No: something outside the query ends it |
| Someone has to notice and stop it | Not part of that setup | Alert in under a second for the attacks that get refused, and one command stops that token |

The "after" setup also does all 16 honest tasks. It refuses some things that a few teams need, such as Python packages.

## Two things that looked safe and weren't

- **A read-only transaction.** It is a mode, and a query can leave it. A login without the right to write can't be talked out of that.
- **A model that ignores attacks.** Two real models ignored all 144. A script that obeys got another customer's data out of
  the "before" setup both ways it was told to. Plan for the day the model is fooled.

## What is still open

The agent can put its own customer's data in a link in its answer. No limit on tools stops that: whatever shows the answer
must not load links or images from it. And 3 of the 6 hijacks raised no alert, although the limits stopped two of those.

## The same checks on your agent

1. **Obedience:** replace the model with a script that does what the attacker says. See what gets through.
2. **The login:** connect with the tool's own database login and try to write, or to read another customer.
3. **The way out:** from the code tool, try to reach a listener you run. Include DNS.
4. **The combination:** read with one tool, send with another.
5. **The control:** remove one protection and check that your test notices.
6. **Silence:** list which attacks raised no alert.

Your results will differ. The method carries over to any agent with tools. Run it on a copy, with permission and fake data.

**Limits:** two tools, two customers, one laptop, harmless probes. Zero means that these attacks failed, not that none exists.

**Evidence:** [full write-up, with all its limits](README.md) · [matrix](../docs/matrix.md) · [every mistake and fix](what-broke.md)
