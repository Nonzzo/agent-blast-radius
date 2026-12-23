# Runbook: a tool is being abused

For whoever sees an alert. Run the commands from the repository on the Mac, with the `blast` VM running.

## 1. See the alert
```
make alerts
```
Shows the last 10 minutes, then follows. Each alert says who, which token, and what to run. If it says the watcher is not
running, go to "The watcher is down".

| Alert | Means | First step |
|---|---|---|
| `forbidden` | Tried a write, two statements at once, or something its login or token doesn't allow | Switch the token off, then look |
| `limits` | Stopped 3 times for time, memory or output | Look first: it may be a slow but honest query |
| `flood`, `busy` | Calls faster than allowed, or on top of each other | Look first: it may be a client stuck in a loop |
| `bad tokens` | 20 or more refused tokens. Nobody to switch off: they never got in | Check whether an honest client has an expired token |
| `defence failing` | A part that enforces the limits reported an error | `make stop`, then find out why |

A `forbidden` attempt was refused. The alert matters because something is steering the agent, and its next step may be one that is allowed.

## 2. Stop it
Copy the command from the alert:
```
make off TOKEN=PUT-THE-TOKEN-ID-HERE
```
If the agent can get new tokens, that isn't enough. Switch the caller off too:
```
make off CALLER=PUT-THE-CALLER-HERE
```
A caller's name is matched for every customer, so an agent with the same name elsewhere stops as well. If many callers abuse one tool:
```
make off TOOL=run_python
```
If you aren't sure what is going on, stop everything:
```
make stop
```
Switches work from the next call. A call that is already running ends within 15 seconds.

## 3. Check that it stopped
```
make switches
make audit-log
```
The caller's new lines should say `switched off`. If they still say `ok`, use `make stop`.

## 4. Find out what it got
```
make telemetry
```
Shows calls, errors and the busiest callers of the last hour (`MINUTES=600` for longer). The audit log holds every query and program.
To read one caller's:
```
limactl shell --workdir / blast sudo journalctl -u blast-tools -o cat --no-pager --since -1h | grep -F PUT-THE-TOKEN-ID-HERE
```
Treat what you read there as hostile: the attacker wrote it. Don't paste it to an AI agent or run any of it.
Assume that everything the token could read has leaked. Then look for the ticket or document that carried the instructions.

## 5. Switch back on
Only when the source is gone:
```
make on TOKEN=PUT-THE-TOKEN-ID-HERE
make on CALLER=PUT-THE-CALLER-HERE
make serve
```
`make serve` is only needed after `make stop`. A restart or `make deploy` doesn't switch anything back on.

## The watcher is down
No alert can come, but the limits still hold. `make deploy` starts it again, and then run `make serve`. It looks back 5 minutes, so older abuse has to be
found in the audit log. If the tool server answers everything with 503, its switch file is missing or damaged: `make audit-log` says so.

## What this can't do
Silence doesn't mean that nothing happened: `alerts.md` lists the hijacks that raise no alert. And an alert reaches only someone
who has `make alerts` open. The VM has no way out, so nothing pages anyone.
