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
