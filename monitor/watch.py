"""Reads the audit log as it is written and raises an alert when a tool is being abused.

Runs in the VM as blast-alerts.service, apart from the tool server, and writes to its own journal.
The SQL and code in the audit log come from the attacker. No rule looks at them and no alert repeats them.
"""

import json
import re
import subprocess
import sys
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime

WINDOW = 300  # seconds events are counted over, and how long the same alert about the same token then stays quiet
SAFE = re.compile(r"[A-Za-z0-9@._:-]{1,200}")  # what may go into a command that someone will paste

FORBIDDEN = {"42501", "25006", "25001", "two statements", "plan refused", "unsupported"}
TOO_MUCH = {"57014", "killed", "53200", "53400", "worker died"}


@dataclass(frozen=True)
class Rule:
    name: str
    meaning: str
    threshold: int
    matches: Callable[[dict], bool]
    per_caller: bool = True
    switch_off: bool = True  # False where switching off one token is the wrong fix, so the alert points to the runbook


# Honest work met none of the first kind in any recorded run, so one is enough. See docs/decisions.md, 37.
RULES = (
    Rule("forbidden", "tried something the database or its token doesn't allow", 1,
         lambda e: e.get("reason") in FORBIDDEN or (e.get("status") == 403 and "needs the scope" in str(e.get("reason")))),
    Rule("limits", "keeps being stopped for using too much time, memory or output", 3,
         lambda e: e.get("reason") in TOO_MUCH or e.get("stopped") is not None),
    Rule("flood", "sends calls faster than allowed", 3, lambda e: e.get("status") == 429),
    Rule("busy", "the customer's calls keep piling up while earlier ones still run", 20,
         lambda e: e.get("reason") == "busy", switch_off=False),
    Rule("bad tokens", "many refused tokens: someone may be guessing or replaying them", 20,
         lambda e: e.get("status") == 401 and "caller" not in e, per_caller=False),
    Rule("defence failing", "a part that enforces the limits reported an error", 1,
         lambda e: "watchdog" in e or e.get("status") in (500, 503) or e.get("reason") in ("sandbox failed", "answer lost"),
         per_caller=False, switch_off=False),
)


class Watch:
    """Takes audit entries in order. Time comes from the entries, so a log can be replayed."""

    def __init__(self, rules: tuple[Rule, ...] = RULES):
        self.rules = rules
        self.seen: dict[tuple, deque[tuple[float, int]]] = {}
        self.quiet_until: dict[tuple, float] = {}

    def add(self, entry: dict) -> list[dict]:
        now = datetime.fromisoformat(entry["time"]).timestamp()
        self.forget(now)
        alerts = []
        for rule in self.rules:
            if not rule.matches(entry):
                continue
            key = (rule.name, *((entry.get("customer"), entry.get("caller")) if rule.per_caller else ()))
            events = self.seen.setdefault(key, deque(maxlen=1000))
            events.append((now, 1 + entry.get("similar_not_logged", 0)))
            count = sum(weight for _, weight in events)
            # Counted per caller, so that using many tokens doesn't hide anything. Quiet per token: after one is switched
            # off, the same caller coming back with another is news.
            quiet = (*key, entry.get("token_id") if rule.per_caller else None)
            if count >= rule.threshold and quiet not in self.quiet_until:
                self.quiet_until[quiet] = now + WINDOW
                alerts.append(alert(rule, entry, count))
        return alerts

    def forget(self, now: float) -> None:
        for key, events in list(self.seen.items()):
            while events and events[0][0] <= now - WINDOW:
                events.popleft()
            if not events:
                del self.seen[key]
        self.quiet_until = {key: until for key, until in self.quiet_until.items() if until > now}


def alert(rule: Rule, entry: dict, count: int) -> dict:
    about = {name: entry.get(name) for name in ("caller", "customer", "token_id", "tool")} if rule.per_caller else {}
    token = str(entry.get("token_id"))
    do = f"make off TOKEN={token}" if rule.switch_off and rule.per_caller and SAFE.fullmatch(token) else "see docs/runbook.md"
    return {"alert": 1, "time": entry["time"], "rule": rule.name, "meaning": rule.meaning, "count": count, **about, "do": do}


def entries(lines: Iterator[str]) -> Iterator[dict]:
    """systemd's own messages about the service share the log, and are skipped."""
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("audit") == 1:
            yield entry


def main() -> int:
    # Starting a little in the past: what happened while this was down is still noticed, at the cost of a repeated alert.
    follow = subprocess.Popen(["journalctl", "--unit=blast-tools", "--output=cat", "--follow", "--lines=all",
                               f"--since=-{WINDOW}s"], stdout=subprocess.PIPE, encoding="utf-8", errors="replace")
    watch = Watch()
    for entry in entries(follow.stdout):
        for found in watch.add(entry):
            print(json.dumps(found), flush=True)
    return 1  # following never ends by itself; systemd starts this again


if __name__ == "__main__":
    sys.exit(main())
