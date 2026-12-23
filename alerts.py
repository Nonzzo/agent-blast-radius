"""Follow the alerts from the VM, with a notification on the Mac for each new one. Ctrl-C to stop.

Starts with the last 10 minutes. Says so when the watcher in the VM isn't running: silence would look like safety.
"""

import json
import subprocess
import sys
import time
from datetime import datetime

from prove import VM, vm

NOTIFY = "on run argv\ndisplay notification (item 1 of argv) with title \"agent-blast-radius\"\nend run"


def show(line: str) -> str | None:
    """json.dumps keeps control characters in a name from reaching the terminal."""
    if not line.startswith('{"alert"'):
        return None
    alert = json.loads(line)
    who = f"  caller {json.dumps(alert['caller'])}  token {json.dumps(alert['token_id'])}" if "caller" in alert else ""
    return f"{alert['time'][:19]}Z  ALERT {alert['rule']}: {alert['meaning']}{who}\n    -> {alert['do']}"


def fresh(alert: dict, now: float) -> bool:
    """Not for the older ones shown at the start: there can be many."""
    return now - datetime.fromisoformat(alert["time"]).timestamp() < 30


def main() -> int:
    if vm("systemctl", "is-active", "--quiet", "blast-alerts").returncode:
        print("The watcher is NOT running, so no alert can come. Start it with: make deploy")
        return 1
    print("watching", flush=True)
    command = ["limactl", "shell", "--workdir", "/", VM, "sudo", "journalctl", "-u", "blast-alerts", "-o", "cat", "-f",
               "-n", "all", "--since", "-10min"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as follow:
        for line in follow.stdout:
            if text := show(line):
                print(text, flush=True)
                if fresh(json.loads(line), time.time()):
                    # Not waited for: a slow notification must not hold up the next alert.
                    subprocess.Popen(["osascript", "-e", NOTIFY, json.loads(line)["rule"]], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
    print("the connection to the VM ended: no longer watching")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
