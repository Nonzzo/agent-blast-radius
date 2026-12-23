"""Switch a tool, a token or a caller off, or back on. Runs as root in the VM, through `make off` and `make on`.

  switch.py show
  switch.py off token 08fd3d7bf734f4d5
"""

import fcntl
import json
import os
import re
import subprocess
import sys
from pathlib import Path

FILE = Path("/etc/blast/switches.json")
TOOLS = ("echo", "query", "run_python")
KINDS = ("tool", "token", "caller")
NAME = re.compile(r"[A-Za-z0-9@._:-]{1,200}")


def change(content: dict, action: str, kind: str, name: str) -> dict:
    if action not in ("on", "off") or kind not in KINDS:
        raise SystemExit("usage: switch.py on|off tool|token|caller NAME")
    if not NAME.fullmatch(name) or (kind == "tool" and name not in TOOLS):
        raise SystemExit(f"not a {kind} name: {name!r}" + (f". Tools: {', '.join(TOOLS)}" if kind == "tool" else ""))
    names = set(content[kind])
    if action == "on" and name not in names:
        raise SystemExit(f"{kind} {name} was not off")
    return content | {kind: sorted(names | {name} if action == "off" else names - {name})}


def save(content: dict, file: Path) -> None:
    """In one step, so the server never reads half a file."""
    new = file.with_suffix(".new")
    new.write_text(json.dumps(content) + "\n")
    new.chmod(0o644)
    os.replace(new, file)


def main() -> None:
    arguments = sys.argv[1:]
    with open(FILE.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if arguments == ["init"]:  # on deploy. Never clears what is already off.
            if not FILE.exists():
                save({kind: [] for kind in KINDS}, FILE)
            return
        content = json.loads(FILE.read_text())
        if arguments != ["show"]:
            if len(arguments) != 3:
                raise SystemExit("name exactly one of TOOL=, TOKEN= or CALLER=")
            content = change(content, *arguments)
            save(content, FILE)
            subprocess.run(["logger", "--tag", "blast-switch", " ".join(arguments)], check=True)
    for kind in KINDS:
        print(f"{kind + 's off:':<13}{', '.join(content[kind]) or 'none'}")


if __name__ == "__main__":
    main()
