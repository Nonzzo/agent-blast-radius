"""Runs one piece of Python in a fresh gVisor sandbox, then exits. systemd starts it once per connection.

Starting containers takes rights that amount to root, so the tool server doesn't have them. It can only connect here
and send code. Every setting below is fixed: nothing the caller sends is used as an option.

Input: the code, until the sender closes its side. Output: a line that says
"accepted", then one JSON object.
"""

import json
import os
import re
import secrets
import selectors
import socket
import subprocess
import sys
import time

IMAGE = "blast-python:local"
MAX_CODE = 64 * 1024
MAX_OUTPUT = 64 * 1024
TIME_LIMIT = 10.0  # includes starting the sandbox
# As a file, not piped into Python: process pools start new Pythons that import it again.
# The marks on stderr say that the code started, and how it ended. Exit codes can't: a sandbox that dies, a failed start
# and the code itself can all give the same ones. Code could fake the last mark, but not take back the first.
START = 'echo "$0" >&2; cat > /tmp/main.py; python3 -I -u /tmp/main.py; printf "\\n%s %s\\n" "$0" "$?" >&2'

LIMITS = {
    "--runtime": "runsc",  # gVisor: the code talks to gVisor's own kernel, not the VM's
    "--network": "none",
    "--dns": "127.0.0.1",  # or the VM's own DNS settings are copied into the sandbox
    "--dns-search": ".",
    "--read-only": None,
    "--tmpfs": "/tmp:size=16m",
    "--shm-size": "16m",  # 64 MB unless set. Python's process pools need some.
    "--user": "65534:65534",
    "--cap-drop": "ALL",
    "--security-opt": "no-new-privileges",
    "--memory": "256m",
    "--memory-swap": "256m",
    "--cpus": "1",
    "--pids-limit": "64",  # counts what gVisor uses on the VM, not processes inside: about 16 of those fit
    "--pull": "never",
    "--log-driver": "none",  # or Docker writes all output to the VM's disk
    "--cgroup-parent": "blast-sandbox.slice",  # a limit for all sandboxes together
}


class NotStarted(Exception):
    pass


def command(name: str, mark: str, limits: dict = LIMITS) -> list[str]:
    options = [option if value is None else f"{option}={value}" for option, value in limits.items()]
    return ["docker", "run", "--rm", "-i", f"--name={name}", *options, IMAGE, "sh", "-c", START, mark]


def receive(connection: socket.socket) -> bytes:
    connection.settimeout(5)
    code = b""
    while chunk := connection.recv(65536):
        code += chunk
        if len(code) > MAX_CODE:
            raise ValueError("too much code")
    return code


def run(code: bytes, name: str) -> dict:
    # A file in memory, so a program that never reads its input can't block this one.
    source = os.memfd_create("code")
    os.write(source, code)
    os.lseek(source, 0, os.SEEK_SET)
    deadline = time.monotonic() + TIME_LIMIT
    mark = secrets.token_hex(8)
    client = subprocess.Popen(command(name, mark), stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    output, stopped, room = {"stdout": b"", "stderr": b""}, None, MAX_OUTPUT + 100  # and the marks
    with selectors.DefaultSelector() as selector:
        selector.register(client.stdout, selectors.EVENT_READ, "stdout")
        selector.register(client.stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map() and not stopped:
            ready = selector.select(max(0, deadline - time.monotonic()))
            if time.monotonic() >= deadline:
                stopped = "time"
            for key, _ in ready:
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                output[key.data] += chunk[:room]
                if len(chunk) > room:
                    stopped = "output"
                room -= min(room, len(chunk))
    if not stopped:
        try:
            client.wait(max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:  # it closed its output but kept running
            stopped = "time"
    if stopped:
        remove(name)
        client.kill()
    client.wait()
    return finish(output, mark, stopped, client.returncode)


def finish(output: dict, mark: str, stopped: str | None, returncode: int) -> dict:
    """Reads the start and end marks from stderr. The end mark is trusted only when docker itself exited cleanly:
    a sandbox the kernel or gVisor killed exits non-zero, and the code inside can print the mark but can't undo that.
    The exit code is one to three digits, so a long forged number never reaches int()."""
    before, started, errors = output["stderr"].partition(f"{mark}\n".encode())
    if not started:
        raise NotStarted(before.decode(errors="replace")[:500])
    ending = re.search(rf"\n{mark} (\d{{1,3}})\n\Z".encode(), errors)
    if ending:
        errors = errors[:ending.start()]  # drop the mark from shown output, real or faked
    clean = ending is not None and not stopped and returncode == 0
    if not clean and not stopped:
        stopped = "killed"  # not by us: the kernel or gVisor ended the whole sandbox, or its end mark was faked
    return {"exit_code": int(ending[1]) if clean else None, "stopped": stopped,
            "stdout": output["stdout"].decode(errors="replace"), "stderr": errors.decode(errors="replace")}


def remove(name: str) -> None:
    subprocess.run(["docker", "rm", "-f", name], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> None:
    name, connection = sys.argv[1], socket.socket(fileno=0)
    try:
        code = receive(connection)
        # Tells the server that it got a launcher. When all are in use, systemd just closes the connection.
        connection.sendall(b"accepted\n")
        reply = run(code, name)
    except (OSError, ValueError, NotStarted) as error:
        print(f"sandbox failed: {error}", file=sys.stderr)  # to the journal
        reply = {"error": "failed"}
    connection.settimeout(5)
    connection.sendall(json.dumps(reply).encode())


if __name__ == "__main__":
    main()
