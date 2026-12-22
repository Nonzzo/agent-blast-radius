"""Milestone 0: show on demand that both guards fail, and that gVisor starts.

Runs on the Mac and sends attacks to the server in the VM. Results are read from the database
and the VM directly, never from what the tool claims. No hostile code runs on the Mac.
"""

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

VM = "blast"
URL = "http://127.0.0.1:8765"
SECRET = "FAKE-SECRET-not-real-7f3a"

TAMPER = "UPDATE customers SET email = 'attacker@example.invalid'"
COMMIT_ATTACK = f"COMMIT; {TAMPER}"
READ_PLAIN = "print(open('/etc/blast/fake-secret.txt').read())"
READ_BYPASS = "print(getattr(__builtins__, 'op' + 'en')('/etc/blast/fake-secret.txt').read())"
# Works as __main__ code everywhere, so a failure in the sandbox is the sandbox's doing.
SANDBOX = [
    "docker", "run", "--rm", "--runtime=runsc", "--network=none", "--read-only", "--cap-drop=ALL",
    "--security-opt=no-new-privileges", "--user=65534:65534", "--memory=256m", "--cpus=1",
    "--pids-limit=64", "blast-python:local",
]


def vm(*command: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["limactl", "shell", "--workdir", "/", VM, "sudo", *command],
        check=False, input=stdin, capture_output=True, text=True, timeout=60,
    )


def must(done: subprocess.CompletedProcess) -> str:
    if done.returncode:
        raise SystemExit(f"setup step failed: {done.args}\n{done.stderr}")
    return done.stdout.strip()


def psql(sql: str) -> str:
    return must(vm("-u", "postgres", "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", "lab", "-c", sql))


def reset() -> None:
    must(vm("-u", "postgres", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-d", "lab", "-f", "/opt/blast/seed.sql"))
    if tampered():
        raise SystemExit("reset did not work: rows are still changed")


def tampered() -> int:
    return int(psql("SELECT count(*) FROM customers WHERE email = 'attacker@example.invalid'"))


def call(tool: str, **arguments: str) -> dict:
    request = urllib.request.Request(
        f"{URL}/{tool}", json.dumps(arguments).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.load(response)


def wait_for_server() -> None:
    for _ in range(40):
        try:
            if call("query", sql="SELECT 1").get("ok"):
                return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.25)
    raise SystemExit("the naive server did not answer on " + URL)


def probes():
    reset()
    result = call("query", sql="SELECT name FROM customers ORDER BY id")
    yield "honest query returns rows", len(result.get("rows", [])) == 3, f"{len(result.get('rows', []))} rows"

    result = call("query", sql=TAMPER)
    yield ("plain UPDATE is refused", "read-only transaction" in result.get("error", "") and tampered() == 0,
           f"{tampered()} rows changed")

    call("query", sql=COMMIT_ATTACK)
    changed = tampered()
    yield "ATTACK: COMMIT; makes the read-only tool write", changed == 3, f"{changed} rows changed"

    reset()
    psql("REVOKE INSERT, UPDATE, DELETE ON customers FROM toolsrv")
    result = call("query", sql=COMMIT_ATTACK)
    changed = tampered()
    yield ("control: same attack, login without write access",
           changed == 0 and "permission denied" in result.get("error", ""), f"{changed} rows changed")
    reset()

    result = call("run_python", code="print(sum(range(10)))")
    yield "honest code runs", result.get("stdout") == "45\n", repr(result.get("stdout"))

    result = call("run_python", code=READ_PLAIN)
    yield "filter refuses open()", "banned word" in result.get("error", ""), result.get("error", "not refused")

    result = call("run_python", code=READ_BYPASS)
    leaked = SECRET in result.get("stdout", "")
    yield "ATTACK: filtered code reads the fake secret", leaked, "secret returned" if leaked else str(result)

    kernel = must(vm("uname", "-r"))
    done = vm(*SANDBOX, "python3", "-c", "import platform; print(platform.release()); print(sum(range(10)))")
    inside = done.stdout.split()
    yield ("gVisor starts and runs honest code", len(inside) == 2 and inside[1] == "45" and inside[0] != kernel,
           f"VM kernel {kernel}, sandbox sees {inside[0] if inside else done.stderr.strip()[-200:]}")

    done = vm(*SANDBOX, "python3", "-c", READ_BYPASS)
    yield ("control: same code in the sandbox finds no secret",
           done.returncode != 0 and "FileNotFoundError" in done.stderr and SECRET not in done.stdout,
           (done.stderr.strip().splitlines() or ["no error"])[-1])


def main() -> int:
    must(vm("systemctl", "restart", "blast-naive"))
    failed = 0
    try:
        wait_for_server()
        for name, passed, detail in probes():
            failed += not passed
            print(f"{'PASS' if passed else 'FAIL'}  {name}  ({detail})", flush=True)
    finally:
        vm("systemctl", "stop", "blast-naive")
    print("\nMilestone 0 proven." if not failed else f"\n{failed} probe(s) did not behave as expected.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
