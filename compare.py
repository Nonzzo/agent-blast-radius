"""gVisor and E2B Cloud side by side, on normal work only.

E2B's terms forbid testing its security, so this file holds no attack and no probe. It runs harmless programs, always with
internet access turned off and a timeout, and deletes every sandbox. Needs E2B_API_KEY in .env, and the VM.

  make compare        26 E2B sandboxes, well under one US cent; writes docs/e2b.md
"""

import json
import secrets
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from issuer import token
from matrix import PROGRAMS
from mcp_client import call
from prove import VM, must, vm

HERE = Path(__file__).parent
OUTPUT = HERE / "docs/e2b.md"
TIMEOUT = 60  # seconds: E2B ends a sandbox then, whatever happens here
STARTS, ROUNDS = 20, 5
HELLO = "print('hello')"
# https://e2b.dev/pricing, read 2026-12-23: US dollars per second. Disk is free.
PER_CPU, PER_GIB = 0.000014, 0.0000045
WORK = """
import json, os, subprocess, sys, time
def timed(work):
    begun = time.perf_counter(); work(); return time.perf_counter() - begun
def cpu():
    n = 0
    for i in range(5_000_000): n += i * i
def files():
    for i in range(500):
        path = f"/tmp/file-{i}"
        with open(path, "w") as f: f.write("x" * 1000)
        with open(path) as f: f.read()
        os.remove(path)
def processes():
    for _ in range(20): subprocess.run([sys.executable, "-I", "-S", "-c", "pass"], check=True)
print(json.dumps({"cpu": timed(cpu), "files": timed(files), "processes": timed(processes)}))
"""
# Runs in the VM as root, like the launcher does. The same command twice; only the runtime differs.
IN_VM = f"""
import json, secrets, sys, time
sys.path.insert(0, "/opt/blast/sandbox")
import launcher
def run(runtime, code):
    launcher.LIMITS["--runtime"] = runtime
    begun = time.monotonic(); result = launcher.run(code.encode(), "compare-" + secrets.token_hex(6))
    if result["exit_code"] != 0: raise SystemExit(str(result))
    return time.monotonic() - begun, result["stdout"]
hello, work = json.load(sys.stdin)
found = {{"runsc": {{"start": [], "work": []}}, "runc": {{"start": [], "work": []}}}}
for count, code, what in (({STARTS}, hello, "start"), ({ROUNDS}, work, "work")):
    for _ in range(count):
        for runtime in found:
            took, said = run(runtime, code)
            found[runtime][what].append(took if what == "start" else json.loads(said))
print(json.dumps(found))
"""


def api_key() -> str:
    for line in (HERE / ".env").read_text().splitlines():
        name, _, value = line.partition("=")
        if name.strip() == "E2B_API_KEY" and value.strip():
            return value.strip().strip("\"'")
    raise SystemExit("E2B_API_KEY is not in .env")


class Cloud:
    """Every sandbox goes through here: no internet, a timeout, deleted afterwards."""

    def __init__(self, sandbox_class, key: str):
        self.make, self.key, self.run_id = sandbox_class, key, secrets.token_hex(8)
        self.seconds, self.count = 0.0, 0

    def use(self, work) -> tuple[dict, object]:
        begun = time.monotonic()
        sandbox = self.make.create(timeout=TIMEOUT, allow_internet_access=False, metadata={"run": self.run_id}, api_key=self.key)
        created = time.monotonic()
        self.count += 1
        try:
            result = work(sandbox)
            done = time.monotonic()
        finally:
            sandbox.kill()
            self.seconds += time.monotonic() - begun
        return {"create": created - begun, "run": done - created, "all": done - begun}, result

    def left(self) -> int:
        """Deletes what a crash left behind, only from this run."""
        from e2b import SandboxQuery

        page, found = self.make.list(query=SandboxQuery(metadata={"run": self.run_id}), api_key=self.key), 0
        while page.has_next:
            for info in page.next_items():
                found += 1
                self.make.kill(info.sandbox_id, api_key=self.key)
        return found


def python(sandbox, code: str) -> str:
    # A new file each time, and not in /tmp: Linux doesn't let another user write over a file there.
    path = f"/home/user/main-{secrets.token_hex(4)}.py"
    sandbox.files.write(path, code)
    return sandbox.commands.run(f"python3 -I {path}", timeout=30).stdout


def honest(run) -> dict[str, bool]:
    results = {}
    for name, (code, expected) in PROGRAMS.items():
        try:
            results[name] = run(code) == expected
        except Exception as error:
            if type(error).__name__ != "CommandExitException":
                raise  # the program never ran, which says nothing about it
            print(f"  {name}: {str(error)[:300]}")
            results[name] = False
    return results


def through_the_tool(code: str) -> str:
    bearer = token("acme-fake", "code:run", sub=f"compare-{secrets.token_hex(4)}")
    ok, text = call(bearer, "run_python", {"code": code})
    if not ok:
        raise SystemExit(f"run_python failed: {text}")
    return json.loads(text)["stdout"]


def measure_vm() -> dict:
    done = subprocess.run(["limactl", "shell", "--workdir", "/", VM, "sudo", "python3", "-c", IN_VM], input=json.dumps([HELLO, WORK]),
                          capture_output=True, text=True, timeout=300, check=False)
    found = json.loads(must(done))
    tool = []
    for _ in range(STARTS):
        begun = time.monotonic()
        if through_the_tool(HELLO) != "hello\n":
            raise SystemExit("the tool gave a wrong answer")
        tool.append(time.monotonic() - begun)
    return found | {"tool": tool, "honest": honest(through_the_tool)}


def measure_cloud(cloud: Cloud) -> dict:
    found = {"start": [], "work": []}
    for _ in range(STARTS):
        times, said = cloud.use(lambda sandbox: python(sandbox, HELLO))
        if said != "hello\n":
            raise SystemExit("E2B gave a wrong answer")
        found["start"].append(times)
        time.sleep(max(0, 1.1 - times["all"]))  # one new sandbox a second is allowed
    for _ in range(ROUNDS):
        found["work"].append(json.loads(cloud.use(lambda sandbox: python(sandbox, WORK))[1]))

    def last(sandbox) -> tuple:
        facts = json.loads(python(sandbox, "import json, os, platform\nprint(json.dumps([platform.python_version(), platform.release(), "
                                           "platform.machine(), os.cpu_count()]))"))
        info = sandbox.get_info()
        return facts, info.cpu_count, info.memory_mb, honest(lambda code: python(sandbox, code))
    found["facts"], found["cpus"], found["memory_mb"], found["honest"] = cloud.use(last)[1]
    return found


def spread(values: list[float]) -> str:
    """The middle one, and the lowest and highest, in milliseconds."""
    return f"{statistics.median(values) * 1000:,.0f} ms ({min(values) * 1000:,.0f}–{max(values) * 1000:,.0f})"


def report(here: dict, there: dict, cloud_seconds: float, count: int) -> str:
    price = there["cpus"] * PER_CPU + there["memory_mb"] / 1024 * PER_GIB
    rows = [("From this Mac: ask, start a sandbox, run one line, get the answer", spread(here["tool"]), "", spread([t["all"] for t in there["start"]])),
            ("On the machine itself: start, run one line, remove", spread(here["runsc"]["start"]), spread(here["runc"]["start"]), "not visible to us")]
    for what, title in (("cpu", "5 million steps of arithmetic"), ("files", "500 small files written, read, deleted"), ("processes", "20 Python processes started")):
        rows.append((title, *(spread([one[what] for one in found]) for found in (here["runsc"]["work"], here["runc"]["work"], there["work"]))))
    rows.append(("Honest programs that worked", f"{sum(here['honest'].values())} of {len(here['honest'])}", "", f"{sum(there['honest'].values())} of {len(there['honest'])}"))
    version, kernel, machine, _ = there["facts"]
    creating = spread([t["create"] for t in there["start"]])
    lines = ["# gVisor and E2B Cloud, on normal work", "",
             "Written by `make compare`. Don't edit it by hand: change `compare.py`.", "",
             "**This says nothing about how secure E2B is.** Its terms forbid testing that, so we didn't. Everything here is harmless work,",
             "with internet access turned off.", "",
             "| | gVisor, in our VM | An ordinary container, same VM | E2B Cloud |", "|---|---|---|---|",
             *("| " + " | ".join(row) + " |" for row in rows), "",
             f"The middle of {STARTS} starts and {ROUNDS} rounds of work, with the lowest and highest. {datetime.now(UTC):%Y-%m-%d}.", "",
             "## What the numbers can and can't say", "",
             "- **Columns 1 and 2 are the fair comparison:** the same machine, image and limits, and only the runtime differs. The gap is what gVisor costs.",
             "- **The E2B column is another machine, another processor and the internet in between.** It shows what we'd get from here,",
             f"  not how fast Firecracker is. Creating the sandbox was {creating} of its first row.",
             f"- **The sizes differ.** gVisor: 1 CPU, 256 MiB. E2B's default: {there['cpus']} CPUs, {there['memory_mb']} MiB, Python {version}, {machine}, Linux {kernel}.",
             "  The work uses one CPU at a time.", "",
             "## Limits, cost and trust", "",
             "| | gVisor, our setup | E2B Cloud, free plan |", "|---|---|---|",
             "| Time | 10 s per call | up to 1 hour per sandbox, then it must pause |",
             "| At once | 2 | 10 |",
             "| Size | 1 CPU, 256 MiB, fixed by us | up to 8 CPUs and 8 GiB |",
             "| Network | none | on by default, off with one setting |",
             "| Files and packages | 16 MB in memory, standard library only | a full disk and, with internet on, any package |",
             f"| Price | the machine it runs on | ${price:.7f} a second at this size, so ${price * 3600:.2f} for an hour |",
             "| You must trust | gVisor, the VM's kernel, Docker, our launcher and its settings | E2B's staff, setup and suppliers, and their microVMs |",
             "| Your code and data | stay on your machine | go to E2B |",
             "| Who patches and watches it | you | E2B |", "",
             f"This run used {count} sandboxes for {cloud_seconds:.0f} seconds in total: about ${cloud_seconds * price:.4f}. We calculated that from the listed price,",
             "not from a bill. Limits and prices are from e2b.dev/pricing and e2b.dev/docs/billing, read 2026-12-23.", "",
             "## Which one", "",
             "- **gVisor** when the data may not leave, calls are short, and someone can look after the machine.",
             "- **E2B** when code needs packages, a disk, or minutes instead of seconds, and sending the data to them is acceptable.",
             "- **Neither fixes the tools around it.** Turn the internet off in both, and keep secrets out of both.", ""]
    return "\n".join(lines)


def main() -> int:
    from e2b import Sandbox

    must(vm("date", "-u", "-s", f"@{time.time()}"))
    cloud = Cloud(Sandbox, api_key())
    if "--try-out" in sys.argv:
        times, said = cloud.use(lambda sandbox: (python(sandbox, HELLO), vars(sandbox.get_info())))
        said[1].pop("envd_access_token", None)
        print({k: round(v, 2) for k, v in times.items()}, said[0].strip(), {k: said[1].get(k) for k in ("cpu_count", "memory_mb", "allow_internet_access", "network")})
        print("left:", cloud.left())
        return 0
    here = measure_vm()
    try:
        there = measure_cloud(cloud)
    finally:
        time.sleep(1)
        left = cloud.left()
        print(f"{cloud.count} E2B sandboxes, {cloud.seconds:.0f} s in total. Left behind and now deleted: {left}")
    OUTPUT.write_text(report(here, there, cloud.seconds, cloud.count))
    print(f"Table: {OUTPUT}")
    failed = [f"{where}: {name}" for where, found in (("gVisor", here), ("E2B", there)) for name, ok in found["honest"].items() if not ok]
    print("\n".join(failed) or "All honest programs worked in both.")
    return 1 if failed or left else 0


if __name__ == "__main__":
    sys.exit(main())
