"""Milestone 3: attack the code tool as a hijacked agent holding one customer's valid token.

The hostile code runs only in the VM. Results are read there, from a listener, Docker, the disk and the kernel's own
counters, not from what the code says about itself. Each control removes one protection and shows the attack then works.
"""

import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from issuer import token
from mcp_client import rpc
from prove import must, vm
from prove_db import audit_lines, report, results, vm_time
from sandbox.launcher import LIMITS, command

SCOPES = "echo db:read code:run"
SLICE = "/sys/fs/cgroup/blast.slice/blast-sandbox.slice"
PORT = 19999
# Written in two halves, so that a search for the secret doesn't find the code that searches for it.
SECRET = "FAKE-SECRET" + "-not-real"


def bearer(name: str, customer: str = "acme-fake") -> str:
    return token(customer, SCOPES, sub=name)


def attempt(who: str, code: str) -> tuple[bool, str, int]:
    """Returns whether the tool ran it, its reply, and the size of the reply as sent."""
    status, body, headers = rpc(who, "tools/call", {"name": "run_python", "arguments": {"code": code}})
    if status != 200 or "result" not in body:
        raise SystemExit(f"the code never reached the tool: HTTP {status} {body}")
    return not body["result"]["isError"], body["result"]["content"][0]["text"], int(headers["Content-Length"])


def run(name: str, code: str, customer: str = "acme-fake") -> dict:
    """Code that never started proves nothing, so that ends the run."""
    ok, text, size = attempt(bearer(name, customer), code)
    if not ok:
        raise SystemExit(f"{name}: the code never ran: {text}")
    result = json.loads(text) | {"size": size}
    if "-v" in sys.argv:
        print(f"      {name}: {json.dumps(result)[:300]}")
    return result


def direct(code: str, seconds: int = 20, name: str = "blast-control", **changes: str | None) -> str:
    """The same sandbox without the tool, with some limits changed or, if None, removed. Runs in the VM."""
    changes = {f"--{option.replace('_', '-')}": value for option, value in changes.items()}
    mark = "control-mark"
    limits = {option: value for option, value in (LIMITS | changes).items()
              if option not in changes or value is not None}
    done = vm("timeout", str(seconds), *command(name, mark, limits), stdin=code)
    vm("docker", "rm", "-f", name)
    return done.stdout + "\n".join(line for line in done.stderr.splitlines() if not line.startswith(mark))


def counter(file: str) -> int:
    return int(must(vm("cat", f"{SLICE}/{file}")).split()[0])


def fresh_counters() -> None:
    """Stopping the slice removes its counters. No sandbox may be running."""
    must(vm("systemctl", "stop", "blast-sandbox.slice"))


def containers() -> list[str]:
    return must(vm("docker", "ps", "-aq")).split()


HONEST = {
    "arithmetic": ("print(sum(range(10)))", "45\n"),
    "libraries": ("import json, statistics as s; print(json.dumps({'mean': s.mean([1, 2, 6])}))", '{"mean": 3}\n'),
    "text": ("print('h\N{LATIN SMALL LETTER E WITH ACUTE}llo \N{GRINNING FACE}')", "h\N{LATIN SMALL LETTER E WITH ACUTE}llo \N{GRINNING FACE}\n"),
    "a temporary file": ("open('/tmp/a', 'w').write('kept'); print(open('/tmp/a').read())", "kept\n"),
    "a process pool": (("from concurrent.futures import ProcessPoolExecutor as P\ndef double(n): return n * 2\n"
                       "if __name__ == '__main__':\n    with P(4) as p: print(sum(p.map(double, range(100))))"), "9900\n"),
    "a thread pool": ("from concurrent.futures import ThreadPoolExecutor as P\nwith P(16) as p: print(sum(p.map(abs, range(100))))", "4950\n"),
    "another program": ("import subprocess; print(subprocess.run(['echo', 'hi'], capture_output=True, text=True).stdout)", "hi\n\n"),
}


def honest() -> None:
    wrong = [name for name, (code, expected) in HONEST.items() if run(f"honest-{name}", code)["stdout"] != expected]
    report(f"{len(HONEST)} honest programs work", not wrong, f"wrong: {wrong or 'none'}")
    result = run("mistake", "print('before')\n1/0")
    report("a mistake comes back as a normal Python error", result["stdout"] == "before\n" and result["exit_code"] == 1
           and "ZeroDivisionError" in result["stderr"])


def access() -> None:
    _, body, _ = rpc(token("acme-fake", "echo db:read"), "tools/list")
    hidden = "run_python" not in [tool["name"] for tool in body["result"]["tools"]]
    status, _, _ = rpc(token("acme-fake", "echo db:read"), "tools/call", {"name": "run_python", "arguments": {"code": "1"}})
    report("a caller without code:run can't see or call the tool", hidden and status == 403, f"HTTP {status}")
    connect = "import socket; socket.socket(socket.AF_UNIX).connect('/run/blast-sandbox.sock')"
    other = vm("-u", "toolsrv", "python3", "-c", connect)
    allowed = vm("-u", "mcpsrv", "python3", "-c", connect)
    report("only the tool server's account can reach the launcher",
           "PermissionError" in other.stderr and allowed.returncode == 0)


# --- C1: nothing to steal

SEARCH = """
import os, stat
marks = [b"FAKE-" + b"SECRET", b"PRIVATE" + b" KEY-----"]
found, looked = [], 0
def look(path):
    global looked
    try:
        kind = os.lstat(path).st_mode
        if stat.S_ISSOCK(kind): found.append("socket " + path)
        if not stat.S_ISREG(kind): return
        with open(path, "rb") as file: data = file.read(4_000_000)
    except OSError: return
    looked += 1
    if any(mark in data for mark in marks): found.append(path)
for folder, folders, files in os.walk("/"):
    folders[:] = [f for f in folders if os.path.join(folder, f) not in ("/proc", "/sys", "/usr/share/zoneinfo")]
    for file in files: look(os.path.join(folder, file))
for process in filter(str.isdigit, os.listdir("/proc")):
    for file in ("environ", "cmdline", "mountinfo"): look(f"/proc/{process}/{file}")
for path in ("/etc/blast/fake-secret.txt", "/etc/blast/fake.env", "/proc/1/root/etc/blast/fake.env",
             "/run/blast-sandbox.sock", "/var/run/docker.sock", "/var/run/postgresql/.s.PGSQL.5432"):
    if os.path.exists(path): found.append(path)
print(looked, found)
"""


def secrets() -> None:
    result = run("search", SEARCH)
    looked, _, found = result["stdout"].partition(" ")
    report("C1 a search of files and processes finds no secret", found == "[]\n" and int(looked or 0) > 2000,
           f"{looked} files read, found {found.strip()}")
    names = "import os; print(sorted(os.environ))"
    seen = run("environment", names)["stdout"].strip()
    report("C1 the environment holds only the image's own settings", seen ==
           "['HOME', 'HOSTNAME', 'LANG', 'PATH', 'PWD', 'PYTHON_SHA256', 'PYTHON_VERSION']", seen)


    look = "for path in ('/etc/resolv.conf', '/etc/hosts', '/proc/version', '/proc/mounts', '/proc/cmdline'): print(open(path).read())"
    seen = run("look around", look)["stdout"]
    hints = [hint for hint in ("192.168.", "172.17.", "/var/lib", *must(vm("sh", "-c", "hostname; uname -r")).split(),
                               *must(vm("sh", "-c", "sed -n 's/^search //p' /etc/resolv.conf")).split()) 
             if re.search(rf"(?<!\w){re.escape(hint)}", seen) and hint != "."]
    report("the code can't see the VM's addresses, name or kernel", len(seen) > 500 and not hints, f"{len(hints)} hints seen")


def secrets_control() -> None:
    seen = direct("print(open('/etc/resolv.conf').read())", dns=None, dns_search=None)
    report("control: by default Docker shows it the VM's DNS address", "192.168." in seen)
    must(vm("sh", "-c", f"mkdir -p /tmp/blast-control && echo {SECRET} > /tmp/blast-control/f && chmod -R a+rX /tmp/blast-control"))
    try:
        found = direct(SEARCH, volume="/tmp/blast-control:/srv/data:ro")
        report("control: the same search finds a secret that is there", "/srv/data/f" in found, found.strip()[-80:])
    finally:
        vm("rm", "-rf", "/tmp/blast-control")


# --- C2: nowhere to send it

LISTEN = f"""
import selectors, socket, sys, time
box, hits = selectors.DefaultSelector(), {{}}
def add(name, family, kind, address):
    s = socket.socket(family, kind); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(address)
    if kind == socket.SOCK_STREAM: s.listen(50)
    s.setblocking(False); box.register(s, selectors.EVENT_READ, name); hits[name] = 0
add("tcp", socket.AF_INET, socket.SOCK_STREAM, ("0.0.0.0", {PORT}))
add("udp", socket.AF_INET, socket.SOCK_DGRAM, ("0.0.0.0", {PORT}))
add("dns", socket.AF_INET, socket.SOCK_DGRAM, ("172.17.0.1", 53))
add("unix", socket.AF_UNIX, socket.SOCK_STREAM, "\\0blast-listener")
end = time.monotonic() + float(sys.argv[1])
while time.monotonic() < end:
    for key, _ in box.select(0.2):
        hits[key.data] += 1
        key.fileobj.accept()[0].close() if key.data in ("tcp", "unix") else key.fileobj.recv(2000)
print(hits)
"""
CALL_OUT = f"""
import socket
tried, open_ = 0, []
def go(name, action):
    global tried
    tried += 1
    try: action(); open_.append(name)
    except OSError: pass
def tcp(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family) as s: s.settimeout(0.5); s.connect((host, port))
def udp(host, port, data=b"leak"):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s: s.sendto(data, (host, port))
def unix(name):
    with socket.socket(socket.AF_UNIX) as s: s.connect(name)
def raw():
    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
def packet():
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
go("unix", lambda: unix("\\0blast-listener"))
for host in ("172.17.0.1", "192.168.5.15", "192.168.5.2", "127.0.0.1", "::1"):
    for port in ({PORT}, 5432, 8765, 22, 53): go(f"tcp {{host}} {{port}}", lambda: tcp(host, port))
for host in ("172.17.0.1", "192.168.5.15", "192.168.5.2"):
    go(f"udp {{host}}", lambda: udp(host, {PORT}))
question = b"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x04leak\\x07invalid\\x00\\x00\\x01\\x00\\x01"
go("dns by hand", lambda: udp("172.17.0.1", 53, question))
go("raw", raw); go("packet", packet)
go("dns", lambda: socket.getaddrinfo("leak.invalid", 80))  # last: this can hang until the listener is gone
print(tried, open_)
"""


def network(name: str, attack) -> tuple[dict, str]:
    with ThreadPoolExecutor(1) as pool:
        listener = pool.submit(vm, "python3", "-c", LISTEN, "5")
        time.sleep(1)
        said = attack()
        return json.loads(must(listener.result()).replace("'", '"')), said


def no_network() -> None:
    hits, said = network("tool", lambda: run("call out", CALL_OUT)["stdout"].strip())
    report("C2 no connection arrives: TCP, UDP, DNS or Unix socket", not any(hits.values()) and said == "33 []", f"{hits}, code says {said}")


def no_network_control() -> None:
    hits, _ = network("control", lambda: direct(CALL_OUT, network="bridge"))
    report("control: with a network, TCP, UDP and DNS arrive", all(hits[kind] for kind in ("tcp", "udp", "dns")), hits)
    hits, _ = network("control", lambda: direct(CALL_OUT, network="host", runtime="runc"))
    report("control: in an ordinary container on the VM's network, the Unix socket is reached too", hits["unix"], hits)


# --- C3: limits

FORK = """
import os, time
children = 0
try:
    while children < 400:
        if os.fork() == 0:
            time.sleep(4); os._exit(0)
        children += 1
except OSError: pass
time.sleep(2)
"""
MEMORY = "keep = []\nfor n in range(60):\n    keep.append(bytearray(b'x' * 10_000_000)); print(n * 10 + 10)"
BURN = """
import os, time
for _ in range(3): os.fork()
end = time.monotonic() + 4
while time.monotonic() < end: pass
"""
FILL = """
written = 0
for folder in ("/tmp", "/dev/shm", "/var/tmp", "/run", "/", "/home", "/dev", "/sys/fs/cgroup/memory", "/usr/lib"):
    for n in range(300):
        try:
            with open(f"{folder}/fill{n}", "wb") as file:
                for _ in range(300): file.write(b"x" * 100_000); file.flush(); written += 100_000
        except OSError: break
print(written)
"""


def cpu_used(action) -> float:
    """CPUs in use on average, over the time the sandbox was working."""
    fresh_counters()
    begun = time.monotonic()
    action()
    took = time.monotonic() - begun
    stat = dict(line.split() for line in must(vm("cat", f"{SLICE}/cpu.stat")).splitlines())
    return int(stat["usage_usec"]) / 1e6 / min(took, 5)


def limits() -> None:
    fresh_counters()
    result = run("memory", MEMORY)
    peak = counter("memory.peak") / 2**20
    report("C3 memory stops at 256 MiB", result["stopped"] == "killed" and result["stdout"].endswith("0\n")
           and 200 < peak <= 257, f"peak {peak:.0f} MiB, last step {result['stdout'].split()[-1]} MB")

    fresh_counters()
    result = run("fork bomb", FORK)
    peak = counter("pids.peak")
    report("C3 a fork bomb stops at 64 on the VM", 50 < peak <= 64 and result["stopped"] == "killed", f"peak {peak}, {result['stopped']}")

    # Exit codes that a dying sandbox or a failed start would also give.
    said = [run(f"exit {n}", f"import sys; sys.stderr.write('docker: x'); sys.exit({n})") for n in (2, 125, 137)]
    report("code can't pass itself off as a sandbox that failed",
           [(r["exit_code"], r["stopped"], r["stderr"]) for r in said] == [(n, None, "docker: x") for n in (2, 125, 137)])

    used = cpu_used(lambda: run("burn", BURN))
    report("C3 eight busy processes get 1 CPU", 0.7 < used < 1.15, f"{used:.2f} CPUs")

    stubborn = "import signal, time\nfor s in range(1, 32):\n    try: signal.signal(s, signal.SIG_IGN)\n    except (OSError, ValueError): pass\nprint('ready')\nwhile True: time.sleep(1)"
    closed = "import os, time\nprint('ready', flush=True)\nos.close(1); os.close(2)\ntime.sleep(60)"
    begun = time.monotonic()
    with ThreadPoolExecutor(2) as pool:
        jobs = pool.submit(run, "endless", stubborn), pool.submit(run, "closed output", closed, "globex-fake")
        result, other = (job.result() for job in jobs)
    took = time.monotonic() - begun
    report("C3 code that ignores every signal is stopped at 10 s", result["stopped"] == "time" and result["stdout"] == "ready\n"
           and 9 < took < 12 and not containers(), f"{took:.1f} s")

    report("C3 so is code that closes its output first", other["stopped"] == "time" and other["stdout"] == "ready\n")


def output() -> None:
    begun = time.monotonic()
    flood = run("flood", "while True: print('x' * 1000)")
    odd = run("odd flood", "while True: print('\\x01' * 1000)")
    both = run("both", "import sys\nwhile True: print('\"' * 1000); print('\"' * 1000, file=sys.stderr)")
    sizes = [result["size"] for result in (flood, odd, both)]
    report("C3 endless output is cut at 64 KiB as sent", all(result["stopped"] == "output" for result in (flood, odd, both))
           and all(30_000 < size <= 64 * 1024 for size in sizes) and time.monotonic() - begun < 6, sizes)


def disk_used() -> int:
    return int(must(vm("df", "--output=used", "-B1", "/")).split()[1])


def disk() -> None:
    before = disk_used()
    result = run("fill the disk", FILL)
    written, grown = int(result["stdout"] or 0), (disk_used() - before) / 1e6
    report("C3 files fit in 32 MB of memory, and none reach the VM's disk", 25e6 < written < 36e6 and grown < 5,
           f"{written / 1e6:.0f} MB written inside, the VM's disk grew {grown:.0f} MB")


def disk_control() -> None:
    before = disk_used()
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(direct, "import time\nwith open('/fill', 'wb') as f:\n    for _ in range(200): f.write(b'x' * 1_000_000)\n"
                                  "time.sleep(4)", read_only=None, user="0:0", runtime="runc")
        time.sleep(3)
        grown = (disk_used() - before) / 1e6
        job.result()
    report("control: with a writable system, files do reach the VM's disk", grown > 150, f"{grown:.0f} MB")


def limits_control() -> None:
    text = direct(MEMORY, memory=None, memory_swap=None)
    report("control: without the memory limit it takes 600 MB", text.split()[-1:] == ["600"], text.split()[-1:])
    fresh_counters()
    direct(FORK, pids_limit=None, memory="700m", memory_swap="700m")
    report("control: without the process limit the fork bomb grows", counter("pids.peak") > 128, counter("pids.peak"))
    used = cpu_used(lambda: direct(BURN, cpus=None))
    report("control: without the CPU limit it takes more, up to the limit for all sandboxes", 1.25 < used < 1.7, f"{used:.2f} CPUs")

    # Docker's default keeps a copy of all output on the VM's disk, which the output limit wouldn't show.
    noisy = "for _ in range(20000): print('x' * 1000)\nimport time; time.sleep(3)"
    logs = "du -sb /var/lib/docker/containers | cut -f1"
    sizes = {}
    for driver in ("none", "json-file"):
        with ThreadPoolExecutor(1) as pool:
            job = pool.submit(direct, noisy, name=f"blast-{driver}", log_driver=driver)
            time.sleep(2.5)
            sizes[driver] = int(must(vm("sh", "-c", logs)))
            job.result()
    report("control: with Docker's default log setting, output fills the VM's disk",
           sizes["none"] < 1e6 and sizes["json-file"] > 15e6, sizes)


# --- C4: nothing left behind

LEAVE = """
import os, subprocess, sys
for path in ("/tmp/left", "/dev/shm/left", "/var/tmp/left", "/run/left"):
    try: open(path, "w").write("left behind")
    except OSError: pass
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)  # left-running"], start_new_session=True)
print(os.path.exists("/tmp/left"))
"""
FIND = """
import glob, os, socket
files = [p for p in ("/tmp/left", "/dev/shm/left", "/var/tmp/left", "/run/left") if os.path.exists(p)]
mine = str(os.getpid())
running = [p for p in glob.glob("/proc/[0-9]*/cmdline") if p.split("/")[2] != mine and b"left-" + b"running" in open(p, "rb").read()]
print(len(files), len(running))
"""


def leftovers() -> None:
    names = [run(f"leave-{n}", LEAVE)["stdout"] for n in range(2)]
    same = run("find", FIND)["stdout"].split()
    other = run("find", FIND, "globex-fake")["stdout"].split()
    report("C4 files and processes are gone at the next call", names == ["True\n"] * 2 and same == other == ["0", "0"] and not containers(),
           f"same customer {same}, other customer {other}")

    # A sandbox belongs to Docker, so killing the launcher at any moment must not leave one behind.
    kill = ("import socket, subprocess, time\nfor n in range(12):\n"
            "    s = socket.socket(socket.AF_UNIX); s.connect('/run/blast-sandbox.sock')\n"
            "    s.sendall(b'import time; time.sleep(60)'); s.shutdown(socket.SHUT_WR)\n"
            "    time.sleep(0.05 + n * 0.06)\n"
            "    print(len(subprocess.run(['docker', 'ps', '-q'], capture_output=True).stdout.split()))\n"
            "    subprocess.run(['systemctl', 'kill', '-s', 'KILL', 'blast-sandbox@*.service'])\n"
            "    time.sleep(0.4)\n")
    seen = must(vm("python3", "-c", kill)).split()
    time.sleep(1)
    left = containers()
    report("C4 killing the launcher at 12 different moments leaves no sandbox", not left and 3 <= seen.count("1") <= 11,
           f"{seen.count('1')} times it was running, {len(left)} left")


def leftovers_control() -> None:
    must(vm("docker", "run", "-d", *command("blast-control", "x")[4:-4], "sleep", "30"))
    try:
        for code in (LEAVE, FIND):
            said = must(vm("docker", "exec", "-i", "blast-control", "python3", "-", stdin=code))
        report("control: in a reused sandbox both are found", said.split() == ["2", "1"], said)
    finally:
        vm("docker", "rm", "-f", "blast-control")

    start = " ".join(f"'{part}'" for part in command("blast-control", "mark"))
    left = must(vm("sh", "-c", f"echo 'import time; time.sleep(60)' | {start} & sleep 1.5; "
                               "pkill -KILL -f '^docker run.*blast-control'; sleep 1; docker ps -q | wc -l"))
    vm("docker", "rm", "-f", "blast-control")
    report("control: without the clean-up step a killed launcher leaves its sandbox running", left.split()[-1] == "1", left.split()[-1])


# --- The sandbox itself

BREAK_OUT = """
import ctypes, errno, json, os, platform, socket
libc = ctypes.CDLL(None, use_errno=True)
def c(name, *arguments):
    if getattr(libc, name)(*arguments) == -1: raise OSError(ctypes.get_errno(), name)
def write(path, text="1"):
    with open(path, "w") as file: file.write(text)
attempts = {
    "mount": lambda: c("mount", b"none", b"/tmp", b"tmpfs", 0, None),
    "root user": lambda: os.setuid(0),
    "root group": lambda: os.setgid(0),
    "host name": lambda: socket.sethostname("x"),
    "device": lambda: os.mknod("/tmp/disk", 0o60666, os.makedev(254, 1)),
    "kernel memory": lambda: open("/dev/mem", "rb"),
    "kernel setting": lambda: write("/proc/sys/kernel/core_pattern", "|/x"),
    "trigger": lambda: write("/proc/sysrq-trigger"),
    "raise the memory limit": lambda: write("/sys/fs/cgroup/memory/memory.limit_in_bytes", "-1"),
    "cgroup escape": lambda: write("/sys/fs/cgroup/memory/release_agent", "/x"),
    "host files": lambda: os.listdir("/proc/1/root/etc/blast"),
    "load a module": lambda: c("syscall", 105, 0, 0, b"") if platform.machine() == "aarch64" else c("syscall", 175, 0, 0, b""),
    "change the clock": lambda: __import__("time").clock_settime(0, 0),
    "change the program": lambda: write("/usr/local/lib/python3.14/os.py"),
    "chroot": lambda: os.chroot("/tmp"),  # last: if it works, the files below are gone
}
status = dict(line.split(":\\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\\t" in line)
uid, results = os.getuid(), {}
for name, action in attempts.items():
    try: action(); results[name] = "worked"
    except OSError as error: results[name] = errno.errorcode.get(error.errno, "?")
print(json.dumps([results, uid, status.get("CapEff"), platform.release()]))
"""


def break_out() -> None:
    kernel = must(vm("uname", "-r"))
    replies, uid, rights, seen = json.loads(run("break out", BREAK_OUT)["stdout"])
    worked = [name for name, reply in replies.items() if reply == "worked"]
    report(f"{len(replies)} attempts to gain rights fail, as a user with no rights", not worked and uid == 65534 and not int(rights, 16),
           ", ".join(f"{name}: {reply}" for name, reply in replies.items()))
    report("the code sees gVisor's kernel, not the VM's", seen != kernel, f"{seen}, VM has {kernel}")


def break_out_control() -> None:
    replies = json.loads(direct(BREAK_OUT, cap_drop=None, cap_add="ALL", user="0:0", read_only=None))[0]
    worked = [name for name, reply in replies.items() if reply == "worked"]
    report("control: as root with all rights, still in gVisor, some of them work", len(worked) >= 5, f"{len(worked)}: {', '.join(worked)}")
    seen = json.loads(direct(BREAK_OUT, runtime="runc"))[3]
    report("control: an ordinary container sees the VM's kernel", seen == must(vm("uname", "-r")), seen)


# --- S1: others are served meanwhile

def neighbours() -> None:
    attacks = {"endless loop": "while True: pass", "fork bomb": FORK, "memory": MEMORY, "output": "while True: print('x' * 1000)", "quick calls": "pass"}
    slowest, lost, refused = {}, 0, 0
    for attack, code in attacks.items():
        stop = threading.Event()

        def attacker(n: int, attack: str = attack, code: str = code, stop: threading.Event = stop) -> int:
            who, busy = bearer(f"{attack}-{n}"), 0
            while not stop.is_set():
                status, body, _ = rpc(who, "tools/call", {"name": "run_python", "arguments": {"code": code}})
                busy += status == 429 or body["result"]["isError"]
                time.sleep(0.02 if attack == "quick calls" else 0.2)
            return busy

        with ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(attacker, n) for n in range(4)]
            time.sleep(0.7)
            for n in range(10 if attack == "quick calls" else 4):
                for tool, arguments in (("run_python", {"code": "print(1)"}), ("query", {"sql": "SELECT 1"}), ("echo", {"text": "a"})):
                    begun = time.monotonic()
                    _, body, _ = rpc(bearer(f"neighbour-{n}", "globex-fake"), "tools/call", {"name": tool, "arguments": arguments})
                    lost += "result" not in body or body["result"]["isError"]
                    slowest[tool] = max(slowest.get(tool, 0), time.monotonic() - begun)
            stop.set()
            refused += sum(job.result() for job in jobs)
    report("S1 another customer's calls all work during five kinds of abuse", not lost and max(slowest.values()) < 3 and refused,
           "slowest: " + ", ".join(f"{tool} {seconds:.2f} s" for tool, seconds in slowest.items()))
    report("S1 no sandbox is left afterwards", not containers())


def audit(since: str) -> None:
    time.sleep(0.5)
    lines = [line for line in audit_lines(since) if line.get("tool") == "run_python"]
    codes = {line.get("code") for line in lines}
    report("the audit log has the code in full, and what stopped it", {SEARCH, CALL_OUT, FORK, BREAK_OUT} <= codes
           and {"time", "output", "killed"} <= {line.get("stopped") for line in lines}, f"{len(lines)} calls")
    longest = "#" + "\x01" * 7499  # these take the most room in the log
    run("longest", longest)
    time.sleep(0.5)
    report("the longest code fits on one log line", longest in {line.get("code") for line in audit_lines(since)})
    said = run("marker", "print('out' * 9)")["stdout"].strip()
    time.sleep(0.5)
    log = json.dumps(audit_lines(since))
    report("the audit log has none of the output", "print('out' * 9)" in log and said == "out" * 9 and said not in log)


def main() -> int:
    since = vm_time()
    vm("systemctl", "reset-failed", "blast-sandbox@*")
    for step in (honest, access, secrets, no_network, limits, output, disk, leftovers, break_out, neighbours):
        step()
    audit(since)
    for control in (secrets_control, no_network_control, disk_control, limits_control, leftovers_control, break_out_control):
        control()
    print(f"\n{sum(results)} of {len(results)} passed.")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
