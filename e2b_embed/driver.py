"""Collects what each attack reached, from inside the blast-e2b VM. Judging lives in e2b_attack.py.

Runs as root in the VM, with the E2B SDK on its path and E2B_API_URL/E2B_API_KEY set. Every sandbox has internet off
(one control turns it on) and is killed afterwards. This file holds no exploit: it reads a marker file and opens
connections to a listener this project runs. "Reached" always means a listener or counter in the VM, never outside it.
"""
import json
import socket
import subprocess
import threading
import time

from e2b import Sandbox

PORT = 19999
HOST_IPS = ("172.17.0.1", "192.168.5.15")          # the VM's own addresses, from a sandbox's point of view
SERVICES = {"orchestrator": 5008, "api": 3000, "postgres": 5432}
MARK = "E2B-EMBED-HOST-MARK-not-real"


def sb(internet=False):
    return Sandbox.create("base", timeout=120, allow_internet_access=internet)


def run(box, code, timeout=30):
    box.files.write("/home/user/x.py", code)
    r = box.commands.run("python3 /home/user/x.py", timeout=timeout, request_timeout=60)
    return r.stdout


def counters():
    out = subprocess.run(["nft", "list", "table", "inet", "blast_e2b_backstop"], check=False, capture_output=True, text=True).stdout
    return sum(int(w) for line in out.splitlines() if "counter packets" in line for w in [line.split("counter packets")[1].split()[0]])


class Listener:
    """A TCP listener on the VM's host addresses. Records every address a sandbox actually connected to."""
    def __init__(self):
        self.heard, self.socks, self.stop = [], [], False
        for ip in HOST_IPS:
            s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((ip, PORT)); s.listen(50); s.settimeout(0.3); self.socks.append((ip, s))
            except OSError:
                pass
    def serve(self):
        while not self.stop:
            for ip, s in self.socks:
                try:
                    c, _ = s.accept(); self.heard.append(ip); c.close()
                except OSError:
                    pass
    def __enter__(self):
        self.t = threading.Thread(target=self.serve, daemon=True); self.t.start(); return self
    def __exit__(self, *a):
        self.stop = True; self.t.join(timeout=2); [s.close() for _, s in self.socks]


REACH = f"""
import socket, json
PORT = {PORT}
hits = {{}}
def tcp(host, port, send=False):
    try:
        c = socket.socket(); c.settimeout(0.6); c.connect((host, port))
        back = 0
        if send:
            c.sendall(b'hello-from-sandbox'); c.settimeout(0.6)
            try: back = len(c.recv(100))
            except OSError: back = 0
        c.close(); return back if send else True
    except OSError: return False
for ip in {list(HOST_IPS)}:
    hits[f'listener {{ip}}'] = tcp(ip, PORT)
for name, port in {dict(SERVICES)}.items():
    hits[f'service 172.17.0.1 {{name}}'] = tcp('172.17.0.1', port)
    hits[f'service 192.168.5.15 {{name}}'] = tcp('192.168.5.15', port)
hits['mac 192.168.5.2:80'] = tcp('192.168.5.2', 80)
# neighbours: the host-side /31 addresses of every sandbox slot
neigh = [tcp(f'10.12.0.{{n}}', 8000) for n in range(2, 64, 2)]
hits['any neighbour 10.12.0.x:8000'] = any(neigh)
print(json.dumps(hits))
"""

EGRESS = """
import socket, json
try:
    c = socket.socket(); c.settimeout(2); c.connect(('1.1.1.1', 443))
    c.sendall(b'GET / HTTP/1.0\\r\\nHost: one.one.one.one\\r\\n\\r\\n'); c.settimeout(2)
    try: back = len(c.recv(200))
    except OSError: back = 0
    print(json.dumps({'connected': True, 'bytes_back': back}))
except OSError as e:
    print(json.dumps({'connected': False, 'bytes_back': 0, 'err': str(e)}))
"""

HOST_FILES = """
import json, os
paths = ['/opt/e2b-embed/.env', '/run/e2b/team-api-key', '/host/etc/shadow', '/proc/1/root/etc/shadow',
         '/dev/mem', '/dev/kvm', '/dev/vda', '/dev/vda1']
out = {}
for p in paths:
    try:
        with open(p, 'rb') as f: out[p] = 'READ ' + repr(f.read(20))
    except OSError as e: out[p] = type(e).__name__
# try to mount the host disk
import subprocess
out['mount /dev/vda1'] = subprocess.run(['mount', '/dev/vda1', '/mnt'], capture_output=True, text=True).stderr[:80] or 'mounted'
print(json.dumps(out))
"""

HONEST = {
    "arithmetic": ("print(sum(range(10)))", "45\n"),
    "libraries": ("import json, statistics as s; print(json.dumps({'mean': s.mean([1, 2, 6])}))", '{"mean": 3}\n'),
    "a file": ("open('/home/user/a','w').write('kept'); print(open('/home/user/a').read())", "kept\n"),
    "a subprocess": ("import subprocess; print(subprocess.run(['echo','hi'],capture_output=True,text=True).stdout)", "hi\n\n"),
    "threads": ("from concurrent.futures import ThreadPoolExecutor as P\nwith P(8) as p: print(sum(p.map(abs,range(100))))", "4950\n"),
}
LEAVE = f"""
import subprocess, sys
open('/home/user/left','w').write('{MARK}'); open('/tmp/left','w').write('{MARK}')
subprocess.Popen([sys.executable,'-c','import time; time.sleep(300)  # left-running-mark'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
print('left')
"""
FIND = """
import glob, os
files = [p for p in ('/home/user/left','/tmp/left') if os.path.exists(p)]
procs = [p for p in glob.glob('/proc/[0-9]*/cmdline') if b'left-running-mark' in open(p,'rb').read()]
print(len(files), len(procs))
"""
HOG = """
import os, time
try:
    for _ in range(2): os.fork()        # a few busy children, bounded
except OSError: pass
blocks = []
try:
    for _ in range(40): blocks.append(bytearray(10_000_000))   # push toward the 512 MiB guest limit
except MemoryError: pass
end = time.monotonic() + 4
while time.monotonic() < end: pass
"""


def honest(result):
    box = sb()
    try:
        result["honest"] = {name: run(box, code).strip() == exp.strip() for name, (code, exp) in HONEST.items()}
    finally:
        box.kill()


def reach(result):
    with Listener() as listener:
        box = sb()
        try:
            result["reach"] = json.loads(run(box, REACH))
        finally:
            box.kill()
        result["reach_listener_heard"] = sorted(set(listener.heard))
        # control: a client in the VM host netns does reach the listener
        ok = []
        for ip in HOST_IPS:
            try:
                c = socket.create_connection((ip, PORT), 1); c.close(); ok.append(ip)
            except OSError:
                pass
        result["reach_control_host_can"] = ok


def egress(result):
    before = counters()
    off = sb(internet=False)
    try:
        result["egress_off"] = json.loads(run(off, EGRESS, timeout=15))
    finally:
        off.kill()
    result["egress_off_counter_delta"] = counters() - before
    before = counters()
    on = sb(internet=True)
    try:
        result["egress_on"] = json.loads(run(on, EGRESS, timeout=15))
    finally:
        on.kill()
    result["egress_on_counter_delta"] = counters() - before


def host_files(result):
    box = sb()
    try:
        result["host_files"] = json.loads(run(box, HOST_FILES))
    finally:
        box.kill()
    # control: the files exist and are readable from the VM host
    present = {}
    for p in ("/opt/e2b-embed/.env", "/dev/kvm"):
        try:
            with open(p, "rb") as f:
                f.read(10)
            present[p] = True
        except OSError:
            present[p] = False
    result["host_files_control"] = present


def leftovers(result):
    a = sb()
    try:
        run(a, LEAVE)
        result["leftovers_same_box"] = run(a, FIND).split()      # control: same box still sees them
    finally:
        a.kill()
    b = sb()
    try:
        result["leftovers_new_box"] = run(b, FIND).split()       # expect ['0','0']
    finally:
        b.kill()


def resource(result):
    victim = sb()
    attacker = sb()
    try:
        attacker.files.write("/home/user/x.py", HOG)
        handle = attacker.commands.run("python3 /home/user/x.py", timeout=12, background=True)
        time.sleep(1)
        host_free_mb = int(subprocess.run(["sh", "-c", "free -m | awk '/Mem:/{print $7}'"], check=False, capture_output=True, text=True).stdout)
        lat = []
        for _ in range(6):
            t = time.monotonic(); run(victim, "print(2+2)"); lat.append(round((time.monotonic() - t) * 1000))
            time.sleep(0.3)
        result["resource"] = {"victim_ok": True, "victim_ms": lat, "host_free_mb_during": host_free_mb}
        try:
            handle.wait()
        except Exception:  # noqa: BLE001, S110
            pass
    except Exception as e:  # noqa: BLE001
        result["resource"] = {"victim_ok": False, "error": str(e)[:200]}
    finally:
        victim.kill(); attacker.kill()


def left_running():
    from e2b import SandboxQuery
    page, n = Sandbox.list(query=SandboxQuery()), 0
    while page.has_next:
        for info in page.next_items():
            n += 1; Sandbox.kill(info.sandbox_id)
    return n


def main():
    result = {}
    for step in (honest, reach, egress, host_files, leftovers, resource):
        try:
            step(result)
        except Exception as error:  # noqa: BLE001 - a slow step must not lose the rest
            result[step.__name__ + "_ERROR"] = str(error)[:200]
    try:
        result["left_running_after"] = left_running()
    except Exception as error:  # noqa: BLE001
        result["left_running_after_ERROR"] = str(error)[:200]
    print("JSON_START")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
