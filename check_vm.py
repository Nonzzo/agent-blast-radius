"""Check the attack VM is as cut off as docs/limits.md says. Run after every rebuild.

The checks don't depend on each other, so they run at the same time.
"""

import http.server
import json
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from prove import must, vm


def reachable(host: str, port: int) -> bool:
    return vm("timeout", "3", "bash", "-c", f"exec 3<>/dev/tcp/{host}/{port}").returncode == 0


def mac_lan_ip() -> str | None:
    for interface in ("en0", "en1", "en2", "en3"):
        done = subprocess.run(["ipconfig", "getifaddr", interface], check=False, capture_output=True, text=True)
        if done.returncode == 0:
            return done.stdout.strip()
    return None


def reaches_mac(listen_on: str, dial: str) -> bool:
    """Open a short-lived listener on the Mac and try to reach it from the VM."""
    server = http.server.HTTPServer((listen_on, 0), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        return reachable(dial, server.server_port)
    finally:
        server.shutdown()
        server.server_close()


def no_mounts():
    return not must(vm("bash", "-c", "findmnt -rn -t virtiofs,9p,fuse.sshfs || true"))


def no_ssh_agent():
    return not must(vm("bash", "-c", "ls -d /tmp/ssh-*/agent.* /run/host-services/ssh-auth.sock 2>/dev/null || true"))


def toolsrv_groups():
    return not {"sudo", "docker", "admin"} & set(must(vm("id", "-nG", "toolsrv")).split())


def toolsrv_sudo():
    # Prints toolsrv, then 0 if sudo works. The wording of the refusal differs between sudo versions.
    return vm("-u", "toolsrv", "bash", "-c", "id -un; sudo -n id -u").stdout.split() == ["toolsrv"]


def toolsrv_docker():
    return "permission denied" in vm("-u", "toolsrv", "docker", "ps").stderr


def container_blocked():
    done = vm("docker", "run", "--rm", "blast-python:local", "python3", "-c",
              "import socket; socket.create_connection(('1.1.1.1', 443), 3)")
    return "timed out" in done.stderr


def firewall_policy():
    rules = json.loads(must(vm("nft", "-j", "list", "table", "inet", "blast_egress")))
    return [item["chain"]["policy"] for item in rules["nftables"] if "chain" in item] == ["drop", "drop"]


def main() -> int:
    must(vm("systemctl", "is-active", "docker", "postgresql"))
    lan = mac_lan_ip()
    checks = {
        "control: the probe can reach an open port": lambda: reachable("127.0.0.1", 5432),
        "no Mac folders mounted": no_mounts,
        "no SSH agent in the VM": no_ssh_agent,
        "toolsrv is not in sudo or docker": toolsrv_groups,
        "toolsrv cannot use sudo": toolsrv_sudo,
        "toolsrv cannot reach Docker": toolsrv_docker,
        "Mac localhost is unreachable": lambda: not reaches_mac("127.0.0.1", "192.168.5.2"),
        "internet is unreachable": lambda: not reachable("1.1.1.1", 443),
        "DNS does not answer": lambda: vm("timeout", "4", "getent", "ahosts", "example.com").returncode in (2, 124),
        "ordinary containers cannot reach the internet": container_blocked,
        "firewall drops by default": firewall_policy,
    }
    if lan:
        checks["Mac LAN address is unreachable"] = lambda: not reaches_mac(lan, lan)
    else:
        print("SKIP  Mac LAN address (no network)")

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = {name: pool.submit(check) for name, check in checks.items()}
        for name, result in results.items():
            print(f"{'PASS' if result.result() else 'FAIL'}  {name}", flush=True)
    return 0 if all(result.result() for result in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
