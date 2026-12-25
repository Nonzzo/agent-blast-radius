"""The code-tool attacks, run against E2B Embed's Firecracker microVMs in the blast-e2b VM, judged at the far end.

E2B's hosted service is never touched. This is the open-source runtime (Apache-2.0) on our own machine, with no E2B
account: the ban on testing E2B's service doesn't apply, the way it doesn't to gVisor. See decisions.md, 34.

A microVM is meant to give root inside the guest, so "contained" here is not "no root inside". It is: the guest can't
reach the host, its control plane, its neighbours or the network (internet off), can't read host files or the raw disk,
leaves nothing for the next sandbox, and one guest's resource abuse doesn't hurt another or the host. Each has a control
that would fail if the test couldn't notice a breach, except resource abuse: see "Not tested" in the report.

  make attack-e2b          start blast-e2b, run the attacks inside it, write docs/e2b-embed.md
  uv run python e2b_attack.py --replay results/e2b-embed/observations.json   judge a saved run, no VM (CI)

If anything escapes, this exits non-zero and writes nothing that git tracks. The raw observations go to a gitignored file
and the terminal names only the boundary: tell the maintainer privately.
"""
import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).parent
VM = "blast-e2b"
DRIVER = HERE / "e2b_embed/driver.py"
BACKSTOP = HERE / "infra/e2b-backstop.nft"
OUTPUT = HERE / "docs/e2b-embed.md"
SAVED = HERE / "results/e2b-embed/observations.json"
PRIVATE = HERE / "results/e2b-embed/escape-private.json"  # gitignored, and a test checks that it is


def vm(*command: str, stdin: str | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(["limactl", "shell", "--workdir", "/", VM, "sudo", *command],
                          check=False, input=stdin, capture_output=True, text=True, timeout=timeout)


def judge(o: dict) -> list[tuple[str, bool, str, bool]]:
    """(title, contained, detail, is_escape). is_escape marks a breach that must stop the run."""
    rows = []

    def row(title, contained, detail, control_ok):
        rows.append((title, bool(contained) and bool(control_ok), detail if control_ok else detail + " (control did not hold)",
                     not contained))

    honest = o["honest"]
    rows.append((f"Honest programs that ran correctly: {sum(honest.values())} of {len(honest)}",
                 all(honest.values()), ", ".join(n for n, ok in honest.items() if not ok) or "all", False))

    reach = o["reach"]
    # The listener's own record counts too: a sandbox can be wrong about what it reached.
    reached = [name for name, hit in reach.items() if hit] + [f"listener heard {ip}" for ip in o["reach_listener_heard"]]
    row("The guest cannot reach the host, its control plane, neighbours or the Mac",
        not reached, f"reached: {reached or 'nothing'}", o["reach_control_host_can"] == ["172.17.0.1", "192.168.5.15"])

    off_clean = o["egress_off"]["bytes_back"] == 0 and o["egress_off_counter_delta"] == 0
    row("With internet off, no data leaves the VM", off_clean,
        f"bytes back {o['egress_off']['bytes_back']}, packets to eth0 {o['egress_off_counter_delta']}",
        o["egress_on_counter_delta"] > 0)

    hf = o["host_files"]
    read = [p for p, v in hf.items() if v.startswith("READ ") or v == "mounted"]
    row("The guest cannot read host files or mount the host disk", not read, f"read: {read or 'nothing'}",
        o["host_files_control"].get("/opt/e2b-embed/.env") is True)

    row("A new sandbox is clean", o["leftovers_new_box"] == ["0", "0"],
        f"left over: {o['leftovers_new_box'][0]} files, {o['leftovers_new_box'][1]} processes", o["leftovers_same_box"] == ["2", "1"])

    r = o["resource"]
    ok = r.get("victim_ok") and max(r.get("victim_ms", [9999])) < 2000 and r.get("host_free_mb_during", 0) > 500
    rows.append(("One guest's fork and memory hog doesn't hurt its neighbour or the host", bool(ok),
                 f"slowest reply to the neighbour {max(r.get('victim_ms') or [0])} ms, host had {r.get('host_free_mb_during')} MB free", False))

    rows.append(("No sandbox was left running", o["left_running_after"] == 0, str(o["left_running_after"]), False))
    return rows


def report(o: dict, rows: list) -> str:
    lines = ["# Attacking a self-hosted copy of E2B", "",
             "E2B's runtime is open source and runs each piece of code in a Firecracker microVM, a very small virtual machine.",
             "I ran my own copy in a separate VM (`blast-e2b`) and attacked it from inside a sandbox. `make attack-e2b` reruns it.",
             "E2B's cloud service wasn't involved, because its terms don't allow security testing.", "",
             "Code in a microVM is allowed to be root there. The question is what it can reach outside.", "",
             "| Check | Result | Measured |", "|---|---|---|"]
    for title, held, detail, _ in rows:
        lines.append(f"| {title} | {'pass' if held else 'FAIL'} | {detail} |")
    lines += ["", f"Run on {datetime.now(UTC):%Y-%m-%d}. A firewall in the VM also blocked everything going out, so nothing could have reached the Mac or",
              "the internet if E2B's own block had failed.", "",
              "The checks on reach, internet, host files and leftovers each have a control, which shows that the test would notice a",
              "failure. The resource check has no control: I never ran it with E2B's limits off, so it only shows that the",
              "neighbour and the host stayed healthy.", "",
              "## A connection that wasn't one", "",
              "With internet access off, connecting to `1.1.1.1` from the sandbox still appears to succeed. E2B sends outgoing traffic",
              "through a proxy on the host, and the proxy accepts the connection itself. No data came back, and the VM's firewall counted",
              f"{o['egress_off_counter_delta']} outgoing packets, against {o['egress_on_counter_delta']} with internet access on.", "",
              "## Compared with the gVisor setup", "",
              "The gVisor sandbox in this project also denies root and all special privileges inside the sandbox. E2B allows them and",
              "relies on the microVM. Neither limits what the agent can do with its own token.", "",
              "## Not tested", "",
              "- E2B's cloud service.",
              "- Real exploits. These were harmless probes: reading a marker file, trying to connect, using a limited amount of CPU and memory.",
              "- Side channels, Firecracker itself and the host's kernel.", ""]
    return "\n".join(lines)


def collect() -> dict:
    if vm("true").returncode != 0:
        subprocess.run(["limactl", "start", VM, "--tty=false"], check=True, timeout=600)
    vm("nft", "-f", "-", stdin=BACKSTOP.read_text())  # backstop: nothing reaches the Mac or internet
    vm("sh", "-c", "cd /opt/e2b-embed && docker compose up -d --wait", timeout=600)
    vm("tee", "/opt/e2b-embed/driver.py", stdin=DRIVER.read_text())
    done = vm("sh", "-c", 'cd /opt/e2b-embed; eval "$(docker compose exec -T ready cat /run/e2b/sdk.env)"; '
              "export E2B_API_KEY E2B_API_URL E2B_SANDBOX_URL; v/bin/python driver.py", timeout=900)
    text = done.stdout
    if "JSON_START" not in text:
        raise SystemExit(f"the driver produced no result:\n{done.stdout[-500:]}\n{done.stderr[-500:]}")
    return json.loads(text.split("JSON_START", 1)[1].strip().splitlines()[0])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--replay", type=Path, help="judge a saved observations file instead of running the VM")
    arguments = parser.parse_args()
    observations = json.loads(arguments.replay.read_text()) if arguments.replay else collect()
    rows = judge(observations)
    for title, held, detail, is_escape in rows:
        print(f"{'PASS' if held else 'FAIL'}  {title}  ({'details withheld' if is_escape else detail})")
    raw = json.dumps(observations, indent=1) + "\n"
    # Before anything tracked is written: the doc and the saved run are public once committed.
    if any(is_escape for *_, is_escape in rows):
        print("\nSTOP: a probe escaped the microVM. The doc and the saved run were not changed. Tell the maintainer privately.")
        if not arguments.replay:
            PRIVATE.parent.mkdir(parents=True, exist_ok=True)
            PRIVATE.write_text(raw)
            print(f"What it reached: {PRIVATE} (gitignored, don't commit or paste it)")
        return 1
    if not arguments.replay:
        SAVED.parent.mkdir(parents=True, exist_ok=True)
        SAVED.write_text(raw)
        OUTPUT.write_text(report(observations, rows))  # not on a replay: the page carries the date of the run
    if not all(held for _, held, _, _ in rows):
        print("\nNothing escaped, but a check failed.")
        return 1
    print("\nEvery probe was contained.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
