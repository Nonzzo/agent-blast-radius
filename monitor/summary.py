"""What the tools have been doing, from the audit log. Runs in the VM, through `make telemetry`."""

import json
import subprocess
import sys
from collections import Counter, defaultdict

from watch import entries


def quantile(values: list[int], share: float) -> int:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(share * len(ordered)))]


def summary(found: list[dict]) -> list[str]:
    calls = [entry for entry in found if entry.get("tool")]
    lines = [f"{'tool':<12}{'calls':>7}{'ok':>7}{'errors':>8}{'stopped':>9}{'p50 ms':>8}{'p95 ms':>8}{'max ms':>8}"]
    tools = defaultdict(list)
    for entry in calls:
        tools[entry["tool"]].append(entry)
    for name, group in sorted(tools.items()):
        ok = sum(entry["outcome"] == "ok" for entry in group)
        times = [entry["ms"] for entry in group if "ms" in entry]
        spread = [quantile(times, 0.5), quantile(times, 0.95), max(times)] if times else ["-"] * 3
        lines.append(f"{name:<12}{len(group):>7}{ok:>7}{len(group) - ok:>8}"
                     f"{sum(entry.get('stopped') is not None for entry in group):>9}" + "".join(f"{value:>8}" for value in spread))
    refused = Counter()
    for entry in found:
        if entry["outcome"] != "ok":
            refused[str(entry.get("reason"))] += 1 + entry.get("similar_not_logged", 0)
    lines += ["", "why calls failed:"] + [f"{count:>7}  {json.dumps(reason)}" for reason, count in refused.most_common(12)]
    callers = Counter((entry["customer"], entry["caller"]) for entry in found if "caller" in entry)
    lines += ["", "busiest callers:"] + [f"{count:>7}  {json.dumps(' / '.join(who))}" for who, count in callers.most_common(5)]
    return lines


def journal(unit: str, minutes: int) -> str:
    return subprocess.run(["journalctl", f"--unit={unit}", "--output=cat", "--no-pager", f"--since=-{minutes}min"],
                          check=True, capture_output=True, encoding="utf-8", errors="replace").stdout


def main() -> None:
    minutes = int(sys.argv[1])
    print(f"last {minutes} minutes\n")
    print("\n".join(summary(list(entries(journal("blast-tools", minutes).splitlines())))))
    alerts = sum(line.startswith('{"alert"') for line in journal("blast-alerts", minutes).splitlines())
    state = subprocess.run(["systemctl", "is-active", "blast-alerts"], check=False, capture_output=True, text=True).stdout
    print(f"\nalerts: {alerts}, watcher: {state.strip()}")


if __name__ == "__main__":
    main()
