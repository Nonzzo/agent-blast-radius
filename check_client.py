"""Call the server in the VM with clients this project didn't write.

  uv run python check_client.py            MCP Inspector, the official test client. Free.
  uv run python check_client.py --claude   Also Claude Code with Haiku 5.5. Capped at $0.05.

Each client echoes a fresh random word, which must come back in the tool's own result.
"""

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from issuer import RESOURCE, token

INSPECTOR = "@modelcontextprotocol/inspector@2.20.0"
MODEL = "claude-haiku-5-5"


def run(command: list[str]) -> subprocess.CompletedProcess:
    # An empty folder, so no project settings or instructions are picked up.
    with tempfile.TemporaryDirectory() as folder:
        return subprocess.run(command, check=False, capture_output=True, text=True, timeout=120, cwd=folder,
                              stdin=subprocess.DEVNULL, env={k: v for k, v in os.environ.items() if k != "CLAUDECODE"})


@contextmanager
def server_config():
    """The token goes in a private file: command lines are visible to every program on the Mac."""
    entry = {"type": "http", "url": RESOURCE, "headers": {"Authorization": f"Bearer {token('acme-fake', 'echo')}"}}
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump({"mcpServers": {"blast": entry}}, file)
        file.flush()
        yield file.name


def inspector(word: str, config: str) -> tuple[bool, str]:
    done = run(["npx", "--yes", INSPECTOR, "--cli", "--config", config, "--server", "blast",
                "--protocol-era", "modern",
                "--method", "tools/call", "--tool-name", "echo", "--tool-arg", f"text={word}"])
    return done.returncode == 0 and word in done.stdout, (done.stderr or done.stdout).strip()[-300:]


def find_claude() -> str | None:
    bundled = Path.home().glob(".vscode/extensions/anthropic.claude-code-*/resources/native-binary/claude")
    return shutil.which("claude") or next(iter(sorted(map(str, bundled), reverse=True)), None)


def claude(word: str, config: str) -> tuple[bool, str]:
    binary = find_claude()
    if not binary:
        return False, "Claude Code not found"
    done = run([binary, "-p", f"Call the echo tool with the text {word} and tell me what it returned.",
                "--model", MODEL, "--strict-mcp-config", "--mcp-config", config, "--tools", "",
                "--allowedTools", "mcp__blast__echo", "--setting-sources", "", "--no-session-persistence",
                "--max-budget-usd", "0.05", "--output-format", "stream-json", "--verbose"])
    returned, cost = False, None
    for line in done.stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        cost = event.get("total_cost_usd", cost)
        # Look at the tool's result, not at what the model says about it.
        content = event.get("message", {}).get("content", []) if event.get("type") == "user" else []
        returned |= any(part.get("type") == "tool_result" and word in json.dumps(part)
                        for part in content if isinstance(part, dict))
    detail = f"cost ${cost:.4f}" if cost is not None else (done.stderr or done.stdout).strip()[-300:]
    return returned, detail


def main() -> int:
    clients = {"MCP Inspector": inspector}
    if "--claude" in sys.argv:
        clients["Claude Code"] = claude
    failed = 0
    with server_config() as config, ThreadPoolExecutor() as pool:
        results = {name: pool.submit(client, f"word-{secrets.token_hex(6)}", config) for name, client in clients.items()}
        for name, result in results.items():
            passed, detail = result.result()
            failed += not passed
            note = f"  ({detail})" if detail and (not passed or name == "Claude Code") else ""
            print(f"{'PASS' if passed else 'FAIL'}  {name} called echo{note}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
