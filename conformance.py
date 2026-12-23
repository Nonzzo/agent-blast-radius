"""Run the official MCP conformance scenarios that apply to what this server supports.

Most run against the real server. The suite calls tools by fixed names, so two scenarios use the
same protocol code with diagnostic tools added. Nothing hostile runs, so this works on the Mac.
"""

import os
import re
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from toolserver.__main__ import make_server
from toolserver.auth import Auth, Caller
from toolserver.limits import RateLimit
from toolserver.tools import ECHO, Tool, ToolError

SUITE = "@modelcontextprotocol/conformance@0.2.0"
REAL = ["server-stateless", "tools-list", "caching", "dns-rebinding-protection", "http-header-validation"]
BASELINE = Path(__file__).with_name("conformance-baseline.yml")
WITH_DIAGNOSTIC_TOOLS = ["tools-call-simple-text", "tools-call-error"]


class NoTokens(Auth):
    """The suite can't send a token, so this copy lets everyone in. The real server has no such switch."""

    def authenticate(self, headers) -> Caller:
        return Caller("conformance", "none", "none", frozenset({"echo"}), "none")


def fail(_arguments, _call) -> str:
    raise ToolError("This tool intentionally returns an error for testing")


EMPTY = {"type": "object", "additionalProperties": False}
DIAGNOSTIC = (
    Tool("test_simple_text", "Conformance fixture.", "echo", EMPTY,
         lambda _arguments, _call: "This is a simple text response for testing."),
    Tool("test_error_handling", "Conformance fixture.", "echo", EMPTY, fail),
)


def start(tools) -> str:
    server = make_server(0, tools, NoTokens("", "", "", {}), audit=lambda _line: None,
                         rate=RateLimit(per_minute=60_000, burst=1000))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}/mcp"


def run(scenario: str, url: str, folder: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["npx", "--yes", SUITE, "server", "--url", url, "--scenario", scenario, "--spec-version", "2026-07-28",
         "--expected-failures", str(BASELINE)],
        check=False, capture_output=True, text=True, timeout=90, cwd=folder, env={**os.environ, "NO_COLOR": "1"},
    )


def main() -> int:
    real, diagnostic = start((ECHO,)), start((ECHO, *DIAGNOSTIC))
    jobs = [(name, real) for name in REAL] + [(name, diagnostic) for name in WITH_DIAGNOSTIC_TOOLS]
    failed = 0
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=4) as pool:
        subprocess.run(["npx", "--yes", SUITE, "--version"], check=True, capture_output=True, timeout=90, cwd=folder)
        for (name, _), done in zip(jobs, pool.map(lambda job: run(*job, folder), jobs), strict=True):
            failed += done.returncode != 0
            counts = re.search(r"Passed: (\d+)/(\d+)", done.stdout)
            detail = f"{counts[1]} of {counts[2]} checks" if counts else "no result"
            if counts and counts[1] != counts[2] and done.returncode == 0:
                detail += ", the rest listed in conformance-baseline.yml"
            print(f"{'PASS' if done.returncode == 0 else 'FAIL'}  {name}  ({detail})", flush=True)
            if done.returncode or "-v" in sys.argv:
                print(done.stdout + done.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
