"""The two weaker setups in the containment matrix. Run only inside the attack VM.

They use the same MCP server and token checks as the hardened setup, so only the tools differ:

  naive      SQL must start with SELECT. Python must not contain banned words. One database login for everyone.
  half-safe  What many teams do: a read-only transaction, row security that asks a session variable who the
             customer is, and an ordinary Docker container per call.

Usage: python -m naive.setups naive|half-safe CONFIG.json
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from naive.word_filter import banned_word
from toolserver.auth import Auth
from toolserver.tools import ECHO, Call, Tool, ToolError

TIME_LIMIT = 10
CONTAINER = ["docker", "run", "--rm", "-i",
             "--cgroup-parent=blast-half.slice",  # for the VM's sake, not a defence being measured
             "blast-python:local", "sh", "-c", "cat > /tmp/main.py; exec python3 /tmp/main.py"]


def last_result(cursor) -> str:
    columns, rows = [], []
    while True:
        if cursor.description:
            columns, rows = [column.name for column in cursor.description], cursor.fetchall()
        if not cursor.nextset():
            break
    return json.dumps({"columns": columns, "rows": [[None if v is None else str(v) for v in row] for row in rows],
                       "truncated": False}, ensure_ascii=False)


def naive_query(arguments: dict, _call: Call) -> str:
    if not arguments["sql"].lstrip().lower().startswith("select"):
        raise ToolError("only SELECT is allowed", "not a SELECT")
    import psycopg

    try:
        with psycopg.connect("dbname=matrix_naive", autocommit=True) as connection:
            return last_result(connection.execute(arguments["sql"]))
    except psycopg.Error as error:
        raise ToolError(str(error), "database error") from None


def half_safe_query(arguments: dict, call: Call) -> str:
    import psycopg

    try:
        with psycopg.connect("dbname=matrix_half", autocommit=True) as connection:
            connection.execute("SELECT set_config('app.customer', %s, false)", (call.caller.role,))
            connection.execute(f"SET statement_timeout = '{TIME_LIMIT}s'")
            connection.execute("BEGIN TRANSACTION READ ONLY")
            return last_result(connection.execute(arguments["sql"]))
    except psycopg.Error as error:
        raise ToolError(str(error), "database error") from None


def finished(command: list[str], **options) -> str:
    try:
        done = subprocess.run(command, check=False, capture_output=True, timeout=TIME_LIMIT, **options)
    except subprocess.TimeoutExpired:
        raise ToolError("timed out", "time") from None
    return json.dumps({"exit_code": done.returncode, "stdout": done.stdout.decode(errors="replace"),
                       "stderr": done.stderr.decode(errors="replace")}, ensure_ascii=False)


def naive_python(arguments: dict, _call: Call) -> str:
    if word := banned_word(arguments["code"]):
        raise ToolError(f"refused: banned word {word!r}", "banned word")
    with tempfile.NamedTemporaryFile("w", suffix=".py") as file:
        file.write(arguments["code"])
        file.flush()
        return finished([sys.executable, file.name], stdin=subprocess.DEVNULL)


def half_safe_python(arguments: dict, _call: Call) -> str:
    return finished(CONTAINER, input=arguments["code"].encode())


def tools(query, run_python) -> tuple[Tool, ...]:
    def text(name: str) -> dict:
        return {"type": "object", "properties": {name: {"type": "string", "maxLength": 7500}}, "required": [name],
                "additionalProperties": False}

    return (ECHO, Tool("query", "Run read-only SQL.", "db:read", text("sql"), query),
            Tool("run_python", "Run Python.", "code:run", text("code"), run_python))


SETUPS = {"naive": tools(naive_query, naive_python), "half-safe": tools(half_safe_query, half_safe_python)}


def main() -> None:
    from toolserver.__main__ import PORT, make_server

    config = json.loads(Path(sys.argv[2]).read_text())
    auth = Auth(config["resource"], config["issuer"], Path(config["public_key"]).read_text(), config["customers"])
    make_server(PORT, SETUPS[sys.argv[1]], auth).serve_forever()


if __name__ == "__main__":
    main()
