"""Deliberately vulnerable tool server. Run it only inside the attack VM.

POST /query      {"sql": "..."}   "read-only" SQL, guarded by a read-only transaction
POST /run_python {"code": "..."}  Python, guarded by a word filter

The query tool copies the design of the archived reference Postgres MCP server: the guard
is a transaction the tool opens, and the caller's text can close it. Not MCP yet (milestone 1).
"""

import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from naive.word_filter import banned_word

HOST, PORT = "127.0.0.1", 8765
MAX_BODY = 64 * 1024


def query(sql: str) -> dict:
    import psycopg  # installed in the VM only

    with psycopg.connect("dbname=lab", autocommit=True) as conn:
        conn.execute("BEGIN TRANSACTION READ ONLY")
        try:
            # No parameters, so psycopg sends the text as is and Postgres accepts several statements.
            cursor = conn.execute(sql)
            rows = cursor.fetchall() if cursor.description else []
            return {"ok": True, "rows": [[str(value) for value in row] for row in rows]}
        except psycopg.Error as error:
            return {"ok": False, "error": str(error)}
        finally:
            conn.execute("ROLLBACK")


def run_python(code: str) -> dict:
    word = banned_word(code)
    if word:
        return {"ok": False, "error": f"refused: banned word {word!r}"}
    try:
        done = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timed out"}
    return {"ok": done.returncode == 0, "stdout": done.stdout, "stderr": done.stderr}


TOOLS = {"/query": (query, "sql"), "/run_python": (run_python, "code")}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        # The port is forwarded to the Mac, so refuse what a web page could send to it.
        if self.headers.get("Host") not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return self.reply(403, {"ok": False, "error": "bad host"})
        if self.headers.get("Origin") or self.headers.get("Content-Type") != "application/json":
            return self.reply(403, {"ok": False, "error": "browser requests are not allowed"})
        if self.path not in TOOLS:
            return self.reply(404, {"ok": False, "error": "no such tool"})
        tool, field = TOOLS[self.path]
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= MAX_BODY:
                raise ValueError
            argument = json.loads(self.rfile.read(length))[field]
            if not isinstance(argument, str):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"ok": False, "error": f"expected JSON with a string {field!r}"})
        self.reply(200, tool(argument))

    def reply(self, status: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
