"""Serve the tools on http://127.0.0.1:8765/mcp. Localhost only, on purpose.

Usage: python -m toolserver CONFIG.json
"""

import io
import json
import re
import socket
import sys
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from toolserver.auth import Auth, AuthError
from toolserver.limits import LogLimit, RateLimit
from toolserver.protocol import handle
from toolserver.switches import KINDS, SwitchError, read
from toolserver.tools import ECHO, Call, Tool

HOST = "127.0.0.1"
PORT = 8765
PATH = "/mcp"
METADATA_PATH = "/.well-known/oauth-protected-resource"
MAX_BODY = 128 * 1024  # the longest code the tool takes, when a client escapes every character
MAX_DISCARD = 1024 * 1024
# Each open connection is a thread, and TasksMax in tools.service must cover them all plus the query workers.
MAX_OPEN = 64
MAX_WAITING = 24

# DEL, the C1 controls, and the zero-width, line/paragraph-separator and bidirectional-override characters: a terminal
# acts on these rather than showing them, so an attacker's text could hide or rewrite what the log reader sees.
TERMINAL_TRICKS = re.compile(r"[\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff]")


def tame(line: str) -> str:
    """Escapes the characters above as \\uXXXX. Stays valid JSON: each only ever sits inside a string, where that
    is exactly how JSON spells it, and it is at most six bytes, so the line still fits in one journal record."""
    return TERMINAL_TRICKS.sub(lambda found: f"\\u{ord(found[0]):04x}", line)


class Reader(io.RawIOBase):
    """Reads from a connection until a deadline. A plain timeout starts again with every byte that arrives."""

    def __init__(self, connection: socket.socket, seconds: float):
        self.connection, self.deadline = connection, time.monotonic() + seconds

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request took too long to arrive")
        self.connection.settimeout(left)
        return self.connection.recv_into(buffer)


class Server(ThreadingHTTPServer):
    """Anyone who can reach the port can open connections and send nothing. An honest request arrives within
    milliseconds, so when too many are unfinished, the one that has waited longest is closed."""

    request_queue_size = 128

    def __init__(self, address, handler):
        self.lock, self.open, self.waiting = threading.Lock(), 0, {}
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        oldest = None
        with self.lock:
            full = self.open >= MAX_OPEN
            if not full:
                self.open += 1
                self.waiting[request] = True
                if len(self.waiting) > MAX_WAITING:
                    oldest = next(iter(self.waiting))
                    del self.waiting[oldest]
        if full:
            return self.shutdown_request(request)
        if oldest:
            try:
                oldest.shutdown(socket.SHUT_RDWR)  # its thread sees the end of the stream and stops
            except OSError:
                pass  # already closed
        try:
            super().process_request(request, client_address)
        except RuntimeError:  # no thread could be started
            self.closed(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.closed(request)

    def received(self, request) -> bool:
        """The whole request is in. False if it was closed to make room."""
        with self.lock:
            return self.waiting.pop(request, False)

    def closed(self, request) -> None:
        with self.lock:
            self.waiting.pop(request, None)
            self.open -= 1

    def handle_error(self, request, client_address):
        error = sys.exception()
        if isinstance(error, ConnectionError | TimeoutError):
            return  # the client went away
        if self.refusals.allow(("error",)) is not None:
            self.audit(json.dumps({"error": type(error).__name__}))


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "agent-blast-radius", ""
    timeout = 10  # seconds for the whole request to arrive, and again for the reply to be taken

    def setup(self):
        super().setup()
        self.rfile.close()
        self.reader = Reader(self.connection, self.timeout)
        self.rfile = io.BufferedReader(self.reader)

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if self.headers.get("Transfer-Encoding") or not (length.isascii() and length.isdigit()):
            return self.reply(411)
        # Everything that can be refused from the headers is refused before the body is read.
        length = int(length)
        if length > MAX_BODY:
            return self.refuse(413, length)
        if self.path != PATH:
            return self.refuse(404, length)
        if not self.is_local():
            return self.refuse(403, length)
        try:
            caller = self.server.auth.authenticate(self.headers)
        except AuthError as error:
            # Nothing in a refused token can be believed, so only the reason is logged.
            self.audit(401, {"outcome": "refused", "reason": str(error)}, self.server.refusals, ("token",))
            invalid = 'error="invalid_token", ' if "Authorization" in self.headers else ""
            return self.refuse(401, length, **self.challenge(invalid, "db:read"))
        if self.headers.get_content_type() != "application/json":
            return self.refuse(415, length)
        body = self.rfile.read(length)
        if not self.server.received(self.connection) or len(body) < length:
            return None
        who = {"caller": caller.subject, "customer": caller.customer, "token_id": caller.token_id,
               "scopes": sorted(caller.scopes)}
        # After the body, not with the token: a request held open would otherwise get past a switch thrown meanwhile.
        try:
            off = read(self.server.switches) if self.server.switches else dict.fromkeys(KINDS, frozenset())
        except SwitchError as error:
            self.audit(503, who | {"outcome": "refused", "reason": f"switches: {error}"}, self.server.refusals, ("switches",))
            return self.reply(503)
        for kind, name, status in (("token", caller.token_id, 401), ("caller", caller.subject, 403)):
            if name in off[kind]:
                self.audit(status, who | {"outcome": "refused", "reason": f"{kind} switched off"}, self.server.refusals,
                           ("off", caller.customer, caller.subject))
                extra = self.challenge('error="invalid_token", ', "db:read") if status == 401 else {}
                return self.reply(status, None, **extra)
        call = Call(caller, {"outcome": "ok"})
        answer = handle(self.headers, body, self.server.tools, call, self.server.rate, off["tool"])
        if answer.status == 429:
            self.audit(429, who | call.log, self.server.floods, (caller.customer, caller.subject))
        else:
            self.audit(answer.status, who | call.log)
        extra = self.challenge('error="insufficient_scope", ', answer.needs_scope) if answer.needs_scope else {}
        self.reply(answer.status, answer.body, **extra)

    def do_GET(self):
        if self.path in (METADATA_PATH, METADATA_PATH + PATH) and self.is_local():
            return self.reply(200, self.server.auth.metadata(sorted({tool.scope for tool in self.server.tools})))
        self.refuse_method()

    def refuse_method(self):
        self.reply(405, None, Allow="POST")

    do_DELETE = do_PUT = do_PATCH = do_HEAD = do_OPTIONS = refuse_method

    def is_local(self) -> bool:
        """Stop web pages reaching this server through the user's browser (DNS rebinding)."""
        allowed = {f"{name}:{self.server.server_port}" for name in ("127.0.0.1", "localhost")}
        hosts, origins = self.headers.get_all("Host") or [], self.headers.get_all("Origin") or []
        return (len(hosts) == 1 and hosts[0].lower() in allowed
                and all(origin.lower() in {f"http://{name}" for name in allowed} for origin in origins))

    def challenge(self, error: str, scope: str) -> dict[str, str]:
        url = f"http://{HOST}:{self.server.server_port}{METADATA_PATH}{PATH}"
        return {"WWW-Authenticate": f'Bearer {error}scope="{scope}", resource_metadata="{url}"'}

    def audit(self, status: int, entry: dict, limit: LogLimit | None = None, key: tuple = ()) -> None:
        if limit:
            skipped = limit.allow(key)
            if skipped is None:
                return
            entry = entry | ({"similar_not_logged": skipped} if skipped else {})
        now = datetime.now(UTC).isoformat(timespec="milliseconds")
        line = json.dumps({"audit": 1, "time": now, "status": status} | entry, ensure_ascii=False)
        # Non-ASCII is left as itself, so the longest SQL still fits in one journal line. Broken characters must not
        # stop the log, and characters that move a terminal cursor or reorder text must not reach one who reads the log.
        self.server.audit(tame(line).encode(errors="backslashreplace").decode())

    def reply(self, status: int, body: dict | None = None, **headers: str):
        self.connection.settimeout(self.timeout)
        data = b""
        if body is not None:
            try:
                data = json.dumps(body, ensure_ascii=False).encode()
            except UnicodeEncodeError:  # half of a character pair, which UTF-8 can't hold
                data = json.dumps(body).encode()
        self.send_response(status)
        if data:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, status: int, length: int, **headers: str) -> None:
        """Answer without using the body. Some of it is still read, for a moment, or the client may see a
        dropped connection instead of the answer."""
        self.reply(status, None, **headers)
        self.reader.deadline = min(self.reader.deadline, time.monotonic() + 1)
        left = min(length, MAX_DISCARD)
        while left > 0 and (chunk := self.rfile.read1(65536)):
            left -= len(chunk)

    def log_message(self, *args):
        pass  # The default log records raw request lines. audit() writes what matters.


journal = threading.Lock()


def to_journal(line: str) -> None:
    # systemd collects this. The server can add lines but can't change old ones.
    with journal:  # or lines written at the same moment run together
        print(line, flush=True)


def make_server(port: int, tools: Sequence[Tool], auth: Auth, audit: Callable[[str], None] = to_journal,
                rate: RateLimit | None = None, switches: Path | None = None) -> Server:
    server = Server((HOST, port), Handler)
    server.tools, server.auth, server.audit, server.switches = tools, auth, audit, switches
    server.rate = rate or RateLimit(per_minute=120, burst=30)
    server.refusals, server.floods = LogLimit(per_minute=60, burst=30), LogLimit(per_minute=6, burst=3)
    return server


def main() -> None:
    from toolserver.database import Database, query_tool
    from toolserver.sandbox import Sandbox, code_tool

    config = json.loads(Path(sys.argv[1]).read_text())
    auth = Auth(config["resource"], config["issuer"], Path(config["public_key"]).read_text(), config["customers"])
    tools = (ECHO, query_tool(Database(config["database"])), code_tool(Sandbox(config["sandbox"])))
    make_server(PORT, tools, auth, switches=Path(config["switches"])).serve_forever()


if __name__ == "__main__":
    main()
