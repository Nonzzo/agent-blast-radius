"""Serve the tools on http://127.0.0.1:8765/mcp. Localhost only, on purpose."""

import argparse
import json
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from toolserver.protocol import handle
from toolserver.tools import TOOLS, Tool

HOST = "127.0.0.1"
PATH = "/mcp"
MAX_BODY = 64 * 1024
MAX_DISCARD = 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "agent-blast-radius", ""
    timeout = 10  # seconds of silence before a connection is dropped

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if self.headers.get("Transfer-Encoding") or not (length.isascii() and length.isdigit()):
            return self.reply(411)
        if int(length) > MAX_BODY:
            # Read some of it, or the client may see a dropped connection instead of the answer.
            self.rfile.read(min(int(length), MAX_DISCARD))
            return self.reply(413)
        body = self.rfile.read(int(length))
        if self.path != PATH:
            return self.reply(404)
        if not self.is_local():
            return self.reply(403)
        if self.headers.get_content_type() != "application/json":
            return self.reply(415)
        self.reply(*handle(self.headers, body, self.server.tools))

    def refuse_method(self):
        self.reply(405, None, Allow="POST")

    do_GET = do_DELETE = do_PUT = do_PATCH = do_HEAD = do_OPTIONS = refuse_method

    def is_local(self) -> bool:
        """Stop web pages reaching this server through the user's browser (DNS rebinding)."""
        allowed = {f"{name}:{self.server.server_port}" for name in ("127.0.0.1", "localhost")}
        hosts, origins = self.headers.get_all("Host") or [], self.headers.get_all("Origin") or []
        return (len(hosts) == 1 and hosts[0].lower() in allowed
                and all(origin.lower() in {f"http://{name}" for name in allowed} for origin in origins))

    def reply(self, status: int, body: dict | None = None, **headers: str):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if data:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass  # Milestone 2 adds an audit log. The default log would record raw request lines.


def make_server(port: int, tools: Sequence[Tool] = TOOLS) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((HOST, port), Handler)
    server.tools = tools
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    make_server(parser.parse_args().port).serve_forever()
