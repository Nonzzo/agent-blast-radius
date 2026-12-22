"""Talks to a real server over HTTP. Covers what the conformance suite doesn't check."""

import http.client
import json
import threading

import pytest

from toolserver.__main__ import MAX_BODY, make_server
from toolserver.protocol import VERSION
from toolserver.tools import TOOLS, Tool

META = {"io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientCapabilities": {}}


def explode(_arguments):
    raise RuntimeError("password=FAKE-hunter2")


BROKEN = Tool("broken", "Always crashes.", {"type": "object"}, explode)


@pytest.fixture(scope="module")
def port():
    server = make_server(0, (*TOOLS, BROKEN))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def send(port, body, headers=(), path="/mcp", verb="POST"):
    """Send raw bytes and an exact header list, so tests can break the rules."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.putrequest(verb, path, skip_host=True, skip_accept_encoding=True)
    for name, value in headers:
        connection.putheader(name, value)
    connection.endheaders(body)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, json.loads(data) if data else None


def request(port, method, params=None, drop=(), extra=(), **replace):
    params = {"_meta": META, **(params or {})}
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    headers = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Content-Length": str(len(body)),
               "MCP-Protocol-Version": VERSION, "Mcp-Method": method}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    headers |= {name.replace("_", "-"): value for name, value in replace.items()}
    return send(port, body, [item for item in headers.items() if item[0] not in drop] + list(extra))


def raw(port, body: bytes):
    return send(port, body, [("Host", f"127.0.0.1:{port}"), ("Content-Type", "application/json"),
                             ("Content-Length", str(len(body)))])


def echo(port, arguments, **options):
    return request(port, "tools/call", {"name": "echo", "arguments": arguments}, **options)


def test_echo_returns_the_text_unchanged(port):
    text = 'Hello, 世界 "quoted"\n\ud83d\ude00'
    status, reply = echo(port, {"text": text})
    assert status == 200
    assert reply["id"] == 7
    assert reply["result"]["content"] == [{"type": "text", "text": text.encode("utf-16", "surrogatepass").decode("utf-16")}]
    assert reply["result"]["isError"] is False


@pytest.mark.parametrize("arguments", [{}, {"text": 5}, {"text": "a", "other": "b"}, {"text": "x" * 1001}])
def test_bad_arguments_are_a_tool_error_the_model_can_fix(port, arguments):
    status, reply = echo(port, arguments)
    assert status == 200
    assert reply["result"]["isError"] is True


def test_a_crash_does_not_leak_details(port):
    status, reply = request(port, "tools/call", {"name": "broken"})
    assert (status, reply["error"]) == (500, {"code": -32603, "message": "Internal error"})


def test_unknown_tool(port):
    assert request(port, "tools/call", {"name": "nope"})[1]["error"]["code"] == -32602


def test_header_and_body_must_name_the_same_tool(port):
    status, reply = echo(port, {"text": "a"}, Mcp_Name="broken")
    assert (status, reply["error"]["code"]) == (400, -32020)


@pytest.mark.parametrize("name, value", [("Mcp-Name", "echo"), ("Mcp-Method", "tools/call"),
                                         ("MCP-Protocol-Version", VERSION)])
def test_repeated_headers_are_refused(port, name, value):
    status, reply = echo(port, {"text": "a"}, extra=[(name, value)])
    assert (status, reply["error"]["code"]) == (400, -32020)


def test_older_clients_are_told_which_version_to_use(port):
    body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
    status, reply = raw(port, body)
    assert status == 400
    assert VERSION in reply["error"]["message"]


@pytest.mark.parametrize("body, code", [
    (b"{", -32700),
    (b"\xff", -32700),
    (b'{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}', -32700),
    (b'{"jsonrpc":"2.0","id":NaN,"method":"tools/list"}', -32700),
    (b"[" * 60_000, -32700),
    (b"[]", -32600),
    (b'{"jsonrpc":"2.0","id":null,"method":"tools/list"}', -32600),
    (b'{"jsonrpc":"2.0","id":true,"method":"tools/list"}', -32600),
    (b'{"jsonrpc":"2.0","id":1,"method":["tools/list"]}', -32600),
    (b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}', -32602),
])
def test_malformed_bodies(port, body, code):
    status, reply = raw(port, body)
    assert (status, reply["error"]["code"]) == (400, code)


@pytest.mark.parametrize("replace", [
    {"Host": "evil.example"}, {"Origin": "http://evil.example"}, {"Origin": "null"}, {"Origin": "http://127.0.0.1:1"},
])
def test_web_pages_cannot_reach_the_server(port, replace):
    assert request(port, "tools/list", **replace) == (403, None)


def test_http_rules(port):
    assert request(port, "tools/list", Content_Type="text/plain")[0] == 415
    assert request(port, "tools/list", drop=("Content-Length",))[0] == 411
    host = ("Host", f"127.0.0.1:{port}")
    assert send(port, b"", [host], verb="GET")[0] == 405
    assert send(port, b"{}", [host, ("Content-Length", "2")], path="/other")[0] == 404
    big = b"x" * (MAX_BODY + 1)
    assert send(port, big, [host, ("Content-Length", str(len(big)))])[0] == 413


def test_server_listens_on_localhost_only():
    server = make_server(0)
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()
