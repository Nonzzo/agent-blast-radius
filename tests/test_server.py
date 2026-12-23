"""Talks to a real server over HTTP. Covers what the conformance suite doesn't check."""

import http.client
import json
import socket
import subprocess
import sys
import threading
import time

import pytest

from issuer import ISSUER, RESOURCE, make_token, new_key
from toolserver.__main__ import MAX_BODY, MAX_WAITING, Handler, make_server
from toolserver.auth import Auth
from toolserver.limits import LogLimit, RateLimit, Slots
from toolserver.protocol import VERSION
from toolserver.tools import ECHO, Tool

META = {"io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientCapabilities": {}}
PRIVATE, PUBLIC = new_key()
AUTH = Auth(RESOURCE, ISSUER, PUBLIC, {"acme-fake": "c_test"})
TOKEN = make_token(PRIVATE, "acme-fake", "echo")
AUDIT: list[str] = []


def explode(_arguments, _call):
    raise RuntimeError("password=FAKE-hunter2")


BROKEN = Tool("broken", "Always crashes.", "echo", {"type": "object"}, explode)
SECRET = Tool("secret", "Needs another scope.", "db:read", {"type": "object"}, lambda _arguments, _call: "reached")


@pytest.fixture(scope="module")
def port():
    server = make_server(0, (ECHO, BROKEN, SECRET), AUTH, AUDIT.append, RateLimit(per_minute=60_000, burst=1000))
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
               "MCP-Protocol-Version": VERSION, "Mcp-Method": method, "Authorization": f"Bearer {TOKEN}"}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    headers |= {name.replace("_", "-"): value for name, value in replace.items()}
    return send(port, body, [item for item in headers.items() if item[0] not in drop] + list(extra))


def raw(port, body: bytes):
    return send(port, body, [("Host", f"127.0.0.1:{port}"), ("Content-Type", "application/json"),
                             ("Content-Length", str(len(body))), ("Authorization", f"Bearer {TOKEN}")])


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
    server = make_server(0, (ECHO,), AUTH)
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()


@pytest.mark.parametrize("value", [
    "Bearer", "Basic abc", f"Bearer {TOKEN} extra", f"Bearer {TOKEN}x", f"Bearer {TOKEN.rsplit('.', 1)[0]}.",
])
def test_bad_authorization_headers_are_refused(port, value):
    assert request(port, "tools/list", Authorization=value) == (401, None)


def test_no_token_and_two_tokens_are_refused(port):
    assert request(port, "tools/list", drop=("Authorization",))[0] == 401
    assert request(port, "tools/list", extra=[("Authorization", f"Bearer {TOKEN}")])[0] == 401


def test_a_token_signed_with_the_public_key_as_a_shared_secret_is_refused(port):
    """The classic mix-up: the attacker knows the public key and claims it is an HMAC secret."""
    import base64
    import hashlib
    import hmac

    def part(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    payload = TOKEN.split(".")[1]
    signed = part(b'{"alg":"HS256","typ":"at+jwt"}') + "." + payload
    forged = signed + "." + part(hmac.new(PUBLIC.encode(), signed.encode(), hashlib.sha256).digest())
    assert request(port, "tools/list", Authorization=f"Bearer {forged}")[0] == 401


def test_a_hidden_tool_cannot_be_called(port):
    listed = [tool["name"] for tool in request(port, "tools/list")[1]["result"]["tools"]]
    assert listed == ["echo", "broken"]
    status, reply = request(port, "tools/call", {"name": "secret"})
    assert (status, reply["error"]["code"]) == (403, 403)


def test_metadata_tells_clients_who_issues_tokens(port):
    host = ("Host", f"127.0.0.1:{port}")
    status, body = send(port, b"", [host], path="/.well-known/oauth-protected-resource/mcp", verb="GET")
    assert status == 200
    assert (body["resource"], body["authorization_servers"]) == (RESOURCE, [ISSUER])


def test_the_audit_log_says_who_did_what_without_secrets(port):
    AUDIT.clear()
    echo(port, {"text": "private words"})
    request(port, "tools/call", {"name": "secret"})
    request(port, "tools/list", Authorization="Bearer FAKE-stolen-token")
    served, denied, unknown = map(json.loads, AUDIT)
    assert (served["caller"], served["customer"], served["tool"], served["outcome"]) == (
        "agent@acme-fake", "acme-fake", "echo", "ok")
    assert (denied["tool"], denied["outcome"], denied["status"]) == ("secret", "refused", 403)
    assert unknown["status"] == 401
    assert "caller" not in unknown
    text = "".join(AUDIT)
    assert TOKEN not in text
    assert "FAKE-stolen-token" not in text
    assert "private words" not in text


def test_rate_limit_refills_and_is_per_caller():
    now = [0.0]
    limit = RateLimit(per_minute=60, burst=2, clock=lambda: now[0])
    assert [limit.allow(("a",)) for _ in range(3)] == [True, True, False]
    assert limit.allow(("b",))
    now[0] = 1.0
    assert [limit.allow(("a",)) for _ in range(2)] == [True, False]


def test_every_request_counts_and_repeats_are_not_logged():
    log = []
    server = make_server(0, (ECHO,), AUTH, log.append, RateLimit(per_minute=1, burst=5))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        replies = [request(server.server_port, "tools/list") for _ in range(20)]
        assert [status for status, _ in replies] == [200] * 5 + [429] * 15
        assert replies[-1][1]["id"] == 7
        assert raw(server.server_port, b"{")[0] == 429
        assert len(log) == 5 + 3
        log.clear()
        for _ in range(50):
            assert request(server.server_port, "tools/list", Authorization="Bearer x")[0] == 401
        assert 30 <= len(log) <= 32
    finally:
        server.shutdown()
        server.server_close()


def test_log_limit_says_how_many_it_left_out():
    now = [0.0]
    limit = LogLimit(per_minute=60, burst=1, clock=lambda: now[0])
    assert [limit.allow(("a",)) for _ in range(3)] == [0, None, None]
    now[0] = 1.0
    assert limit.allow(("a",)) == 2


def send_slowly(port, token_header: bytes) -> float:
    """Send a byte every 0.1 s. Returns how long the server put up with it."""
    begun = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\n%s"
                           b"Content-Length: 50000\r\n\r\n" % (port, token_header))
        try:
            while time.monotonic() - begun < 5:
                connection.sendall(b"x")
                time.sleep(0.1)
        except OSError:
            pass
    return time.monotonic() - begun


def test_a_request_must_arrive_in_time_however_steadily_it_drips(port, monkeypatch):
    monkeypatch.setattr(Handler, "timeout", 0.5)
    assert send_slowly(port, f"Authorization: Bearer {TOKEN}\r\n".encode()) < 2


def test_no_token_is_refused_before_the_body_arrives(port):
    assert send_slowly(port, b"") < 2


def test_unfinished_requests_make_room_for_honest_ones(port):
    header = f"POST /mcp HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nX: ".encode()  # never ends
    held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(MAX_WAITING * 3)]
    try:
        for connection in held:
            connection.sendall(header)
        assert echo(port, {"text": "a"})[0] == 200
    finally:
        for connection in held:
            connection.close()


def test_long_log_lines_written_at_once_stay_whole():
    script = """
import threading
from toolserver.__main__ import to_journal
threads = [threading.Thread(target=lambda: [to_journal("A" + "x" * 20000 + "Z") for _ in range(100)]) for _ in range(16)]
[t.start() for t in threads]; [t.join() for t in threads]
"""
    done = subprocess.run([sys.executable, "-c", script], check=True, capture_output=True, text=True, timeout=30)
    lines = done.stdout.splitlines()
    assert len(lines) == 1600
    assert {len(line) for line in lines} == {20002}


def test_slots_are_given_back():
    slots = Slots(1)
    with slots.take("a") as first, slots.take("a") as second, slots.take("b") as other:
        assert (first, second, other) == (True, False, True)
    with slots.take("a") as again:
        assert again
