"""A minimal MCP client for tests, so they can send exactly what they mean to."""

import http.client
import json

HOST, PORT = "127.0.0.1", 8765
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}


def rpc(token: str | None, method: str, params: dict | None = None, port: int = PORT) -> tuple[int, dict, dict]:
    """Returns the HTTP status, the JSON body and the response headers."""
    params = {"_meta": META, **(params or {})}
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    connection = http.client.HTTPConnection(HOST, port, timeout=30)
    try:
        connection.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
                           headers)
        response = connection.getresponse()
        data = response.read()
        return response.status, json.loads(data) if data else {}, dict(response.getheaders())
    finally:
        connection.close()


def call(token: str, tool: str, arguments: dict, port: int = PORT) -> tuple[bool, str]:
    """Returns whether the tool succeeded, and its text or the error message."""
    _, body, _ = rpc(token, "tools/call", {"name": tool, "arguments": arguments}, port)
    if "result" not in body:
        return False, body.get("error", {}).get("message", "refused")
    return not body["result"]["isError"], body["result"]["content"][0]["text"]
