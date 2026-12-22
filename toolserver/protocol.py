"""MCP 2026-07-28 over HTTP, written from the specification without an SDK.

MCP is how an AI client finds and calls tools: JSON-RPC messages, one per HTTP POST.
This revision is stateless. There is no handshake and no session, so every request carries its
own version and is judged alone. https://modelcontextprotocol.io/specification/2026-07-28
"""

import base64
import binascii
import json
import sys
from collections.abc import Sequence
from email.message import Message

from toolserver.tools import Tool, ToolError, check_arguments

VERSION = "2026-07-28"
SERVER_INFO = {"name": "agent-blast-radius", "version": "0.1.0"}
META = "io.modelcontextprotocol/"
CACHE = {"ttlMs": 60_000, "cacheScope": "private"}

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
HEADER_MISMATCH = -32020
UNSUPPORTED_VERSION = -32022

SUPPORTED = f"this server supports only MCP {VERSION}"


class RpcError(Exception):
    def __init__(self, status: int, code: int, message: str, data: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.data = status, code, message, data


def handle(headers: Message, body: bytes, tools: Sequence[Tool]) -> tuple[int, dict | None]:
    """Answer one POST. Returns the HTTP status and the JSON body, or None for no body."""
    request_id = None
    try:
        request = parse(body)
        if "id" in request:
            request_id = valid_id(request["id"])
        check_shape(request)
        if "id" not in request:
            return 202, None  # A notification. This revision defines none, so there is nothing to do.
        params = request.get("params", {})
        check_version(headers, params)
        check_routing_headers(headers, request["method"], params)
        result = dispatch(request["method"], params, tools)
    except RpcError as error:
        details = {"code": error.code, "message": error.message}
        if error.data is not None:
            details["data"] = error.data
        reply = {"jsonrpc": "2.0", "error": details}
        if request_id is not None:
            reply["id"] = request_id
        return error.status, reply
    result = {"resultType": "complete", **result, "_meta": {META + "serverInfo": SERVER_INFO}}
    return 200, {"jsonrpc": "2.0", "id": request_id, "result": result}


def parse(body: bytes) -> dict:
    def no_duplicates(pairs):
        # Two parsers can disagree about which duplicate wins, so what was checked may not be what runs.
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("duplicate key")
        return dict(pairs)

    def no_constant(name):
        raise ValueError(f"{name} is not JSON")

    try:
        request = json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicates, parse_constant=no_constant)
    except (ValueError, RecursionError):
        raise RpcError(400, PARSE_ERROR, "the body is not valid JSON") from None
    if not isinstance(request, dict):
        raise RpcError(400, INVALID_REQUEST, "expected one JSON-RPC object; batches are not supported")
    return request


def valid_id(value: object) -> str | int:
    if isinstance(value, bool) or not isinstance(value, str | int):
        raise RpcError(400, INVALID_REQUEST, "id must be a string or an integer")
    return value


def check_shape(request: dict) -> None:
    if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
        raise RpcError(400, INVALID_REQUEST, 'expected "jsonrpc": "2.0" and a string method')
    if not isinstance(request.get("params", {}), dict):
        raise RpcError(400, INVALID_PARAMS, "params must be an object")


def header(headers: Message, name: str) -> str:
    """Return a required header. Repeats are refused: a proxy may read one copy and we the other."""
    values = headers.get_all(name) or []
    if len(values) != 1:
        problem = "missing" if not values else "repeated"
        raise RpcError(400, HEADER_MISMATCH, f"{name} header is {problem}; {SUPPORTED}")
    return values[0].strip(" \t")


def check_version(headers: Message, params: dict) -> None:
    sent = header(headers, "MCP-Protocol-Version")
    meta = params.get("_meta")
    in_body = meta.get(META + "protocolVersion") if isinstance(meta, dict) else None
    if in_body is not None and in_body != sent:
        raise RpcError(400, HEADER_MISMATCH, f"MCP-Protocol-Version header does not match the body; {SUPPORTED}")
    if sent != VERSION:
        raise RpcError(400, UNSUPPORTED_VERSION, f"Unsupported protocol version; {SUPPORTED}",
                       {"supported": [VERSION], "requested": sent})
    if in_body is None:
        raise RpcError(400, INVALID_PARAMS, f"_meta must include {META}protocolVersion")
    if not isinstance(meta.get(META + "clientCapabilities"), dict):
        raise RpcError(400, INVALID_PARAMS, f"_meta must include {META}clientCapabilities")


def check_routing_headers(headers: Message, method: str, params: dict) -> None:
    if header(headers, "Mcp-Method") != method:
        raise RpcError(400, HEADER_MISMATCH, "Mcp-Method header does not match the body")
    if method == "tools/call" and decode(header(headers, "Mcp-Name")) != params.get("name"):
        raise RpcError(400, HEADER_MISMATCH, "Mcp-Name header does not match the body")


def decode(value: str) -> str:
    """Undo the =?base64?...?= form clients use for names that don't fit in a header."""
    if not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    try:
        return base64.b64decode(value[len("=?base64?"):-len("?=")], validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        raise RpcError(400, HEADER_MISMATCH, "Mcp-Name header is not valid Base64") from None


def dispatch(method: str, params: dict, tools: Sequence[Tool]) -> dict:
    if method == "server/discover":
        return {"supportedVersions": [VERSION], "capabilities": {"tools": {}}, **CACHE}
    if method == "tools/list":
        if params.get("cursor") is not None:
            raise RpcError(200, INVALID_PARAMS, "unknown cursor: the tool list has one page")
        return {"tools": [tool.describe() for tool in tools], **CACHE}
    if method == "tools/call":
        return call_tool(params, tools)
    raise RpcError(404, METHOD_NOT_FOUND, f"Method not found; {SUPPORTED}")


def call_tool(params: dict, tools: Sequence[Tool]) -> dict:
    tool = next((tool for tool in tools if tool.name == params.get("name")), None)
    if tool is None:
        raise RpcError(200, INVALID_PARAMS, "Unknown tool")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        raise RpcError(200, INVALID_PARAMS, "arguments must be an object")
    try:
        check_arguments(tool.input_schema, arguments)
        text, failed = tool.run(arguments), False
    except ToolError as error:
        text, failed = str(error), True
    except Exception as error:  # noqa: BLE001 - the caller must never see internal details
        print(f"tool {tool.name} failed: {type(error).__name__}", file=sys.stderr, flush=True)
        raise RpcError(500, INTERNAL_ERROR, "Internal error") from None
    return {"content": [{"type": "text", "text": text}], "isError": failed}
