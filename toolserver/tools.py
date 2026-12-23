"""The tools the server offers. Results are text the caller must treat as untrusted."""

from collections.abc import Callable
from dataclasses import dataclass, field

from toolserver.auth import Caller


class ToolError(Exception):
    """A problem the model can fix by calling again differently.

    The message is shown to the caller. The reason goes to the audit log, so it must hold no data.
    """

    def __init__(self, message: str, reason: str = "bad arguments"):
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class Call:
    caller: Caller
    log: dict = field(default_factory=dict)  # added to this call's line in the audit log


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    scope: str
    input_schema: dict
    run: Callable[[dict, Call], str]

    def describe(self) -> dict:
        return {"name": self.name, "description": self.description, "inputSchema": self.input_schema}


def check_arguments(schema: dict, arguments: dict) -> None:
    """Check arguments against the part of JSON Schema these tools use: a flat object of strings."""
    properties = schema.get("properties", {})
    for name in schema.get("required", []):
        if name not in arguments:
            raise ToolError(f"missing argument: {name}")
    for name, value in arguments.items():
        if name not in properties:
            raise ToolError("unexpected argument; allowed: " + (", ".join(properties) or "none"))
        if not isinstance(value, str):
            raise ToolError(f"{name} must be a string")
        limit = properties[name].get("maxLength")
        if limit is not None and len(value) > limit:
            raise ToolError(f"{name} is longer than {limit} characters")


ECHO = Tool(
    name="echo",
    description="Return the text it is given. Has no access to anything.",
    scope="echo",
    input_schema={
        "type": "object",
        "properties": {"text": {"type": "string", "maxLength": 1000, "description": "Text to return"}},
        "required": ["text"],
        "additionalProperties": False,
    },
    run=lambda arguments, _call: arguments["text"],
)
