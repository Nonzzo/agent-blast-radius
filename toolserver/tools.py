"""The tools the server offers. Results are text the caller must treat as untrusted."""

from collections.abc import Callable
from dataclasses import dataclass


class ToolError(Exception):
    """A problem the model can fix by calling again differently. Its text is shown to the caller."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict
    run: Callable[[dict], str]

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
    input_schema={
        "type": "object",
        "properties": {"text": {"type": "string", "maxLength": 1000, "description": "Text to return"}},
        "required": ["text"],
        "additionalProperties": False,
    },
    run=lambda arguments: arguments["text"],
)

TOOLS = (ECHO,)
