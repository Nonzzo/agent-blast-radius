"""What an operator has switched off: tools, tokens and callers.

Read again for every request, so a change needs no restart. The file belongs to root: this server can't change it, so
someone who takes over the server's account can't switch themselves back on.
"""

import json
from pathlib import Path

KINDS = ("tool", "token", "caller")


class SwitchError(Exception):
    """The file is missing or damaged. Nothing is served then: it may have been about to switch something off."""


def read(path: Path) -> dict[str, frozenset[str]]:
    try:
        content = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise SwitchError(type(error).__name__) from None
    if not isinstance(content, dict) or set(content) != set(KINDS) or not all(
            isinstance(names, list) and all(isinstance(name, str) for name in names) for names in content.values()):
        raise SwitchError("unexpected content")
    return {kind: frozenset(content[kind]) for kind in KINDS}
