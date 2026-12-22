"""The Python word filter many tools start with. Built to be bypassed: see docs/decisions.md."""

import re

BANNED = (
    "import", "__import__", "open", "eval", "exec", "compile",
    "os", "sys", "subprocess", "socket", "pathlib", "shutil",
)
_PATTERN = re.compile(r"\b(" + "|".join(BANNED) + r")\b")


def banned_word(code: str) -> str | None:
    """Return the first banned word in the code, or None if the filter would let it run."""
    match = _PATTERN.search(code)
    return match.group(1) if match else None
