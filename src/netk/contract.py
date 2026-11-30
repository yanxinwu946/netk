"""The process contract: exit codes, error taxonomy, console and JSON envelope.

Every subcommand is a pure-ish function that returns a ``dict``. Only ``cli.main``
writes to stdout, so ``--json`` and the human renderer always describe the exact
same object: there is no second code path that can drift.

Contract shape (stable across 0.x)::

    {"ok": true, "cmd": "dns", "rc": 0, "error_type": null, "error": null, ...}

``ok``      the tool finished its work (not the same as "the check passed")
``rc``      0 pass, 1 negative verdict, 2 usage, 4 budget/SLO, 70 internal,
            124 timeout, 130 interrupted -- mirrors shell semantics
``error_type`` closed enum so an agent can branch without parsing prose
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

RC_OK = 0
RC_NEGATIVE = 1
RC_USAGE = 2
RC_BUDGET = 4
RC_INTERNAL = 70
RC_TIMEOUT = 124
RC_INTERRUPT = 130

ERROR_TYPES = (
    "usage",
    "dns",
    "connection",
    "timeout",
    "tls",
    "http",
    "slo",
    "internal",
)

CONTRACT_KEYS = ("ok", "cmd", "rc", "error_type", "error")

VERSION = "0.2.0"


class NetkError(Exception):
    """A classified failure that still travels through the JSON contract.

    Probes raise this instead of returning partial payloads; the CLI turns it into
    ``ok=false`` plus the same envelope, which keeps failure paths identical to
    success paths for machine consumers.
    """

    def __init__(self, error_type: str, message: str, rc: int = RC_NEGATIVE) -> None:
        if error_type not in ERROR_TYPES:
            error_type = "internal"
        super().__init__(message)
        self.error_type = error_type
        self.message = message
        self.rc = rc

    def as_payload(self, cmd: str | None = None) -> dict[str, Any]:
        return error_payload(cmd, self.error_type, self.message, self.rc)


def error_payload(
    cmd: str | None, error_type: str, message: str, rc: int = RC_NEGATIVE
) -> dict[str, Any]:
    return {
        "ok": False,
        "cmd": cmd,
        "rc": rc,
        "error_type": error_type,
        "error": message,
    }


def envelope(cmd: str, rc: int = RC_OK, **payload: Any) -> dict[str, Any]:
    """Start a payload with the five contract keys in a fixed order."""
    base: dict[str, Any] = {
        "ok": True,
        "cmd": cmd,
        "rc": rc,
        "error_type": None,
        "error": None,
    }
    base.update(payload)
    return base


def ordered(payload: dict[str, Any]) -> dict[str, Any]:
    """Keep the contract keys first even if a payload was built out of order."""
    out = {key: payload[key] for key in CONTRACT_KEYS if key in payload}
    out.update({key: value for key, value in payload.items() if key not in out})
    return out


def emit(payload: dict[str, Any], as_json: bool, stream: TextIO | None = None) -> int:
    """Write the payload (JSON one-liner only when asked) and return the exit code."""
    stream = stream if stream is not None else sys.stdout
    if as_json:
        text = json.dumps(ordered(payload), ensure_ascii=False, separators=(",", ":"))
        stream.write(text + "\n")
    return int(payload.get("rc", RC_OK))


class Console:
    """Color-aware writer, injectable so tests never depend on a real TTY."""

    def __init__(self, stream: TextIO | None = None, use_color: bool | None = None) -> None:
        self.stream = stream if stream is not None else sys.stdout
        if use_color is None:
            use_color = bool(_isatty(self.stream)) and os.environ.get("NO_COLOR") is None
        self.use_color = use_color

    def paint(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.use_color else text

    def line(self, text: str = "") -> None:
        self.stream.write(text + "\n")

    def blank(self) -> None:
        self.stream.write("\n")


def _isatty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False
