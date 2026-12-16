"""Canonical serialisation and hashing.

Two JSON documents that are equal as data must hash equally, and two that
differ must not, or an approval for one call could be spent on another.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from typing import Any


class CanonicalisationError(ValueError):
    """The value cannot be represented unambiguously as canonical JSON."""


def _check(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise CanonicalisationError("value is nested too deeply")
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalisationError("NaN and infinities are not valid JSON")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            # json.dumps would silently turn 1 into "1" and collide with a real "1" key.
            if not isinstance(key, str):
                raise CanonicalisationError(f"object key {key!r} is not a string")
            _check(item, depth + 1)
        return
    if isinstance(value, list | tuple):
        for item in value:
            _check(item, depth + 1)
        return
    raise CanonicalisationError(f"unsupported type {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """Serialise ``value`` deterministically: sorted keys, no whitespace, ASCII only."""
    _check(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    """SHA-256 of the canonical form of ``value``, as lowercase hex."""
    return sha256_hex(canonical_json(value))


def detach(value: Any) -> Any:
    """Deep copy through the canonical form.

    The result shares no mutable state with the input, so what gets hashed is
    exactly what gets forwarded even if the caller mutates its copy afterwards.
    """
    return json.loads(canonical_json(value))


def call_hash(
    session_id: str, server: str, tool: str, arguments: Mapping[str, Any], definition_hash: str
) -> str:
    """Identity of one concrete tool call, as bound into an approval (G3).

    Includes the session so a grant cannot cross sessions, and the pinned
    definition hash so a grant cannot outlive a change of the tool itself.
    """
    return digest(
        {
            "v": 1,
            "session": session_id,
            "server": server,
            "tool": tool,
            "arguments": arguments,
            "definition": definition_hash,
        }
    )
