"""Values the decision function works on."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any


class Label(StrEnum):
    """What a tool means for information flow. Assigned by the policy author."""

    UNTRUSTED_SOURCE = "untrusted_source"
    """Its result may contain attacker-controlled content."""
    SENSITIVE_SOURCE = "sensitive_source"
    """Its result contains data that must not leave the trust boundary."""
    SINK = "sink"
    """It has effects on the world or moves data out."""


class Verdict(IntEnum):
    """Ordered by restrictiveness, so verdicts can be compared."""

    ALLOW = 0
    REQUIRE_APPROVAL = 1
    DENY = 2


@dataclass(frozen=True)
class ArgConstraint:
    name: str
    required: bool = False
    pattern: re.Pattern[str] | None = None
    enum: tuple[Any, ...] | None = None
    max_length: int | None = None
    minimum: float | None = None
    maximum: float | None = None


@dataclass(frozen=True)
class ToolRule:
    labels: frozenset[Label] = frozenset()
    approval_always: bool = False
    max_calls: int | None = None
    constraints: tuple[ArgConstraint, ...] = ()
    allow_other_args: bool = True


@dataclass(frozen=True)
class ServerRule:
    trusted: bool
    metadata_reviewed: bool = False
    """Only meaningful for untrusted servers: the operator attests that the
    pinned descriptions were read and are benign, so exposing them does not
    taint the session. Results of the server's tools still do."""
    tools: Mapping[str, ToolRule] = field(default_factory=dict)


@dataclass(frozen=True)
class Policy:
    servers: Mapping[str, ServerRule] = field(default_factory=dict)
    max_calls: int | None = None
    max_approval_requests: int = 10


@dataclass(frozen=True)
class ToolCall:
    server: str
    tool: str
    arguments: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SessionState:
    tainted: bool = False
    sensitive: bool = False
    total_calls: int = 0
    calls_by_tool: Mapping[tuple[str, str], int] = field(default_factory=dict)
    approval_requests: int = 0
    quarantined: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    reasons: tuple[str, ...]
    """Stable reason codes, for example ``flow.tainted_to_sink``."""
