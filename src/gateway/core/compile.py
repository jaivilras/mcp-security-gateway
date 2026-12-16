"""Compiles a declarative policy document into :class:`Policy`.

Validation is strict: unknown keys, unknown labels and malformed values are
errors. A typo such as ``lables:`` must stop the gateway from starting, not
silently produce a tool with no labels.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from gateway.core.model import ArgConstraint, Label, Policy, ServerRule, ToolRule

SUPPORTED_VERSION = 1
_SERVER_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")


class PolicyError(ValueError):
    pass


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping) or not all(isinstance(k, str) for k in value):
        raise PolicyError(f"{where}: expected a mapping with string keys")
    return value


def _only(mapping: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")


def _positive_int(value: Any, where: str, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < (0 if allow_zero else 1):
        raise PolicyError(f"{where}: expected a positive integer, got {value!r}")
    return value


def _number(value: Any, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise PolicyError(f"{where}: expected a number, got {value!r}")
    return value


def _constraint(name: str, raw: Any, where: str) -> ArgConstraint:
    spec = _mapping(raw, where)
    _only(spec, {"required", "pattern", "enum", "max_length", "min", "max"}, where)
    pattern = None
    if "pattern" in spec:
        if not isinstance(spec["pattern"], str):
            raise PolicyError(f"{where}.pattern: expected a string")
        try:
            pattern = re.compile(spec["pattern"])
        except re.error as exc:
            raise PolicyError(f"{where}.pattern: invalid regular expression: {exc}") from exc
    enum = None
    if "enum" in spec:
        if not isinstance(spec["enum"], list) or not spec["enum"]:
            raise PolicyError(f"{where}.enum: expected a non-empty list")
        enum = tuple(spec["enum"])
    required = spec.get("required", False)
    if not isinstance(required, bool):
        raise PolicyError(f"{where}.required: expected true or false")
    return ArgConstraint(
        name=name,
        required=required,
        pattern=pattern,
        enum=enum,
        max_length=(
            _positive_int(spec["max_length"], f"{where}.max_length", allow_zero=True)
            if "max_length" in spec
            else None
        ),
        minimum=_number(spec["min"], f"{where}.min") if "min" in spec else None,
        maximum=_number(spec["max"], f"{where}.max") if "max" in spec else None,
    )


def _tool(raw: Any, where: str) -> ToolRule:
    spec = _mapping(raw, where)
    _only(spec, {"labels", "approval", "max_calls", "args", "allow_other_args"}, where)
    labels_raw = spec.get("labels", [])
    if not isinstance(labels_raw, list):
        raise PolicyError(f"{where}.labels: expected a list")
    try:
        labels = frozenset(Label(item) for item in labels_raw)
    except ValueError as exc:
        raise PolicyError(f"{where}.labels: {exc}") from exc
    approval = spec.get("approval", "flow")
    if approval not in ("flow", "always"):
        raise PolicyError(f"{where}.approval: expected 'flow' or 'always', got {approval!r}")
    allow_other = spec.get("allow_other_args", True)
    if not isinstance(allow_other, bool):
        raise PolicyError(f"{where}.allow_other_args: expected true or false")
    return ToolRule(
        labels=labels,
        approval_always=approval == "always",
        max_calls=(
            _positive_int(spec["max_calls"], f"{where}.max_calls", allow_zero=True)
            if "max_calls" in spec
            else None
        ),
        constraints=tuple(
            _constraint(name, raw_c, f"{where}.args.{name}")
            for name, raw_c in _mapping(spec.get("args"), f"{where}.args").items()
        ),
        allow_other_args=allow_other,
    )


def _server(raw: Any, where: str) -> ServerRule:
    spec = _mapping(raw, where)
    _only(spec, {"trust", "metadata", "tools"}, where)
    trust = spec.get("trust")
    if trust not in ("trusted", "untrusted"):
        raise PolicyError(f"{where}.trust: expected 'trusted' or 'untrusted', got {trust!r}")
    metadata = spec.get("metadata", "untrusted")
    if metadata not in ("reviewed", "untrusted"):
        raise PolicyError(f"{where}.metadata: expected 'reviewed' or 'untrusted'")
    if trust == "trusted" and "metadata" in spec:
        raise PolicyError(f"{where}.metadata: only applies to untrusted servers")
    return ServerRule(
        trusted=trust == "trusted",
        metadata_reviewed=metadata == "reviewed",
        tools={
            name: _tool(raw_t, f"{where}.tools.{name}")
            for name, raw_t in _mapping(spec.get("tools"), f"{where}.tools").items()
        },
    )


def compile_policy(document: Any) -> Policy:
    doc = _mapping(document, "policy")
    _only(doc, {"version", "session", "servers"}, "policy")
    if doc.get("version") != SUPPORTED_VERSION:
        raise PolicyError(
            f"policy.version: expected {SUPPORTED_VERSION}, got {doc.get('version')!r}"
        )
    session = _mapping(doc.get("session"), "policy.session")
    _only(session, {"max_calls", "max_approval_requests"}, "policy.session")
    servers: dict[str, ServerRule] = {}
    for name, raw in _mapping(doc.get("servers"), "policy.servers").items():
        if not _SERVER_NAME.fullmatch(name):
            raise PolicyError(f"policy.servers: invalid server name {name!r}")
        servers[name] = _server(raw, f"policy.servers.{name}")
    return Policy(
        servers=servers,
        max_calls=(
            _positive_int(session["max_calls"], "policy.session.max_calls")
            if "max_calls" in session
            else None
        ),
        max_approval_requests=(
            _positive_int(
                session["max_approval_requests"],
                "policy.session.max_approval_requests",
                allow_zero=True,
            )
            if "max_approval_requests" in session
            else 10
        ),
    )
