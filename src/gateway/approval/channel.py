"""Approval channels.

``FileChannel`` is the real out-of-band channel: the gateway writes a pending
request to a spool directory and an operator answers from another terminal
with ``mcp-gateway approvals``. ``CallbackChannel`` runs an operator function
in process and is used by tests and by the evaluation harness.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Callable
from pathlib import Path

from gateway.approval.gate import APPROVE, DENY, ApprovalRequest, Grant, sign_decision

POLL_SECONDS = 0.1
KEY_ENV = "MCPGW_APPROVAL_KEY"


def key_from_env(variable: str = KEY_ENV) -> bytes | None:
    """The approval key lives in the environment of the gateway and of the
    operator tool, never in a file that a filesystem tool could read."""
    value = os.environ.get(variable)
    return value.encode("utf-8") if value else None


class CallbackChannel:
    """An operator simulated by a function ``request -> approve?``."""

    def __init__(self, operator: Callable[[ApprovalRequest], bool], key: bytes) -> None:
        self._operator = operator
        self._key = key
        self.requests: list[ApprovalRequest] = []

    async def submit(self, request: ApprovalRequest) -> Grant | None:
        self.requests.append(request)
        return sign_decision(self._key, request, APPROVE if self._operator(request) else DENY)


class FileChannel:
    """Spool directory with ``pending/`` and ``decisions/`` sub-directories."""

    def __init__(self, directory: Path, *, clock: Callable[[], float] = time.time) -> None:
        self._pending = directory / "pending"
        self._decisions = directory / "decisions"
        self._clock = clock

    async def submit(self, request: ApprovalRequest) -> Grant | None:
        self._pending.mkdir(parents=True, exist_ok=True)
        self._decisions.mkdir(parents=True, exist_ok=True)
        pending = self._pending / f"{request.request_id}.json"
        decision = self._decisions / f"{request.request_id}.json"
        _write_atomically(pending, request.to_document())
        try:
            while self._clock() <= request.expires_at:
                if decision.exists():
                    return _read_grant(decision)
                await asyncio.sleep(POLL_SECONDS)
            return None
        finally:
            pending.unlink(missing_ok=True)


def _write_atomically(path: Path, document: dict[str, object]) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=2), encoding="utf-8")
    temporary.replace(path)


def _read_grant(path: Path) -> Grant:
    document = json.loads(path.read_text(encoding="utf-8"))
    return Grant(
        request_id=str(document["request_id"]),
        call_hash=str(document["call_hash"]),
        decision=str(document["decision"]),
        expires_at=float(document["expires_at"]),
        mac=str(document["mac"]),
    )


def pending_requests(directory: Path) -> list[ApprovalRequest]:
    """Operator side: requests waiting for a decision, oldest first."""
    found = []
    for path in sorted((directory / "pending").glob("*.json")):
        try:
            found.append(ApprovalRequest.from_document(json.loads(path.read_text("utf-8"))))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(found, key=lambda r: r.created_at)


def record_decision(directory: Path, request: ApprovalRequest, decision: str, key: bytes) -> Grant:
    """Operator side: sign a decision and place it where the gateway will find it."""
    grant = sign_decision(key, request, decision)
    (directory / "decisions").mkdir(parents=True, exist_ok=True)
    _write_atomically(
        directory / "decisions" / f"{request.request_id}.json",
        {
            "request_id": grant.request_id,
            "call_hash": grant.call_hash,
            "decision": grant.decision,
            "expires_at": grant.expires_at,
            "mac": grant.mac,
        },
    )
    return grant
