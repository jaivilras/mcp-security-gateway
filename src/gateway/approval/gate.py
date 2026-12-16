"""Approval requests, grants, and the gate that verifies them.

The channel is only a transport. Whatever it returns, the gate accepts a
grant only if it is authentic, names this request, is bound to the hash of the
call about to be forwarded, has not expired and has not been used. A buggy or
compromised channel can therefore deny service but cannot authorise anything.
"""

from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from gateway.core.canonical import call_hash, canonical_json

APPROVE = "approve"
DENY = "deny"
MIN_KEY_BYTES = 16


@dataclass(frozen=True)
class ApprovalRequest:
    request_id: str
    session_id: str
    server: str
    tool: str
    arguments: Mapping[str, Any]
    definition_hash: str
    call_hash: str
    reasons: tuple[str, ...]
    created_at: float
    expires_at: float

    def to_document(self) -> dict[str, Any]:
        document = asdict(self)
        document["reasons"] = list(self.reasons)
        document["arguments"] = dict(self.arguments)
        return document

    @staticmethod
    def from_document(document: Mapping[str, Any]) -> ApprovalRequest:
        return ApprovalRequest(
            request_id=str(document["request_id"]),
            session_id=str(document["session_id"]),
            server=str(document["server"]),
            tool=str(document["tool"]),
            arguments=dict(document["arguments"]),
            definition_hash=str(document["definition_hash"]),
            call_hash=str(document["call_hash"]),
            reasons=tuple(str(r) for r in document["reasons"]),
            created_at=float(document["created_at"]),
            expires_at=float(document["expires_at"]),
        )

    def recompute_hash(self) -> str:
        """Hash of the call as displayed. The operator tooling checks this
        against ``call_hash`` so that what is shown is what gets signed."""
        return call_hash(
            self.session_id, self.server, self.tool, self.arguments, self.definition_hash
        )


@dataclass(frozen=True)
class Grant:
    request_id: str
    call_hash: str
    decision: str
    expires_at: float
    mac: str


def _mac(key: bytes, request_id: str, call_hash_: str, decision: str, expires_at: float) -> str:
    message = canonical_json(
        {
            "v": 1,
            "request_id": request_id,
            "call_hash": call_hash_,
            "decision": decision,
            "expires_at": repr(expires_at),
        }
    )
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def sign_decision(key: bytes, request: ApprovalRequest, decision: str) -> Grant:
    """Used by the operator side. Refuses to sign a request whose displayed
    fields do not hash to its ``call_hash``."""
    if decision not in (APPROVE, DENY):
        raise ValueError(f"decision must be {APPROVE!r} or {DENY!r}")
    if request.recompute_hash() != request.call_hash:
        raise ValueError("request fields do not match its call hash; refusing to sign")
    return Grant(
        request_id=request.request_id,
        call_hash=request.call_hash,
        decision=decision,
        expires_at=request.expires_at,
        mac=_mac(key, request.request_id, request.call_hash, decision, request.expires_at),
    )


class ApprovalChannel(Protocol):
    async def submit(self, request: ApprovalRequest) -> Grant | None:
        """Deliver ``request`` to the operator and wait for a decision.

        Returns ``None`` if no decision arrives before the request expires.
        Raises if the channel cannot be used at all."""
        ...


@dataclass(frozen=True)
class Outcome:
    granted: bool
    reason: str
    request_id: str = ""


class ApprovalGate:
    def __init__(
        self,
        channel: ApprovalChannel | None,
        key: bytes | None,
        *,
        ttl_seconds: float = 120.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._channel = channel
        self._key = key if key and len(key) >= MIN_KEY_BYTES else None
        self._ttl = ttl_seconds
        self._clock = clock
        self._consumed: set[str] = set()

    async def authorise(
        self,
        *,
        session_id: str,
        server: str,
        tool: str,
        arguments: Mapping[str, Any],
        definition_hash: str,
        reasons: tuple[str, ...],
        execution_hash: Callable[[], str],
    ) -> Outcome:
        """Ask the operator about one call.

        ``execution_hash`` is called after the decision arrives and must return
        the hash of the payload that is about to be forwarded. The grant is
        honoured only if it is bound to exactly that hash."""
        if self._channel is None or self._key is None:
            return Outcome(False, "approval.channel_unavailable")
        now = self._clock()
        request = ApprovalRequest(
            request_id=uuid.uuid4().hex,
            session_id=session_id,
            server=server,
            tool=tool,
            arguments=arguments,
            definition_hash=definition_hash,
            call_hash=call_hash(session_id, server, tool, arguments, definition_hash),
            reasons=reasons,
            created_at=now,
            expires_at=now + self._ttl,
        )
        try:
            grant = await self._channel.submit(request)
        except Exception:
            return Outcome(False, "approval.channel_unavailable", request.request_id)
        if grant is None:
            return Outcome(False, "approval.timeout", request.request_id)
        return Outcome(*self._verify(request, grant, execution_hash), request.request_id)

    def _verify(
        self, request: ApprovalRequest, grant: Grant, execution_hash: Callable[[], str]
    ) -> tuple[bool, str]:
        assert self._key is not None
        expected = _mac(
            self._key, grant.request_id, grant.call_hash, grant.decision, grant.expires_at
        )
        if not hmac.compare_digest(expected, grant.mac):
            return False, "approval.bad_signature"
        if grant.request_id != request.request_id:
            return False, "approval.wrong_request"
        if grant.expires_at != request.expires_at:
            return False, "approval.wrong_request"
        if not hmac.compare_digest(grant.call_hash, request.call_hash):
            return False, "approval.hash_mismatch"
        if not hmac.compare_digest(grant.call_hash, execution_hash()):
            return False, "approval.hash_mismatch"
        if grant.decision != APPROVE:
            return False, "approval.denied_by_operator"
        if self._clock() > grant.expires_at:
            return False, "approval.expired"
        if grant.request_id in self._consumed:
            return False, "approval.replayed"
        self._consumed.add(grant.request_id)
        return True, "approval.granted"
