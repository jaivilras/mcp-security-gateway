"""The enforcement interceptor: wires the pure core to catalog pinning,
approval and audit. One instance is one agent session.

Order of operations for a call, each step recorded before the next begins:
decide, (ask the operator), update the session state, forward, record the
result. Any exception on the way to forwarding produces a denial (G5).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Mapping
from typing import Any, Protocol

import mcp_types as types
from mcp.shared.exceptions import MCPError

from gateway.approval.gate import ApprovalGate
from gateway.catalog import Lock, definition_hash, sanitise
from gateway.core.canonical import CanonicalisationError, call_hash, detach, digest
from gateway.core.decision import (
    after_approval_request,
    after_exposure,
    after_forward,
    after_quarantine,
    decide,
)
from gateway.core.model import Policy, SessionState, ToolCall, Verdict
from gateway.proxy.router import Catalogs, Forward

logger = logging.getLogger(__name__)

Scanner = Callable[[str], list[Any]]


class AuditSink(Protocol):
    def append(self, event: str, data: Mapping[str, Any]) -> None:
        """Durably record an event. Must raise if it cannot."""
        ...


def denial(reasons: tuple[str, ...]) -> types.CallToolResult:
    text = (
        "Blocked by MCP Security Gateway. This call was NOT executed. "
        f"Reason: {', '.join(reasons)}."
    )
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def result_text(result: types.CallToolResult) -> str:
    return "\n".join(block.text for block in result.content if isinstance(block, types.TextContent))


class Enforcer:
    def __init__(
        self,
        *,
        policy: Policy,
        lock: Lock,
        gate: ApprovalGate,
        audit: AuditSink,
        session_id: str | None = None,
        scanner: Scanner | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._policy = policy
        self._lock = lock
        self._gate = gate
        self._audit = audit
        self._scanner = scanner
        self.session_id = session_id or uuid.uuid4().hex
        self.state = SessionState()
        self._definitions: dict[tuple[str, str], str] = {}
        self._scanned: set[str] = set()
        self._audit.append("session.start", {"session": self.session_id, **(metadata or {})})

    # -- catalog (G2) -------------------------------------------------------

    async def filter_catalogs(self, catalogs: Catalogs) -> Mapping[str, list[types.Tool]]:
        visible: dict[str, list[types.Tool]] = {}
        for server, live in catalogs.items():
            for key in [k for k in self._definitions if k[0] == server]:
                del self._definitions[key]
            if server in self.state.quarantined:
                continue
            if live is None:
                self._audit.append("catalog.unavailable", {"server": server})
                continue
            diff = self._lock.compare(server, live)
            if diff or server not in self._lock.servers:
                self.state = after_quarantine(self.state, server)
                self._audit.append(
                    "catalog.violation",
                    {"server": server, "pinned": server in self._lock.servers, **diff.as_dict()},
                )
                continue
            allowed = self._policy.servers.get(server)
            shown = [sanitise(t) for t in live if allowed is not None and t.name in allowed.tools]
            for tool in live:
                self._definitions[(server, tool.name)] = definition_hash(tool)
            if shown:
                visible[server] = shown
                self._signals("description", server, shown)
        self.state = after_exposure(self._policy, self.state, visible)
        self._audit.append(
            "catalog.exposed",
            {
                "tools": {s: sorted(t.name for t in tools) for s, tools in visible.items()},
                "tainted": self.state.tainted,
                "quarantined": sorted(self.state.quarantined),
            },
        )
        return visible

    def _signals(self, where: str, server: str, tools: list[types.Tool]) -> None:
        if self._scanner is None:
            return
        for tool in tools:
            key = self._definitions[(server, tool.name)]
            if key in self._scanned:
                continue
            self._scanned.add(key)
            self._emit_signals(where, server, tool.name, tool.model_dump_json(by_alias=True))

    def _emit_signals(self, where: str, server: str, tool: str, text: str) -> None:
        """Signals go to the log. They are not read back by anything that decides."""
        if self._scanner is None:
            return
        try:
            found = self._scanner(text)
        except Exception:
            logger.warning("signal scanner failed", exc_info=True)
            return
        for signal in found:
            self._audit.append(
                "signal",
                {
                    "where": where,
                    "server": server,
                    "tool": tool,
                    "rule": signal.rule,
                    "severity": signal.severity,
                    "excerpt": signal.excerpt,
                },
            )

    # -- calls (G1, G3, G5) --------------------------------------------------

    async def intercept(
        self, server: str, tool: str, arguments: dict[str, Any], forward: Forward | None
    ) -> types.CallToolResult:
        try:
            payload, digest_, error = await self._authorise(server, tool, arguments, forward)
        except Exception:
            # Includes a failing audit sink: no record, no call.
            logger.exception("decision path failed; denying")
            return denial(("deny.internal_error",))
        if error is not None:
            return error
        assert forward is not None
        try:
            result = await forward(payload)
        except MCPError as exc:
            self._audit.append("call.result", {"call_hash": digest_, "protocol_error": exc.code})
            raise
        self._audit.append(
            "call.result",
            {
                "call_hash": digest_,
                "is_error": bool(result.is_error),
                "result_sha256": digest(result.model_dump(by_alias=True, exclude_none=True)),
            },
        )
        self._emit_signals("result", server, tool, result_text(result))
        return result

    async def _authorise(
        self, server: str, tool: str, arguments: dict[str, Any], forward: Forward | None
    ) -> tuple[dict[str, Any], str, types.CallToolResult | None]:
        try:
            payload: dict[str, Any] = detach(arguments)
        except CanonicalisationError:
            self._audit.append("call.decision", {"server": server, "tool": tool, "verdict": "DENY"})
            return {}, "", denial(("deny.malformed_arguments",))

        def current_hash() -> str:
            return call_hash(
                self.session_id, server, tool, payload, self._definitions.get((server, tool), "")
            )

        call = ToolCall(server, tool, payload)
        pinned = forward is not None and (server, tool) in self._definitions
        decision = decide(self._policy, self.state, call, pinned=pinned)
        digest_ = current_hash()
        self._audit.append(
            "call.decision",
            {
                "server": server,
                "tool": tool,
                "arguments": payload,
                "call_hash": digest_,
                "verdict": decision.verdict.name,
                "reasons": list(decision.reasons),
                "tainted": self.state.tainted,
                "sensitive": self.state.sensitive,
            },
        )
        if decision.verdict is Verdict.DENY:
            return payload, digest_, denial(decision.reasons)

        if decision.verdict is Verdict.REQUIRE_APPROVAL:
            self.state = after_approval_request(self.state)
            outcome = await self._gate.authorise(
                session_id=self.session_id,
                server=server,
                tool=tool,
                arguments=payload,
                definition_hash=self._definitions[(server, tool)],
                reasons=decision.reasons,
                execution_hash=current_hash,
            )
            self._audit.append(
                "approval.resolved",
                {
                    "call_hash": digest_,
                    "request_id": outcome.request_id,
                    "granted": outcome.granted,
                    "reason": outcome.reason,
                },
            )
            if not outcome.granted:
                return payload, digest_, denial((outcome.reason, *decision.reasons))

        # State first, then the record, then the call: the session is marked as
        # having consumed the data before the data can reach the agent.
        self.state = after_forward(self._policy, self.state, call)
        self._audit.append("call.forwarded", {"call_hash": digest_, "server": server, "tool": tool})
        return payload, digest_, None
