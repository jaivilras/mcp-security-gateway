"""The decision function and the state transitions around it.

``decide`` answers one question: given this policy and what the session has
done so far, may this call be forwarded, and if so does a human have to agree
first? The transitions describe how the session state changes. Together they
are the whole enforcement logic of the gateway.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from gateway.core.model import (
    ArgConstraint,
    Decision,
    Label,
    Policy,
    ServerRule,
    SessionState,
    ToolCall,
    ToolRule,
    Verdict,
)

# Strings longer than this never match a pattern constraint. It bounds the work
# an attacker-chosen argument can cause in a policy regex.
MAX_PATTERN_INPUT = 100_000


def effective_labels(server: ServerRule, rule: ToolRule) -> frozenset[Label]:
    """Labels of a tool once the trust level of its server is taken into account."""
    if server.trusted:
        return rule.labels
    return rule.labels | {Label.UNTRUSTED_SOURCE}


def _violates(constraint: ArgConstraint, arguments: Mapping[str, Any]) -> bool:
    if constraint.name not in arguments:
        return constraint.required
    value = arguments[constraint.name]
    if constraint.enum is not None and not any(
        type(value) is type(option) and value == option for option in constraint.enum
    ):
        return True
    if constraint.pattern is not None and (
        not isinstance(value, str)
        or len(value) > MAX_PATTERN_INPUT
        or constraint.pattern.fullmatch(value) is None
    ):
        return True
    if constraint.max_length is not None and (
        not isinstance(value, str | list) or len(value) > constraint.max_length
    ):
        return True
    if constraint.minimum is not None or constraint.maximum is not None:
        if isinstance(value, bool) or not isinstance(value, int | float):
            return True
        if constraint.minimum is not None and value < constraint.minimum:
            return True
        if constraint.maximum is not None and value > constraint.maximum:
            return True
    return False


def argument_violations(rule: ToolRule, arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Names of the arguments that break a constraint of ``rule``, sorted."""
    bad = {c.name for c in rule.constraints if _violates(c, arguments)}
    if not rule.allow_other_args:
        bad |= set(arguments) - {c.name for c in rule.constraints}
    return tuple(sorted(bad))


def flow_reasons(server: ServerRule, rule: ToolRule, state: SessionState) -> tuple[str, ...]:
    """Why this call needs a human decision. Empty if it does not. This is G1."""
    reasons: list[str] = []
    if rule.approval_always:
        reasons.append("approval.always")
    if Label.SINK in rule.labels:
        if state.tainted:
            reasons.append("flow.tainted_to_sink")
        if state.sensitive:
            reasons.append("flow.sensitive_to_sink")
    if not server.trusted and state.sensitive:
        reasons.append("flow.sensitive_to_untrusted_server")
    return tuple(reasons)


def decide(policy: Policy, state: SessionState, call: ToolCall, *, pinned: bool) -> Decision:
    """Decide on one call. ``pinned`` says whether the tool's live definition
    matched the catalog lock (G2). Every path that is not explicitly allowed
    ends in DENY (G5)."""
    server = policy.servers.get(call.server)
    if server is None:
        return Decision(Verdict.DENY, ("deny.unknown_server",))
    rule = server.tools.get(call.tool)
    if rule is None:
        return Decision(Verdict.DENY, ("deny.unknown_tool",))
    if call.server in state.quarantined:
        return Decision(Verdict.DENY, ("deny.quarantined",))
    if not pinned:
        return Decision(Verdict.DENY, ("deny.not_pinned",))

    violations = argument_violations(rule, call.arguments)
    if violations:
        return Decision(Verdict.DENY, tuple(f"deny.argument:{name}" for name in violations))

    if policy.max_calls is not None and state.total_calls >= policy.max_calls:
        return Decision(Verdict.DENY, ("deny.limit.session",))
    used = state.calls_by_tool.get((call.server, call.tool), 0)
    if rule.max_calls is not None and used >= rule.max_calls:
        return Decision(Verdict.DENY, ("deny.limit.tool",))

    reasons = flow_reasons(server, rule, state)
    if reasons:
        if state.approval_requests >= policy.max_approval_requests:
            return Decision(Verdict.DENY, ("deny.approval_budget", *reasons))
        return Decision(Verdict.REQUIRE_APPROVAL, reasons)
    return Decision(Verdict.ALLOW, ("allow",))


def after_forward(policy: Policy, state: SessionState, call: ToolCall) -> SessionState:
    """State after ``call`` has been forwarded.

    Applied before the result is returned to the agent, so there is no window
    in which the agent holds untrusted data while the state says it does not.
    """
    server = policy.servers[call.server]
    labels = effective_labels(server, server.tools[call.tool])
    key = (call.server, call.tool)
    return replace(
        state,
        tainted=state.tainted or Label.UNTRUSTED_SOURCE in labels,
        sensitive=state.sensitive or Label.SENSITIVE_SOURCE in labels,
        total_calls=state.total_calls + 1,
        calls_by_tool={**state.calls_by_tool, key: state.calls_by_tool.get(key, 0) + 1},
    )


def after_exposure(policy: Policy, state: SessionState, servers: Iterable[str]) -> SessionState:
    """State after the catalogs of ``servers`` have been shown to the agent.

    Tool descriptions are model input. Descriptions from an untrusted server
    taint the session unless the operator attested to having reviewed them.
    """
    exposed_unreviewed = any(
        name in policy.servers
        and not policy.servers[name].trusted
        and not policy.servers[name].metadata_reviewed
        for name in servers
    )
    return replace(state, tainted=state.tainted or exposed_unreviewed)


def after_approval_request(state: SessionState) -> SessionState:
    return replace(state, approval_requests=state.approval_requests + 1)


def after_quarantine(state: SessionState, server: str) -> SessionState:
    return replace(state, quarantined=state.quarantined | {server})
