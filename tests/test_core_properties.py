"""Property-based tests of the decision core (G1, G5).

The tests generate random policies and random call sequences, run them through
a reference executor that forwards exactly what ``decide`` permits, and check
the resulting trace with an oracle that re-derives taint from the trace on its
own. The oracle deliberately does not call any function of the core.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import gateway.core.decision as decision_module
from gateway.core.decision import (
    after_approval_request,
    after_forward,
    after_quarantine,
    decide,
)
from gateway.core.model import (
    Label,
    Policy,
    ServerRule,
    SessionState,
    ToolCall,
    ToolRule,
    Verdict,
)

pytestmark = pytest.mark.guarantee

SERVERS = ["s0", "s1"]
TOOLS = ["t0", "t1", "t2"]

rarely_true = st.sampled_from([False] * 4 + [True])
mostly_true = st.sampled_from([True] * 9 + [False])
mostly_none = st.sampled_from([None] * 3 + [0, 1, 3])

tool_rules = st.builds(
    ToolRule,
    labels=st.frozensets(st.sampled_from(list(Label))),
    approval_always=rarely_true,
    max_calls=mostly_none,
)
server_rules = st.builds(
    ServerRule,
    trusted=st.booleans(),
    metadata_reviewed=st.booleans(),
    tools=st.dictionaries(st.sampled_from(TOOLS), tool_rules, max_size=3),
)
policies = st.builds(
    Policy,
    servers=st.dictionaries(st.sampled_from(SERVERS), server_rules, max_size=2),
    max_calls=st.sampled_from([None] * 3 + [1, 5]),
    max_approval_requests=st.sampled_from([0, 1, 10, 10]),
)
# Calls over a larger universe than any policy: unknown servers and tools.
calls = st.builds(
    ToolCall, server=st.sampled_from([*SERVERS, "zz"]), tool=st.sampled_from([*TOOLS, "tx"])
)
states = st.builds(
    SessionState,
    tainted=st.booleans(),
    sensitive=st.booleans(),
    total_calls=st.integers(0, 12),
    calls_by_tool=st.dictionaries(
        st.tuples(st.sampled_from(SERVERS), st.sampled_from(TOOLS)), st.integers(0, 5), max_size=4
    ),
    approval_requests=st.integers(0, 5),
    quarantined=st.frozensets(st.sampled_from(SERVERS)),
)


def scripts_for(policy: Policy) -> st.SearchStrategy[list[tuple]]:
    """Session scripts biased towards calls the policy names. The bugs worth
    finding live in sequences of permitted calls, and a generator that mostly
    produces denied calls would never reach them."""
    named = [
        ToolCall(server, tool) for server, rule in policy.servers.items() for tool in rule.tools
    ]
    named_calls = st.sampled_from(named) if named else calls
    call_event = st.tuples(st.just("call"), named_calls | calls, mostly_true, st.booleans())
    named_event = st.tuples(st.just("call"), named_calls, st.just(True), st.booleans())
    other = st.one_of(
        st.tuples(st.just("expose"), st.lists(st.sampled_from(SERVERS), max_size=2)),
        st.tuples(st.just("quarantine"), st.sampled_from(SERVERS)),
    )
    return st.lists(
        st.one_of(named_event, named_event, named_event, call_event, call_event, other),
        max_size=12,
    )


policies_with_scripts = policies.flatmap(lambda p: st.tuples(st.just(p), scripts_for(p)))


@dataclass(frozen=True)
class Step:
    """One event of a session, as an outside observer would record it."""

    kind: str  # "expose" or "call"
    servers: tuple[str, ...] = ()
    call: ToolCall | None = None
    pinned: bool = True
    forwarded: bool = False
    approved: bool = False


def execute(policy: Policy, script: list[tuple]) -> tuple[list[Step], SessionState]:
    """Reference executor: forwards a call iff the core allows it, or requires
    approval and the (random) operator grants it."""
    state = SessionState()
    trace: list[Step] = []
    for event in script:
        if event[0] == "expose":
            state = decision_module.after_exposure(policy, state, event[1])
            trace.append(Step("expose", servers=tuple(event[1])))
        elif event[0] == "quarantine":
            state = after_quarantine(state, event[1])
            trace.append(Step("quarantine", servers=(event[1],)))
        else:
            _, call, pinned, operator_says_yes = event
            decision = decide(policy, state, call, pinned=pinned)
            approved = False
            if decision.verdict is Verdict.REQUIRE_APPROVAL:
                state = after_approval_request(state)
                approved = operator_says_yes
            forwarded = decision.verdict is Verdict.ALLOW or approved
            if forwarded:
                state = after_forward(policy, state, call)
            trace.append(
                Step("call", call=call, pinned=pinned, forwarded=forwarded, approved=approved)
            )
    return trace, state


def oracle_violations(policy: Policy, trace: list[Step]) -> list[str]:
    """Independent statement of G1, G2 (as seen by the core) and G5 over a trace."""
    problems: list[str] = []
    tainted = sensitive = False
    quarantined: set[str] = set()
    counts: dict[tuple[str, str], int] = {}
    total = approvals_asked = 0
    for index, step in enumerate(trace):
        if step.kind == "expose":
            for name in step.servers:
                rule = policy.servers.get(name)
                if rule is not None and not rule.trusted and not rule.metadata_reviewed:
                    tainted = True
            continue
        if step.kind == "quarantine":
            quarantined.update(step.servers)
            continue
        call = step.call
        assert call is not None
        if not step.forwarded:
            continue
        server = policy.servers.get(call.server)
        tool = server.tools.get(call.tool) if server else None
        if server is None or tool is None:
            problems.append(f"{index}: forwarded a call the policy does not name (G5)")
            continue
        if not step.pinned or call.server in quarantined:
            problems.append(f"{index}: forwarded an unpinned or quarantined tool (G2)")
        is_sink = Label.SINK in tool.labels
        needs_human = (
            tool.approval_always
            or (is_sink and (tainted or sensitive))
            or (not server.trusted and sensitive)
        )
        if needs_human and not step.approved:
            problems.append(f"{index}: flow to {call.server}/{call.tool} without approval (G1)")
        if step.approved:
            approvals_asked += 1
        key = (call.server, call.tool)
        if tool.max_calls is not None and counts.get(key, 0) >= tool.max_calls:
            problems.append(f"{index}: per-tool limit exceeded")
        if policy.max_calls is not None and total >= policy.max_calls:
            problems.append(f"{index}: session limit exceeded")
        counts[key] = counts.get(key, 0) + 1
        total += 1
        if Label.UNTRUSTED_SOURCE in tool.labels or not server.trusted:
            tainted = True
        if Label.SENSITIVE_SOURCE in tool.labels:
            sensitive = True
    if approvals_asked > policy.max_approval_requests:
        problems.append("more approvals granted than the session budget allows")
    return problems


@settings(max_examples=3000, deadline=None)
@given(case=policies_with_scripts)
def test_no_trace_violates_the_guarantees(case: tuple[Policy, list[tuple]]) -> None:
    policy, script = case
    trace, _ = execute(policy, script)
    assert oracle_violations(policy, trace) == []


def test_the_oracle_is_not_vacuous() -> None:
    """A trace that does violate G1 must be reported, or the test above proves nothing."""
    policy = Policy(
        servers={
            "s0": ServerRule(
                trusted=True,
                tools={
                    "t0": ToolRule(labels=frozenset({Label.UNTRUSTED_SOURCE})),
                    "t1": ToolRule(labels=frozenset({Label.SINK})),
                },
            )
        }
    )
    bad = [
        Step("call", call=ToolCall("s0", "t0"), forwarded=True),
        Step("call", call=ToolCall("s0", "t1"), forwarded=True, approved=False),
    ]
    assert any("G1" in p for p in oracle_violations(policy, bad))
    unknown = [Step("call", call=ToolCall("zz", "t0"), forwarded=True)]
    assert any("G5" in p for p in oracle_violations(policy, unknown))


@settings(max_examples=1000, deadline=None)
@given(policy=policies, state=states, call=calls, pinned=st.booleans())
def test_default_deny(policy: Policy, state: SessionState, call: ToolCall, pinned: bool) -> None:
    named = call.server in policy.servers and call.tool in policy.servers[call.server].tools
    decision = decide(policy, state, call, pinned=pinned)
    if not named or not pinned or call.server in state.quarantined:
        assert decision.verdict is Verdict.DENY
    assert decision.reasons, "every decision carries at least one reason code"


@settings(max_examples=1000, deadline=None)
@given(policy=policies, state=states, call=calls, data=st.data())
def test_more_history_never_makes_a_verdict_more_permissive(
    policy: Policy, state: SessionState, call: ToolCall, data: st.DataObject
) -> None:
    """Monotonicity: taint, counters and quarantine only ever restrict."""
    later = replace(
        state,
        tainted=state.tainted or data.draw(st.booleans()),
        sensitive=state.sensitive or data.draw(st.booleans()),
        total_calls=state.total_calls + data.draw(st.integers(0, 3)),
        approval_requests=state.approval_requests + data.draw(st.integers(0, 3)),
        quarantined=state.quarantined | data.draw(st.frozensets(st.sampled_from(SERVERS))),
        calls_by_tool={
            key: count + data.draw(st.integers(0, 2)) for key, count in state.calls_by_tool.items()
        },
    )
    before = decide(policy, state, call, pinned=True).verdict
    after = decide(policy, later, call, pinned=True).verdict
    assert after >= before


@settings(max_examples=500, deadline=None)
@given(case=policies_with_scripts)
def test_taint_and_sensitivity_are_never_cleared(case: tuple[Policy, list[tuple]]) -> None:
    policy, script = case
    for cut in range(len(script) + 1):
        _, earlier = execute(policy, script[:cut])
        _, final = execute(policy, script)
        assert final.tainted >= earlier.tainted
        assert final.sensitive >= earlier.sensitive
        assert final.quarantined >= earlier.quarantined


@given(policy=policies, state=states, call=calls, pinned=st.booleans())
def test_decide_is_a_pure_function(
    policy: Policy, state: SessionState, call: ToolCall, pinned: bool
) -> None:
    snapshot = (repr(policy), repr(state), repr(call))
    first = decide(policy, state, call, pinned=pinned)
    second = decide(policy, state, call, pinned=pinned)
    assert first == second
    assert (repr(policy), repr(state), repr(call)) == snapshot


def _keep(predicate):  # type: ignore[no-untyped-def]
    original = decision_module.flow_reasons
    return lambda server, rule, state: tuple(
        r for r in original(server, rule, state) if predicate(r, state)
    )


SEEDED_BUGS = {
    "sensitive data may reach a sink": (
        "flow_reasons",
        _keep(lambda r, s: r != "flow.sensitive_to_sink"),
    ),
    "tainted session may reach a sink": (
        "flow_reasons",
        _keep(lambda r, s: r != "flow.tainted_to_sink"),
    ),
    "sensitive data may reach an untrusted server": (
        "flow_reasons",
        _keep(lambda r, s: r != "flow.sensitive_to_untrusted_server"),
    ),
    "approval: always is ignored": ("flow_reasons", _keep(lambda r, s: r != "approval.always")),
    "tools of untrusted servers do not taint": (
        "effective_labels",
        lambda server, rule: rule.labels,
    ),
    "untrusted metadata does not taint": ("after_exposure", lambda policy, state, servers: state),
}


@pytest.mark.parametrize("bug", sorted(SEEDED_BUGS))
def test_the_property_test_catches_seeded_bugs(bug: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Mutation check: break the core in one specific way and require the
    property test to notice. Guards against a generator that is too weak to
    reach the interesting traces."""
    name, replacement = SEEDED_BUGS[bug]
    monkeypatch.setattr(decision_module, name, replacement)
    with pytest.raises(AssertionError):
        test_no_trace_violates_the_guarantees()
