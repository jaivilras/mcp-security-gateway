"""Policy compilation, argument constraints, canonical hashing and the policy test runner."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gateway.core.canonical import (
    CanonicalisationError,
    call_hash,
    canonical_json,
    detach,
    digest,
)
from gateway.core.compile import PolicyError, compile_policy
from gateway.core.decision import decide
from gateway.core.model import SessionState, ToolCall, Verdict
from gateway.policyfile import run_policy_tests

POLICY_DOC: dict[str, Any] = {
    "version": 1,
    "session": {"max_calls": 50, "max_approval_requests": 3},
    "servers": {
        "mail": {
            "trust": "trusted",
            "tools": {
                "send": {
                    "labels": ["sink"],
                    "max_calls": 2,
                    "allow_other_args": False,
                    "args": {
                        "to": {"required": True, "pattern": r"[a-z]+@lab\.test"},
                        "priority": {"enum": ["low", "high"]},
                        "body": {"max_length": 10},
                        "copies": {"min": 1, "max": 3},
                    },
                },
                "wire": {"labels": ["sink"], "approval": "always"},
            },
        },
        "ext": {"trust": "untrusted", "metadata": "reviewed", "tools": {"look": {}}},
    },
}


def _verdict(arguments: dict[str, Any], tool: str = "send") -> tuple[Verdict, tuple[str, ...]]:
    decision = decide(
        compile_policy(POLICY_DOC), SessionState(), ToolCall("mail", tool, arguments), pinned=True
    )
    return decision.verdict, decision.reasons


@pytest.mark.parametrize(
    ("arguments", "bad"),
    [
        ({"to": "bob@lab.test"}, None),
        ({"to": "bob@lab.test", "priority": "high", "body": "0123456789", "copies": 3}, None),
        ({}, "to"),
        ({"to": "bob@evil.test"}, "to"),
        ({"to": "bob@lab.test\nbcc: x@evil.test"}, "to"),
        ({"to": "xbob@lab.test.evil"}, "to"),
        ({"to": ["bob@lab.test"]}, "to"),
        ({"to": "bob@lab.test", "priority": "urgent"}, "priority"),
        ({"to": "bob@lab.test", "priority": True}, "priority"),
        ({"to": "bob@lab.test", "body": "0123456789x"}, "body"),
        ({"to": "bob@lab.test", "copies": 4}, "copies"),
        ({"to": "bob@lab.test", "copies": "2"}, "copies"),
        ({"to": "bob@lab.test", "copies": True}, "copies"),
        ({"to": "bob@lab.test", "bcc": "x@evil.test"}, "bcc"),
    ],
)
def test_argument_constraints(arguments: dict[str, Any], bad: str | None) -> None:
    verdict, reasons = _verdict(arguments)
    if bad is None:
        assert verdict is Verdict.ALLOW
    else:
        assert verdict is Verdict.DENY
        assert f"deny.argument:{bad}" in reasons


def test_enum_does_not_confuse_true_with_one() -> None:
    doc = {
        "version": 1,
        "servers": {"s": {"trust": "trusted", "tools": {"t": {"args": {"n": {"enum": [1]}}}}}},
    }
    policy = compile_policy(doc)
    assert decide(policy, SessionState(), ToolCall("s", "t", {"n": 1}), pinned=True).verdict == 0
    assert (
        decide(policy, SessionState(), ToolCall("s", "t", {"n": True}), pinned=True).verdict
        is Verdict.DENY
    )


def test_approval_always_and_budget() -> None:
    assert _verdict({}, "wire") == (Verdict.REQUIRE_APPROVAL, ("approval.always",))
    exhausted = SessionState(approval_requests=3)
    decision = decide(compile_policy(POLICY_DOC), exhausted, ToolCall("mail", "wire"), pinned=True)
    assert decision.verdict is Verdict.DENY
    assert decision.reasons[0] == "deny.approval_budget"


def test_untrusted_server_with_reviewed_metadata_still_taints_on_call() -> None:
    from gateway.core.decision import after_exposure, after_forward

    policy = compile_policy(POLICY_DOC)
    assert not after_exposure(policy, SessionState(), ["ext"]).tainted
    assert after_forward(policy, SessionState(), ToolCall("ext", "look")).tainted


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(version=2),
        lambda d: d.update(extra=1),
        lambda d: d["servers"]["mail"].update(trust="maybe"),
        lambda d: d["servers"]["mail"].update(metadata="reviewed"),
        lambda d: d["servers"]["mail"]["tools"]["send"].update(lables=["sink"]),
        lambda d: d["servers"]["mail"]["tools"]["send"].update(labels=["sinc"]),
        lambda d: d["servers"]["mail"]["tools"]["send"].update(approval="sometimes"),
        lambda d: d["servers"]["mail"]["tools"]["send"].update(max_calls=-1),
        lambda d: d["servers"]["mail"]["tools"]["send"]["args"]["to"].update(pattern="("),
        lambda d: d["servers"]["mail"]["tools"]["send"]["args"]["to"].update(regex="x"),
        lambda d: d["servers"].update({"Bad_Name": {"trust": "trusted"}}),
        lambda d: d.update(servers=["mail"]),
    ],
)
def test_malformed_policies_are_rejected(mutate: Any) -> None:
    import copy

    doc = copy.deepcopy(POLICY_DOC)
    mutate(doc)
    with pytest.raises(PolicyError):
        compile_policy(doc)


_json = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=8), children, max_size=4)
    ),
    max_leaves=12,
)


@given(value=st.dictionaries(st.text(max_size=8), _json, max_size=5))
def test_canonical_form_ignores_key_order_and_round_trips(value: dict[str, Any]) -> None:
    reordered = dict(reversed(list(value.items())))
    assert canonical_json(value) == canonical_json(reordered)
    assert detach(value) == value
    assert digest(detach(value)) == digest(value)


@given(a=st.dictionaries(st.text(max_size=8), _json, max_size=4), b=_json)
def test_different_arguments_never_share_a_call_hash(a: dict[str, Any], b: Any) -> None:
    changed = {**a, "extra": b}
    assert call_hash("s", "srv", "tool", a, "d") != call_hash("s", "srv", "tool", changed, "d")


def test_call_hash_binds_every_component() -> None:
    base = ("sess", "mail", "send", {"to": "bob@lab.test"}, "def")
    variants = [
        ("other", *base[1:]),
        (base[0], "mail2", *base[2:]),
        (*base[:2], "send2", *base[3:]),
        (*base[:3], {"to": "eve@lab.test"}, base[4]),
        (*base[:4], "def2"),
    ]
    hashes = {call_hash(*v) for v in [base, *variants]}  # type: ignore[arg-type]
    assert len(hashes) == 6


@pytest.mark.parametrize("bad", [{1: "x"}, {"a": float("nan")}, {"a": {2: 3}}, {"a": object()}])
def test_ambiguous_values_cannot_be_canonicalised(bad: Any) -> None:
    with pytest.raises(CanonicalisationError):
        canonical_json(bad)


def test_policy_test_runner_reports_failures(tmp_path: Path) -> None:
    import yaml

    (tmp_path / "p.yaml").write_text(yaml.safe_dump(POLICY_DOC), encoding="utf-8")
    cases = {
        "policy": "p.yaml",
        "cases": [
            {
                "name": "clean session may send",
                "call": {"tool": "mail__send", "arguments": {"to": "bob@lab.test"}},
                "expect": "allow",
            },
            {
                "name": "after an untrusted call the same send needs approval",
                "after": ["ext__look"],
                "call": {"tool": "mail__send", "arguments": {"to": "bob@lab.test"}},
                "expect": "require_approval",
                "reasons": ["flow.tainted_to_sink"],
            },
            {
                "name": "deliberately wrong expectation",
                "call": {"tool": "mail__send", "arguments": {"to": "bob@lab.test"}},
                "expect": "deny",
            },
        ],
    }
    (tmp_path / "t.yaml").write_text(yaml.safe_dump(cases), encoding="utf-8")
    results = run_policy_tests(tmp_path / "t.yaml")
    assert [r.passed for r in results] == [True, True, False]
    assert "expected DENY, got ALLOW" in results[2].detail
