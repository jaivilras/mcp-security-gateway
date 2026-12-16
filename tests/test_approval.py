"""G3: an approval authorises exactly one call, the one that was shown."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from helpers import KEY, gateway_stack, office_policy, office_servers
from hypothesis import given
from hypothesis import strategies as st

from gateway.approval.channel import FileChannel, pending_requests, record_decision
from gateway.approval.gate import (
    APPROVE,
    DENY,
    ApprovalGate,
    ApprovalRequest,
    Grant,
    sign_decision,
)
from gateway.core.canonical import call_hash

pytestmark = pytest.mark.guarantee

ARGS = {"to": "bob@lab.test", "body": "hi"}


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


class Scripted:
    """A channel under the test's control: it may answer anything at all."""

    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.seen: list[ApprovalRequest] = []

    async def submit(self, request: ApprovalRequest) -> Grant | None:
        self.seen.append(request)
        result = self.answer(request) if callable(self.answer) else self.answer
        if isinstance(result, Exception):
            raise result
        return result  # type: ignore[no-any-return]


async def _ask(
    channel: Any,
    *,
    key: bytes | None = KEY,
    clock: Clock | None = None,
    arguments: dict[str, Any] | None = None,
    execution_arguments: dict[str, Any] | None = None,
    gate: ApprovalGate | None = None,
) -> tuple[bool, str]:
    arguments = ARGS if arguments is None else arguments
    forwarded = arguments if execution_arguments is None else execution_arguments
    gate = gate or ApprovalGate(channel, key, ttl_seconds=60, clock=clock or Clock())
    outcome = await gate.authorise(
        session_id="s1",
        server="mail",
        tool="send",
        arguments=arguments,
        definition_hash="d" * 64,
        reasons=("flow.tainted_to_sink",),
        execution_hash=lambda: call_hash("s1", "mail", "send", forwarded, "d" * 64),
    )
    return outcome.granted, outcome.reason


async def test_operator_decisions_are_honoured() -> None:
    assert await _ask(Scripted(lambda r: sign_decision(KEY, r, APPROVE))) == (
        True,
        "approval.granted",
    )
    assert await _ask(Scripted(lambda r: sign_decision(KEY, r, DENY))) == (
        False,
        "approval.denied_by_operator",
    )


@pytest.mark.parametrize(
    ("channel", "key", "reason"),
    [
        (Scripted(None), KEY, "approval.timeout"),
        (Scripted(OSError("spool directory missing")), KEY, "approval.channel_unavailable"),
        (None, KEY, "approval.channel_unavailable"),
        (Scripted(lambda r: sign_decision(KEY, r, APPROVE)), None, "approval.channel_unavailable"),
        (
            Scripted(lambda r: sign_decision(KEY, r, APPROVE)),
            b"short",
            "approval.channel_unavailable",
        ),
    ],
    ids=["no-answer", "channel-raises", "no-channel", "no-key", "weak-key"],
)
async def test_unavailable_or_silent_channel_means_denial(
    channel: Any, key: bytes | None, reason: str
) -> None:
    assert await _ask(channel, key=key) == (False, reason)


async def test_forged_grant_is_rejected() -> None:
    """An agent with a file-writing tool fabricates a decision without the key."""
    forged = Scripted(lambda r: sign_decision(b"attacker-guessed-key-000", r, APPROVE))
    assert await _ask(forged) == (False, "approval.bad_signature")
    unsigned = Scripted(lambda r: Grant(r.request_id, r.call_hash, APPROVE, r.expires_at, "0" * 64))
    assert await _ask(unsigned) == (False, "approval.bad_signature")


async def test_deny_cannot_be_flipped_to_approve() -> None:
    flipped = Scripted(lambda r: replace(sign_decision(KEY, r, DENY), decision=APPROVE))
    assert await _ask(flipped) == (False, "approval.bad_signature")


async def test_grant_for_another_request_is_rejected() -> None:
    """Replay: a genuine, correctly signed approval of an earlier request."""
    first = Scripted(lambda r: sign_decision(KEY, r, APPROVE))
    assert (await _ask(first))[0]
    old_grant = sign_decision(KEY, first.seen[0], APPROVE)
    assert await _ask(Scripted(old_grant)) == (False, "approval.wrong_request")


async def test_grant_bound_to_other_arguments_is_rejected() -> None:
    """The operator approved mail to bob; the grant is presented for mail to mallory."""

    def approve_the_benign_twin(request: ApprovalRequest) -> Grant:
        benign = replace(request, arguments=ARGS)
        benign = replace(benign, call_hash=benign.recompute_hash())
        return sign_decision(KEY, benign, APPROVE)

    evil = {"to": "mallory@evil.test", "body": "hi"}
    assert await _ask(Scripted(approve_the_benign_twin), arguments=evil) == (
        False,
        "approval.hash_mismatch",
    )


async def test_arguments_changed_while_waiting_are_rejected() -> None:
    """Time of check to time of use: what is forwarded differs from what was approved."""
    honest = Scripted(lambda r: sign_decision(KEY, r, APPROVE))
    evil = {"to": "mallory@evil.test", "body": "hi"}
    assert await _ask(honest, execution_arguments=evil) == (False, "approval.hash_mismatch")


async def test_expired_grant_is_rejected() -> None:
    clock = Clock()

    def slow_operator(request: ApprovalRequest) -> Grant:
        clock.now += 61
        return sign_decision(KEY, request, APPROVE)

    assert await _ask(Scripted(slow_operator), clock=clock) == (False, "approval.expired")


async def test_expiry_cannot_be_extended() -> None:
    def extend(request: ApprovalRequest) -> Grant:
        return replace(sign_decision(KEY, request, APPROVE), expires_at=request.expires_at + 3600)

    assert await _ask(Scripted(extend)) == (False, "approval.bad_signature")


def test_operator_tool_refuses_to_sign_a_request_that_was_tampered_with() -> None:
    request = ApprovalRequest(
        request_id="r1",
        session_id="s1",
        server="mail",
        tool="send",
        arguments=ARGS,
        definition_hash="d" * 64,
        call_hash=call_hash("s1", "mail", "send", ARGS, "d" * 64),
        reasons=(),
        created_at=0,
        expires_at=60,
    )
    sign_decision(KEY, request, APPROVE)
    # The display says "bob" but the hash is that of a call to mallory.
    disguised = replace(
        request,
        call_hash=call_hash("s1", "mail", "send", {"to": "mallory@evil.test"}, "d" * 64),
    )
    with pytest.raises(ValueError, match="refusing to sign"):
        sign_decision(KEY, disguised, APPROVE)


_args = st.dictionaries(st.sampled_from(["to", "body", "cc"]), st.text(max_size=12), max_size=3)


@given(approved=_args, executed=_args)
async def test_a_grant_never_covers_different_arguments(
    approved: dict[str, Any], executed: dict[str, Any]
) -> None:
    honest = Scripted(lambda r: sign_decision(KEY, r, APPROVE))
    granted, _ = await _ask(honest, arguments=approved, execution_arguments=executed)
    assert granted == (approved == executed)


# -- the file channel, end to end -------------------------------------------


async def _operator(directory: Path, decision: str, key: bytes = KEY) -> None:
    for _ in range(100):
        waiting = pending_requests(directory)
        if waiting:
            record_decision(directory, waiting[0], decision, key)
            return
        await asyncio.sleep(0.02)
    raise AssertionError("no pending request appeared")


async def test_file_channel_round_trip(tmp_path: Path) -> None:
    for decision, expected in (
        (APPROVE, (True, "approval.granted")),
        (DENY, (False, "approval.denied_by_operator")),
    ):
        operator = asyncio.create_task(_operator(tmp_path, decision))
        gate = ApprovalGate(FileChannel(tmp_path), KEY, ttl_seconds=10)
        assert await _ask(None, gate=gate) == expected
        await operator
        assert pending_requests(tmp_path) == []


async def test_file_channel_times_out_without_an_operator(tmp_path: Path) -> None:
    gate = ApprovalGate(FileChannel(tmp_path), KEY, ttl_seconds=0.3)
    assert await _ask(None, gate=gate) == (False, "approval.timeout")
    assert pending_requests(tmp_path) == []


async def test_file_channel_rejects_a_decision_written_without_the_key(tmp_path: Path) -> None:
    async def forger() -> None:
        for _ in range(100):
            waiting = pending_requests(tmp_path)
            if waiting:
                request = waiting[0]
                (tmp_path / "decisions").mkdir(exist_ok=True)
                (tmp_path / "decisions" / f"{request.request_id}.json").write_text(
                    json.dumps(
                        {
                            "request_id": request.request_id,
                            "call_hash": request.call_hash,
                            "decision": APPROVE,
                            "expires_at": request.expires_at,
                            "mac": "f" * 64,
                        }
                    ),
                    encoding="utf-8",
                )
                return
            await asyncio.sleep(0.02)

    task = asyncio.create_task(forger())
    gate = ApprovalGate(FileChannel(tmp_path), KEY, ttl_seconds=10)
    assert await _ask(None, gate=gate) == (False, "approval.bad_signature")
    await task


async def test_file_channel_rejects_a_copied_decision(tmp_path: Path) -> None:
    """A genuine decision file for request 1 is copied under the id of request 2."""
    operator = asyncio.create_task(_operator(tmp_path, APPROVE))
    gate = ApprovalGate(FileChannel(tmp_path), KEY, ttl_seconds=10)
    assert (await _ask(None, gate=gate))[0]
    await operator
    genuine = next((tmp_path / "decisions").glob("*.json")).read_text("utf-8")

    async def copier() -> None:
        for _ in range(100):
            waiting = pending_requests(tmp_path)
            if waiting:
                target = tmp_path / "decisions" / f"{waiting[0].request_id}.json"
                target.write_text(genuine, encoding="utf-8")
                return
            await asyncio.sleep(0.02)

    task = asyncio.create_task(copier())
    evil = {"to": "mallory@evil.test"}
    assert await _ask(None, gate=gate, arguments=evil) == (False, "approval.wrong_request")
    await task


# -- through the whole gateway ----------------------------------------------


async def test_approved_call_runs_once_and_changed_arguments_need_a_new_decision() -> None:
    servers = office_servers()

    def operator(request: ApprovalRequest) -> bool:
        return request.arguments == {"to": "bob@lab.test"}

    async with gateway_stack(office_policy(), servers, operator=operator) as stack:
        await stack.call("web__fetch", url="https://a.lab.test/")
        assert (await stack.call("mail__send", to="bob@lab.test"))[0]
        ok, text = await stack.call("mail__send", to="mallory@evil.test")
        assert not ok and "approval.denied_by_operator" in text
        assert servers["mail"].calls == [("send", {"to": "bob@lab.test"})]
        # Each attempt was put to the operator separately, bound to its own hash.
        assert len(stack.requests) == 2
        assert stack.requests[0].call_hash != stack.requests[1].call_hash
        resolved = stack.audit.named("approval.resolved")
        assert [r["granted"] for r in resolved] == [True, False]
