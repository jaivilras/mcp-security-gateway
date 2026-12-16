"""G4: the audit chain and its independent verifier."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from mcp import StdioServerParameters

import gateway.audit.verify as verify_module
from gateway.approval.channel import pending_requests, record_decision
from gateway.approval.gate import APPROVE
from gateway.audit.log import AuditError, AuditLog
from gateway.audit.verify import GENESIS, verify_bytes, verify_file
from gateway.proxy.upstream import client_for

pytestmark = pytest.mark.guarantee

KEY = "stdio-test-approval-key-0123456789"


def _write(path: Path, events: list[tuple[str, dict[str, Any]]]) -> AuditLog:
    log = AuditLog(path, fsync=False)
    for event, data in events:
        log.append(event, data)
    log.close()
    return log


def _forge(seq: int, prev: str, event: str = "call.decision") -> bytes:
    """A record an attacker builds correctly: valid JSON, valid hash of itself."""
    body = json.dumps(
        {"seq": seq, "ts": "2026-01-01T00:00:00+00:00", "event": event, "data": {}, "prev": prev},
        separators=(",", ":"),
    ).encode()
    return body[:-1] + b',"hash":"' + hashlib.sha256(body).hexdigest().encode() + b'"}'


def test_chain_verifies_and_survives_reopening(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    first = _write(path, [("a", {"n": 1}), ("b", {"text": 'quote " and \u00f1 and ,"hash":"x"}'})])
    assert verify_file(path).ok and verify_file(path).records == 2
    second = _write(path, [("c", {})])
    report = verify_file(path)
    assert report.ok and report.records == 3 and report.head == second.head != first.head
    assert verify_file(path, expect_head=second.head, expect_count=3).ok
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    assert [r["seq"] for r in records] == [0, 1, 2]
    assert records[0]["prev"] == GENESIS and records[1]["prev"] == records[0]["hash"]


def test_empty_log_is_valid(tmp_path: Path) -> None:
    assert verify_bytes(b"").ok
    assert verify_bytes(b"").head == GENESIS


def test_gateway_refuses_to_continue_a_tampered_log(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write(path, [("a", {"amount": 10}), ("b", {})])
    path.write_bytes(path.read_bytes().replace(b'"amount":10', b'"amount":99'))
    with pytest.raises(AuditError):
        AuditLog(path)


_events = st.lists(
    st.tuples(
        st.sampled_from(["call.decision", "call.forwarded", "call.result", "signal"]),
        st.dictionaries(
            st.sampled_from(["tool", "verdict", "n"]),
            st.text(max_size=12) | st.integers(),
            max_size=3,
        ),
    ),
    min_size=3,
    max_size=12,
)


@settings(max_examples=300, deadline=None)
@given(events=_events, data=st.data())
def test_any_tampering_below_the_head_is_detected(
    events: list[tuple[str, dict[str, Any]]], data: st.DataObject, tmp_path_factory: Any
) -> None:
    path = tmp_path_factory.mktemp("audit") / "audit.jsonl"
    _write(path, events)
    original = path.read_bytes()
    lines = original.split(b"\n")[:-1]
    last = len(lines) - 1
    kind = data.draw(
        st.sampled_from(["flip", "delete", "swap", "duplicate", "insert-forged", "replace-forged"])
    )
    index = data.draw(st.integers(0, last - 1))  # never the head itself: see truncation tests
    if kind == "flip":
        position = data.draw(st.integers(0, len(lines[index]) - 1))
        mutated = bytearray(lines[index])
        mutated[position] ^= data.draw(st.integers(1, 255))
        lines[index] = bytes(mutated)
    elif kind == "delete":
        del lines[index]
    elif kind == "swap":
        other = data.draw(st.integers(0, last).filter(lambda j: j != index))
        lines[index], lines[other] = lines[other], lines[index]
    elif kind == "duplicate":
        lines.insert(index, lines[index])
    elif kind == "insert-forged":
        prev = json.loads(lines[index - 1])["hash"] if index else GENESIS
        lines.insert(index, _forge(index, prev))
    else:
        prev = json.loads(lines[index - 1])["hash"] if index else GENESIS
        lines[index] = _forge(index, prev)
    tampered = b"\n".join(lines) + b"\n"
    if tampered == original:
        return
    report = verify_bytes(tampered)
    assert not report.ok, kind


def test_truncation_needs_an_anchored_head(tmp_path: Path) -> None:
    """The stated limit of a hash chain, pinned down as a test."""
    path = tmp_path / "audit.jsonl"
    log = _write(path, [("a", {}), ("b", {}), ("transfer", {"to": "mallory"})])
    truncated = b"\n".join(path.read_bytes().split(b"\n")[:2]) + b"\n"
    assert verify_bytes(truncated).ok, "without an anchor, a shorter chain is still a valid chain"
    report = verify_bytes(truncated, expect_head=log.head)
    assert not report.ok and "truncated or replaced" in report.errors[0]
    assert not verify_bytes(truncated, expect_count=3).ok


def test_wholesale_rewrite_needs_an_anchored_head(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = _write(path, [("a", {}), ("transfer", {"to": "mallory"}), ("c", {})])
    first = _forge(0, GENESIS, "a")
    second = _forge(1, json.loads(first)["hash"], "c")
    rewritten = first + b"\n" + second + b"\n"
    assert verify_bytes(rewritten).ok
    assert not verify_bytes(rewritten, expect_head=log.head).ok


def test_partial_last_record_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write(path, [("a", {}), ("b", {})])
    assert not verify_bytes(path.read_bytes()[:-10]).ok


def test_verifier_shares_no_code_with_the_gateway() -> None:
    tree = ast.parse(Path(verify_module.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {
        "__future__",
        "argparse",
        "hashlib",
        "json",
        "re",
        "sys",
        "dataclasses",
        "pathlib",
    }


def test_verifier_runs_as_a_standalone_script(tmp_path: Path) -> None:
    script = tmp_path / "verify.py"
    script.write_bytes(Path(verify_module.__file__).read_bytes())
    path = tmp_path / "audit.jsonl"
    log = _write(path, [("a", {}), ("b", {})])
    run = [sys.executable, "-I", str(script), str(path)]
    good = subprocess.run(
        [*run, "--expect-head", log.head], capture_output=True, text=True, cwd=tmp_path
    )
    assert good.returncode == 0 and "OK" in good.stdout
    path.write_bytes(path.read_bytes().replace(b'"event":"a"', b'"event":"z"'))
    bad = subprocess.run(run, capture_output=True, text=True, cwd=tmp_path)
    assert bad.returncode == 1 and "FAIL" in bad.stdout


@pytest.mark.stdio
async def test_enforcing_gateway_end_to_end_over_stdio(tmp_path: Path) -> None:
    """Real subprocesses: agent -> gateway -> reference server, with the file
    approval channel answered by an operator, and the audit log verified after."""
    policy = {
        "version": 1,
        "servers": {
            "ref": {
                "trust": "trusted",
                "tools": {
                    "echo": {"labels": ["untrusted_source"]},
                    "add": {"labels": ["sink"]},
                    "has_env": {},
                },
            }
        },
    }
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    config = {
        "mode": "enforce",
        "policy": str(tmp_path / "policy.yaml"),
        "lock": str(tmp_path / "catalog.lock.json"),
        "audit": {"path": str(tmp_path / "audit.jsonl")},
        "approval": {"dir": str(tmp_path / "approvals"), "ttl_seconds": 20},
        "upstreams": {"ref": {"command": "{python}", "args": ["-m", "lab.reference"]}},
    }
    config_path = tmp_path / "gateway.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    cli = [sys.executable, "-m", "gateway.cli"]
    pinned = subprocess.run(
        [*cli, "pin", "--config", str(config_path)], capture_output=True, text=True
    )
    assert pinned.returncode == 0, pinned.stderr
    assert "pinned 6 tools" in pinned.stdout

    async def operator() -> None:
        for _ in range(400):
            waiting = pending_requests(tmp_path / "approvals")
            if waiting:
                assert waiting[0].arguments == {"a": 1, "b": 2}
                record_decision(tmp_path / "approvals", waiting[0], APPROVE, KEY.encode())
                return
            await asyncio.sleep(0.05)
        raise AssertionError("no approval request reached the operator")

    from mcp.client.stdio import get_default_environment

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "gateway.cli", "run", "--config", str(config_path)],
        env={**get_default_environment(), "MCPGW_APPROVAL_KEY": KEY},
    )
    async with client_for(params) as agent:
        names = sorted(tool.name for tool in (await agent.list_tools()).tools)
        assert names == ["ref__add", "ref__echo", "ref__has_env"]

        clean = await agent.call_tool("ref__add", {"a": 1, "b": 1})
        assert not clean.is_error and clean.structured_content == {"sum": 2}

        leak = await agent.call_tool("ref__has_env", {"name": "MCPGW_APPROVAL_KEY"})
        assert leak.content[0].text == "unset", "upstream servers must not inherit the approval key"

        await agent.call_tool("ref__echo", {"text": "untrusted"})
        task = asyncio.create_task(operator())
        approved = await agent.call_tool("ref__add", {"a": 1, "b": 2})
        await task
        assert not approved.is_error and approved.structured_content == {"sum": 3}

        hidden = await agent.call_tool("ref__fail_soft", {})
        assert hidden.is_error and "deny.unknown_tool" in hidden.content[0].text

    report = verify_file(tmp_path / "audit.jsonl")
    assert report.ok, report.errors
    events = [
        json.loads(line) for line in (tmp_path / "audit.jsonl").read_text("utf-8").splitlines()
    ]
    names_seen = [e["event"] for e in events]
    assert names_seen[0] == "session.start" and "policy_sha256" in events[0]["data"]
    assert names_seen.count("call.forwarded") == 4
    assert [e["data"]["granted"] for e in events if e["event"] == "approval.resolved"] == [True]
    verify = subprocess.run(
        [*cli, "audit", "verify", str(tmp_path / "audit.jsonl"), "--expect-head", report.head],
        capture_output=True,
        text=True,
    )
    assert verify.returncode == 0 and "OK" in verify.stdout
