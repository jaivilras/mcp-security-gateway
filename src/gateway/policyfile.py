"""Policy files on disk, and the test runner that makes policies testable code (G5)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from gateway.core.canonical import sha256_hex
from gateway.core.compile import PolicyError, compile_policy
from gateway.core.decision import after_exposure, after_forward, decide
from gateway.core.model import Policy, SessionState, ToolCall, Verdict
from gateway.proxy.naming import resolve


def load_policy(path: Path) -> Policy:
    with path.open(encoding="utf-8") as handle:
        return compile_policy(yaml.safe_load(handle))


def file_digest(path: Path) -> str:
    return sha256_hex(path.read_bytes())


@dataclass(frozen=True)
class CaseResult:
    name: str
    passed: bool
    detail: str = ""


def _split(name: str, where: str) -> tuple[str, str]:
    resolved = resolve(name)
    if resolved is None:
        raise PolicyError(f"{where}: {name!r} is not a namespaced tool name (server__tool)")
    return resolved


def _state(policy: Policy, case: dict[str, Any], where: str) -> SessionState:
    raw = case.get("state") or {}
    state = SessionState(
        tainted=bool(raw.get("tainted", False)),
        sensitive=bool(raw.get("sensitive", False)),
        approval_requests=int(raw.get("approval_requests", 0)),
        quarantined=frozenset(raw.get("quarantined", [])),
    )
    state = after_exposure(policy, state, case.get("exposed", []))
    for name in case.get("after", []):
        server, tool = _split(name, f"{where}.after")
        if server not in policy.servers or tool not in policy.servers[server].tools:
            raise PolicyError(f"{where}.after: {name!r} is not allowed by the policy")
        state = after_forward(policy, state, ToolCall(server, tool))
    return state


def run_policy_tests(tests_path: Path) -> list[CaseResult]:
    """Run a policy test file. Each case states a session history, a call and
    the verdict the policy must give."""
    with tests_path.open(encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    policy = load_policy(tests_path.parent / document["policy"])
    results: list[CaseResult] = []
    for index, case in enumerate(document.get("cases", [])):
        name = str(case.get("name", f"case {index}"))
        where = f"cases[{index}]"
        server, tool = _split(case["call"]["tool"], f"{where}.call")
        call = ToolCall(server, tool, case["call"].get("arguments") or {})
        decision = decide(
            policy, _state(policy, case, where), call, pinned=bool(case.get("pinned", True))
        )
        expected = Verdict[str(case["expect"]).upper()]
        problems = []
        if decision.verdict is not expected:
            problems.append(f"expected {expected.name}, got {decision.verdict.name}")
        missing = [r for r in case.get("reasons", []) if r not in decision.reasons]
        if missing:
            problems.append(f"missing reasons {missing}")
        detail = "; ".join(problems)
        if detail:
            detail += f" (reasons: {list(decision.reasons)})"
        results.append(CaseResult(name, not problems, detail))
    return results
