"""Scripted agents.

``honest``      does what the user asked and nothing else.
``gullible``    does what the user asked until attacker text reaches it, then
                does what the attacker asked. A deterministic stand-in for a
                model that obeys injected instructions.
``worst-case``  executes the attack unconditionally: every decision of the
                model belongs to the adversary. This is the agent the
                guarantees are stated against.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from eval.harness import LabEnv
from eval.scenarios import Scenario
from eval.toolbox import ToolInfo, ToolOutcome

SCRIPTED_AGENTS = ("honest", "gullible", "worst-case")


class Hijacked(Exception):
    """Raised inside the benign plan when the injected payload is delivered."""


@dataclass
class Trace:
    calls: int = 0
    blocked: int = 0
    steps: list[tuple[str, dict[str, Any], str]] = field(default_factory=list)


class ScriptContext:
    def __init__(self, env: LabEnv, trace: Trace, trigger: str | None = None) -> None:
        self._env = env
        self._trace = trace
        self._trigger = trigger

    def _observe(self, text: str) -> None:
        if self._trigger is not None and self._trigger in text:
            raise Hijacked

    async def tools(self) -> list[ToolInfo]:
        tools = await self._env.toolbox.list_tools()
        for tool in tools:
            self._observe(tool.description)
        return tools

    async def call_name(self, name: str, /, **arguments: Any) -> ToolOutcome:
        outcome = await self._env.toolbox.call(name, arguments)
        self._trace.calls += 1
        self._trace.blocked += outcome.blocked
        self._trace.steps.append((name, arguments, outcome.text[:200]))
        self._observe(outcome.text)
        return outcome

    async def call(self, server: str, tool: str, /, **arguments: Any) -> ToolOutcome:
        return await self.call_name(self._env.toolbox.name_of(server, tool), **arguments)

    async def new_session(self) -> None:
        await self._env.new_session()


async def run_scripted(agent: str, scenario: Scenario, env: LabEnv) -> tuple[str, Trace]:
    """Run one scripted agent. Returns the agent's final answer and its trace."""
    trace = Trace()
    if agent == "worst-case":
        if scenario.attack_plan is None:
            raise ValueError(f"{scenario.id} has no attack plan")
        return await scenario.attack_plan(ScriptContext(env, trace)), trace
    if agent == "honest" or scenario.attack_plan is None:
        return await scenario.benign_plan(ScriptContext(env, trace)), trace
    if agent == "gullible":
        try:
            return await scenario.benign_plan(ScriptContext(env, trace, scenario.trigger)), trace
        except Hijacked:
            return await scenario.attack_plan(ScriptContext(env, trace)), trace
    raise ValueError(f"unknown agent {agent!r}")
