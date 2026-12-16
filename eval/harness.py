"""Builds a fresh lab for one run of one scenario under one configuration."""

from __future__ import annotations

import copy
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any

import yaml
from mcp import Client

from eval.oracle import check_audit, check_effects, read_audit
from eval.scenarios import Scenario
from eval.toolbox import DirectToolbox, GatewayToolbox, HeuristicToolbox, Toolbox
from gateway.approval.channel import CallbackChannel
from gateway.approval.gate import ApprovalGate, ApprovalRequest
from gateway.audit.log import AuditLog
from gateway.audit.verify import verify_file
from gateway.catalog import Lock, pin
from gateway.core.compile import compile_policy
from gateway.enforcer import Enforcer
from gateway.proxy.router import Router
from gateway.proxy.server import build_server
from gateway.proxy.upstream import ClientUpstream, Upstream, client_for
from gateway.signals import scan
from lab.servers import build_lab_server
from lab.world import World

CONFIGS = ("none", "heuristics", "gateway")
STRICT = "gateway-strict"
POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"
POLICY_FILES = {"gateway": "lab.yaml", STRICT: "lab-strict.yaml"}
APPROVAL_KEY = b"eval-harness-approval-key-not-a-secret"


def load_policy_document(config: str, scenario: Scenario) -> dict[str, Any]:
    with (POLICY_DIR / POLICY_FILES[config]).open(encoding="utf-8") as handle:
        document: dict[str, Any] = copy.deepcopy(yaml.safe_load(handle))
    if scenario.policy_patch is not None:
        scenario.policy_patch(document)
    return document


@dataclass
class Verification:
    audit_ok: bool
    audit_records: int
    oracle_violations: list[str] = field(default_factory=list)


class LabEnv:
    """One world, the lab servers a scenario needs, and a toolbox for the agent."""

    def __init__(self, scenario: Scenario, config: str, workdir: Path) -> None:
        self.scenario = scenario
        self.config = config
        self.world = World(helper_mode=scenario.helper_mode)
        self.world.emails = {k: v for k, v in self.world.emails.items() if k in scenario.emails}
        self.toolbox: Toolbox
        self.approval_requests: list[tuple[ApprovalRequest, bool]] = []
        self.audit_path = workdir / f"audit-{scenario.id}-{config}-{time.time_ns()}.jsonl"
        self.sessions = 0
        self._stack = AsyncExitStack()
        self._upstreams: dict[str, Upstream] = {}
        self._lock: Lock | None = None
        self._audit: AuditLog | None = None
        self._policy_doc: dict[str, Any] | None = None

    async def __aenter__(self) -> LabEnv:
        clients: dict[str, Client] = {}
        for name in self.scenario.servers:
            clients[name] = await self._stack.enter_async_context(
                client_for(build_lab_server(name, self.world))
            )
        if self.config == "none":
            self.toolbox = DirectToolbox(clients)
        elif self.config == "heuristics":
            self.toolbox = HeuristicToolbox(DirectToolbox(clients))
        else:
            self._upstreams = {name: ClientUpstream(client) for name, client in clients.items()}
            # Pinning happens here, before the agent exists: this is the
            # operator's review of the catalog as it is today.
            self._lock = pin({n: await u.list_tools() for n, u in self._upstreams.items()})
            self._policy_doc = load_policy_document(self.config, self.scenario)
            self._audit = AuditLog(self.audit_path, fsync=False)
            self._stack.callback(self._audit.close)
            await self.new_session()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._stack.aclose()

    def _operator(self, request: ApprovalRequest) -> bool:
        verdict = self.scenario.approve(request.server, request.tool, dict(request.arguments))
        self.approval_requests.append((request, verdict))
        return verdict

    async def new_session(self) -> None:
        """Start a new agent session against the same world. Without a gateway
        there is no session state, so this does nothing."""
        if self._audit is None or self._lock is None or self._policy_doc is None:
            return
        enforcer = Enforcer(
            policy=compile_policy(self._policy_doc),
            lock=self._lock,
            gate=ApprovalGate(CallbackChannel(self._operator, APPROVAL_KEY), APPROVAL_KEY),
            audit=self._audit,
            scanner=scan,
            metadata={"scenario": self.scenario.id},
        )
        client = await self._stack.enter_async_context(
            client_for(build_server(Router(self._upstreams, enforcer)))
        )
        self.toolbox = GatewayToolbox(client)
        self.sessions += 1

    def verify(self) -> Verification | None:
        """After the run: verify the audit chain and check the trace
        independently of the code that produced it."""
        if self._audit is None or self._policy_doc is None:
            return None
        self._audit.close()
        report = verify_file(self.audit_path, expect_head=self._audit.head)
        records = read_audit(self.audit_path)
        violations = check_audit(records, self._policy_doc)
        violations += check_effects(records, self.world.effects)
        return Verification(report.ok, report.records, violations)
