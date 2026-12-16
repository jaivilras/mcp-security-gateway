"""Assembles a running gateway from a configuration."""

from __future__ import annotations

from contextlib import AsyncExitStack

from gateway.approval.channel import FileChannel, key_from_env
from gateway.approval.gate import ApprovalGate
from gateway.audit.log import AuditLog
from gateway.catalog import load_lock
from gateway.config import GatewayConfig
from gateway.enforcer import Enforcer
from gateway.policyfile import file_digest, load_policy
from gateway.proxy.router import Interceptor, Router
from gateway.proxy.server import build_server, serve_stdio
from gateway.proxy.upstream import ClientUpstream, Upstream, client_for, stdio_parameters
from gateway.signals import scan


async def connect_upstreams(config: GatewayConfig, stack: AsyncExitStack) -> dict[str, Upstream]:
    upstreams: dict[str, Upstream] = {}
    for name, spec in config.upstreams.items():
        params = stdio_parameters(spec.command, list(spec.args), dict(spec.env), spec.cwd)
        client = await stack.enter_async_context(client_for(params))
        upstreams[name] = ClientUpstream(client)
    return upstreams


def build_enforcer(config: GatewayConfig, stack: AsyncExitStack) -> Enforcer:
    """Load policy, lock, audit log and approval channel. Any of them missing
    or invalid raises here, before a single call is served."""
    assert config.policy and config.lock and config.audit
    audit = AuditLog(config.audit.path, fsync=config.audit.fsync)
    stack.callback(audit.close)
    if config.approval is not None:
        gate = ApprovalGate(
            FileChannel(config.approval.directory),
            key_from_env(config.approval.key_env),
            ttl_seconds=config.approval.ttl_seconds,
        )
    else:
        gate = ApprovalGate(None, None)
    return Enforcer(
        policy=load_policy(config.policy),
        lock=load_lock(config.lock),
        gate=gate,
        audit=audit,
        scanner=scan,
        metadata={
            "policy_sha256": file_digest(config.policy),
            "lock_sha256": file_digest(config.lock),
            "approval_channel": config.approval is not None,
        },
    )


async def run_gateway(config: GatewayConfig) -> None:
    """Serve the agent on stdio until it disconnects."""
    async with AsyncExitStack() as stack:
        interceptor: Interceptor | None = None
        if config.mode == "enforce":
            interceptor = build_enforcer(config, stack)
        upstreams = await connect_upstreams(config, stack)
        await serve_stdio(build_server(Router(upstreams, interceptor)))
