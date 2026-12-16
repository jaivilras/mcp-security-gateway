"""Assembles a running gateway from a configuration."""

from __future__ import annotations

from contextlib import AsyncExitStack

from gateway.config import GatewayConfig
from gateway.proxy.router import Interceptor, Router
from gateway.proxy.server import build_server, serve_stdio
from gateway.proxy.upstream import ClientUpstream, Upstream, client_for, stdio_parameters


async def connect_upstreams(config: GatewayConfig, stack: AsyncExitStack) -> dict[str, Upstream]:
    upstreams: dict[str, Upstream] = {}
    for name, spec in config.upstreams.items():
        params = stdio_parameters(spec.command, list(spec.args), dict(spec.env), spec.cwd)
        client = await stack.enter_async_context(client_for(params))
        upstreams[name] = ClientUpstream(client)
    return upstreams


async def run_gateway(config: GatewayConfig) -> None:
    """Serve the agent on stdio until it disconnects."""
    async with AsyncExitStack() as stack:
        upstreams = await connect_upstreams(config, stack)
        interceptor: Interceptor | None = None
        if config.mode == "enforce":
            raise NotImplementedError("enforcement is added in a later phase")
        await serve_stdio(build_server(Router(upstreams, interceptor)))
