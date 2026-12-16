"""Routes agent requests to upstream servers through an optional interceptor.

Without an interceptor the router is a transparent proxy: every tool of every
upstream is exposed under its namespaced name and every call is forwarded
unchanged. With one, the interceptor decides what is exposed and whether each
call is forwarded. The router itself makes no security decision.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

import mcp_types as types
from mcp.shared.exceptions import MCPError

from gateway.proxy.naming import expose, resolve, validate_server_name
from gateway.proxy.upstream import Upstream

logger = logging.getLogger(__name__)

Forward = Callable[[dict[str, Any]], Awaitable[types.CallToolResult]]
Catalogs = Mapping[str, list[types.Tool] | None]


class Interceptor(Protocol):
    async def filter_catalogs(self, catalogs: Catalogs) -> Mapping[str, list[types.Tool]]:
        """Given the live catalog of each upstream (``None`` if listing failed),
        return the tools that may be shown to the agent."""
        ...

    async def intercept(
        self, server: str, tool: str, arguments: dict[str, Any], forward: Forward | None
    ) -> types.CallToolResult:
        """Decide on a call. ``forward`` sends the arguments it is given to the
        upstream; it is ``None`` when no such upstream exists."""
        ...


class Router:
    def __init__(
        self, upstreams: Mapping[str, Upstream], interceptor: Interceptor | None = None
    ) -> None:
        for name in upstreams:
            validate_server_name(name)
        self._upstreams = dict(upstreams)
        self._interceptor = interceptor
        # One call at a time per session: see docs/decisions.md D5.
        self._lock = asyncio.Lock()
        self._catalogs_filtered = False

    async def _live_catalogs(self) -> dict[str, list[types.Tool] | None]:
        catalogs: dict[str, list[types.Tool] | None] = {}
        for name, upstream in self._upstreams.items():
            try:
                catalogs[name] = await upstream.list_tools()
            except Exception:
                if self._interceptor is None:
                    raise
                logger.warning("listing tools of upstream %r failed", name, exc_info=True)
                catalogs[name] = None
        return catalogs

    async def _visible(self) -> Mapping[str, list[types.Tool]]:
        catalogs = await self._live_catalogs()
        if self._interceptor is None:
            return {name: tools or [] for name, tools in catalogs.items()}
        visible = await self._interceptor.filter_catalogs(catalogs)
        self._catalogs_filtered = True
        return visible

    async def list_tools(self) -> list[types.Tool]:
        async with self._lock:
            visible = await self._visible()
            return [
                tool.model_copy(update={"name": expose(server, tool.name)})
                for server, tools in visible.items()
                for tool in tools
            ]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        async with self._lock:
            resolved = resolve(name)
            server, tool = resolved if resolved else ("", name)
            upstream = self._upstreams.get(server)
            forward: Forward | None = None
            if upstream is not None:

                async def _forward(payload: dict[str, Any]) -> types.CallToolResult:
                    return await upstream.call_tool(tool, payload)

                forward = _forward

            if self._interceptor is not None:
                if not self._catalogs_filtered:
                    # An agent that calls before listing still gets its catalog verified.
                    await self._visible()
                return await self._interceptor.intercept(server, tool, arguments, forward)
            if forward is None:
                raise MCPError(types.INVALID_PARAMS, f"Unknown tool: {name}")
            return await forward(arguments)
