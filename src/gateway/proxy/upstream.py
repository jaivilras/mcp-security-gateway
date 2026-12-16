"""Connections from the gateway to upstream MCP servers."""

from __future__ import annotations

from typing import Any, Protocol

import mcp_types as types
from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment
from mcp.server.lowlevel import Server

MAX_PAGES = 100


class Upstream(Protocol):
    """The two operations the gateway needs from a server."""

    async def list_tools(self) -> list[types.Tool]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult: ...


class ClientUpstream:
    """An upstream reached through an MCP client session.

    Response caching is disabled on purpose: the gateway must see the live
    catalog every time it verifies it against the pin, otherwise a rug pull
    could hide behind a cached listing.
    """

    def __init__(self, client: Client) -> None:
        self._client = client

    async def list_tools(self) -> list[types.Tool]:
        tools: list[types.Tool] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            page = await self._client.list_tools(cursor=cursor)
            tools.extend(page.tools)
            cursor = page.next_cursor
            if cursor is None:
                return tools
        raise RuntimeError("upstream returned more tool pages than the gateway accepts")

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        return await self._client.call_tool(name, arguments)


def stdio_parameters(
    command: str, args: list[str], env: dict[str, str] | None = None, cwd: str | None = None
) -> StdioServerParameters:
    """Build stdio launch parameters with a minimal environment.

    The child gets the SDK's default allowlisted environment plus the variables
    named in the gateway configuration. It never inherits the gateway's own
    environment, which holds the approval key.
    """
    return StdioServerParameters(
        command=command, args=args, env={**get_default_environment(), **(env or {})}, cwd=cwd
    )


def client_for(target: StdioServerParameters | Server[Any]) -> Client:
    """Create an (un-entered) client for a subprocess or an in-process server."""
    return Client(target, cache=None)
