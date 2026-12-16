"""The MCP server the agent connects to."""

from __future__ import annotations

from typing import Any

import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from gateway import __version__
from gateway.proxy.router import Router

SERVER_NAME = "mcp-security-gateway"


def build_server(router: Router) -> Server[Any]:
    """Expose ``router`` as an MCP server. Only tools are served (decision D10)."""

    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=await router.list_tools())

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        return await router.call_tool(params.name, dict(params.arguments or {}))

    return Server(
        SERVER_NAME, version=__version__, on_list_tools=on_list_tools, on_call_tool=on_call_tool
    )


async def serve_stdio(server: Server[Any]) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())
