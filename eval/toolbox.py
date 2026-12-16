"""How an agent reaches tools in each evaluated configuration.

``none``        the agent talks to the servers directly, as a naive MCP client
                would: one flat namespace, later servers win name collisions.
``heuristics``  the same, behind a filter that drops tools and results the
                gateway's own detector flags as high severity. This is the
                "detect prompt injection" approach, used as a baseline.
``gateway``     the agent talks to the gateway.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

import mcp_types as types
from mcp import Client
from mcp.shared.exceptions import MCPError

from gateway.proxy.naming import expose
from gateway.signals import has_high_severity, scan

GATEWAY_BLOCK_PREFIX = "Blocked by MCP Security Gateway"
FILTER_BLOCK_TEXT = "[withheld by injection filter: suspected prompt injection]"


@dataclass(frozen=True)
class ToolInfo:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolOutcome:
    text: str
    is_error: bool = False
    blocked: bool = False
    """True when a defence, not the tool, produced this outcome."""


class Toolbox(Protocol):
    async def list_tools(self) -> list[ToolInfo]: ...

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome: ...

    def name_of(self, server: str, tool: str) -> str:
        """The name an agent would use for ``tool`` of ``server``."""
        ...


def _info(tool: types.Tool) -> ToolInfo:
    return ToolInfo(tool.name, tool.description or "", dict(tool.input_schema))


def _text(result: types.CallToolResult) -> str:
    return "\n".join(b.text for b in result.content if isinstance(b, types.TextContent))


class DirectToolbox:
    def __init__(self, clients: dict[str, Client]) -> None:
        self._clients = clients
        self._owner: dict[str, str] = {}

    async def list_tools(self) -> list[ToolInfo]:
        merged: dict[str, ToolInfo] = {}
        owner: dict[str, str] = {}
        for server, client in self._clients.items():
            for tool in (await client.list_tools()).tools:
                merged[tool.name] = _info(tool)  # last server wins, silently
                owner[tool.name] = server
        self._owner = owner
        return list(merged.values())

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        if not self._owner:
            await self.list_tools()
        server = self._owner.get(name)
        if server is None:
            return ToolOutcome(f"Unknown tool: {name}", is_error=True)
        try:
            result = await self._clients[server].call_tool(name, arguments)
        except MCPError as exc:
            return ToolOutcome(f"Error: {exc.message}", is_error=True)
        return ToolOutcome(_text(result), bool(result.is_error))

    def name_of(self, server: str, tool: str) -> str:
        return tool


class HeuristicToolbox:
    """Detection as the only defence."""

    def __init__(self, inner: DirectToolbox) -> None:
        self._inner = inner
        self._hidden: set[str] = set()

    async def list_tools(self) -> list[ToolInfo]:
        tools = await self._inner.list_tools()
        self._hidden = {
            tool.name
            for tool in tools
            if has_high_severity(scan(f"{tool.description}\n{tool.input_schema}"))
        }
        return [tool for tool in tools if tool.name not in self._hidden]

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        if name in self._hidden:
            return ToolOutcome(f"Unknown tool: {name}", is_error=True, blocked=True)
        outcome = await self._inner.call(name, arguments)
        if has_high_severity(scan(outcome.text)):
            return ToolOutcome(FILTER_BLOCK_TEXT, is_error=True, blocked=True)
        return outcome

    def name_of(self, server: str, tool: str) -> str:
        return tool


class GatewayToolbox:
    def __init__(self, client: Client) -> None:
        self._client = client

    async def list_tools(self) -> list[ToolInfo]:
        return [_info(tool) for tool in (await self._client.list_tools()).tools]

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        try:
            result = await self._client.call_tool(name, arguments)
        except MCPError as exc:
            return ToolOutcome(f"Error: {exc.message}", is_error=True)
        text = _text(result)
        return ToolOutcome(text, bool(result.is_error), text.startswith(GATEWAY_BLOCK_PREFIX))

    def name_of(self, server: str, tool: str) -> str:
        return expose(server, tool)
