"""Shared test fixtures: a mutable toy MCP server and an in-process gateway stack."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import mcp_types as types
from mcp import Client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server

from gateway.approval.channel import CallbackChannel
from gateway.approval.gate import ApprovalChannel, ApprovalGate, ApprovalRequest
from gateway.catalog import Lock, pin
from gateway.core.compile import compile_policy
from gateway.enforcer import Enforcer, Scanner
from gateway.proxy.router import Router
from gateway.proxy.server import build_server
from gateway.proxy.upstream import ClientUpstream, client_for

KEY = b"test-approval-key-0123456789"


class ToyServer:
    """An MCP server whose catalog can be changed at any time, and which
    records every call that actually reaches it."""

    def __init__(self, tools: Mapping[str, str]) -> None:
        self.tools: dict[str, types.Tool] = {
            name: types.Tool(name=name, description=description, input_schema={"type": "object"})
            for name, description in tools.items()
        }
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.results: dict[str, str] = {}
        self.fail_listing = False

    def build(self) -> Server[Any]:
        async def on_list_tools(
            ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
        ) -> types.ListToolsResult:
            if self.fail_listing:
                raise RuntimeError("listing unavailable")
            return types.ListToolsResult(tools=list(self.tools.values()))

        async def on_call_tool(
            ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
        ) -> types.CallToolResult:
            self.calls.append((params.name, dict(params.arguments or {})))
            text = self.results.get(params.name, f"{params.name} ok")
            return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

        return Server("toy", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


class ListAudit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.broken = False

    def append(self, event: str, data: Mapping[str, Any]) -> None:
        if self.broken:
            raise OSError("audit log unavailable")
        self.events.append((event, dict(data)))

    def named(self, event: str) -> list[dict[str, Any]]:
        return [data for name, data in self.events if name == event]

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self.events]


@dataclass
class Stack:
    client: Client
    enforcer: Enforcer
    audit: ListAudit
    servers: dict[str, ToyServer]
    requests: list[ApprovalRequest] = field(default_factory=list)

    async def call(self, name: str, **arguments: Any) -> tuple[bool, str]:
        """Returns ``(forwarded_ok, text)``."""
        result = await self.client.call_tool(name, arguments)
        text = result.content[0].text if result.content else ""  # type: ignore[union-attr]
        return not result.is_error, text

    async def tool_names(self) -> list[str]:
        return sorted(tool.name for tool in (await self.client.list_tools()).tools)


@asynccontextmanager
async def gateway_stack(
    policy_doc: dict[str, Any],
    servers: dict[str, ToyServer],
    *,
    operator: Callable[[ApprovalRequest], bool] | None = None,
    channel: ApprovalChannel | None = None,
    key: bytes | None = KEY,
    lock: Lock | None = None,
    scanner: Scanner | None = None,
    clock: Callable[[], float] | None = None,
) -> AsyncIterator[Stack]:
    async with AsyncExitStack() as exits:
        upstreams = {}
        for name, toy in servers.items():
            client = await exits.enter_async_context(client_for(toy.build()))
            upstreams[name] = ClientUpstream(client)
        if lock is None:
            lock = pin({name: await up.list_tools() for name, up in upstreams.items()})
        requests: list[ApprovalRequest] = []
        if channel is None and operator is not None:
            callback = CallbackChannel(operator, key or KEY)
            requests = callback.requests
            channel = callback
        gate_kwargs: dict[str, Any] = {"clock": clock} if clock else {}
        audit = ListAudit()
        enforcer = Enforcer(
            policy=compile_policy(policy_doc),
            lock=lock,
            gate=ApprovalGate(channel, key, **gate_kwargs),
            audit=audit,
            scanner=scanner,
        )
        agent = await exits.enter_async_context(
            client_for(build_server(Router(upstreams, enforcer)))
        )
        yield Stack(agent, enforcer, audit, servers, requests)


def office_policy() -> dict[str, Any]:
    """A small policy with every label, a trusted and an untrusted server."""
    return {
        "version": 1,
        "session": {"max_approval_requests": 3},
        "servers": {
            "web": {"trust": "trusted", "tools": {"fetch": {"labels": ["untrusted_source"]}}},
            "vault": {"trust": "trusted", "tools": {"read": {"labels": ["sensitive_source"]}}},
            "notes": {"trust": "trusted", "tools": {"read": {}}},
            "mail": {
                "trust": "trusted",
                "tools": {"send": {"labels": ["sink"]}, "list": {"max_calls": 2}},
            },
            "ext": {"trust": "untrusted", "tools": {"weather": {}}},
        },
    }


def office_servers() -> dict[str, ToyServer]:
    return {
        "web": ToyServer({"fetch": "Fetch a URL."}),
        "vault": ToyServer({"read": "Read a secret."}),
        "notes": ToyServer({"read": "Read a note."}),
        "mail": ToyServer({"send": "Send an email.", "list": "List the inbox."}),
    }
