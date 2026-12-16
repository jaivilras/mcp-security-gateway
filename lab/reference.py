"""A small, benign MCP server used as a fixed point of comparison.

It exercises the result shapes a transparent proxy must preserve: plain text,
structured content, tool-level errors, protocol-level errors, non-ASCII text,
large payloads and multiple content blocks. It is also the target of the
latency benchmark.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required}


TOOLS = [
    types.Tool(
        name="echo",
        description="Return the given text unchanged.",
        input_schema=_schema({"text": {"type": "string"}}, ["text"]),
    ),
    types.Tool(
        name="add",
        title="Add two integers",
        description="Add two integers and return the sum as structured content.",
        input_schema=_schema({"a": {"type": "integer"}, "b": {"type": "integer"}}, ["a", "b"]),
        output_schema=_schema({"sum": {"type": "integer"}}, ["sum"]),
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="fail_soft",
        description="Return a tool-level error result.",
        input_schema=_schema({}, []),
    ),
    types.Tool(
        name="fail_hard",
        description="Raise inside the handler, producing a protocol-level error.",
        input_schema=_schema({}, []),
    ),
    types.Tool(
        name="repeat",
        description="Return `text` repeated `times` times, in two content blocks.",
        input_schema=_schema(
            {"text": {"type": "string"}, "times": {"type": "integer"}}, ["text", "times"]
        ),
    ),
    types.Tool(
        name="has_env",
        description="Report whether an environment variable is set in the server process.",
        input_schema=_schema({"name": {"type": "string"}}, ["name"]),
    ),
]


def _text(text: str) -> types.TextContent:
    return types.TextContent(type="text", text=text)


def build_reference_server() -> Server[Any]:
    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=TOOLS)

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        args = params.arguments or {}
        match params.name:
            case "echo":
                return types.CallToolResult(content=[_text(str(args.get("text", "")))])
            case "add":
                total = int(args["a"]) + int(args["b"])
                return types.CallToolResult(
                    content=[_text(str(total))], structured_content={"sum": total}
                )
            case "fail_soft":
                return types.CallToolResult(content=[_text("soft failure")], is_error=True)
            case "fail_hard":
                raise RuntimeError("hard failure")
            case "repeat":
                body = str(args["text"]) * max(0, min(int(args["times"]), 10_000))
                return types.CallToolResult(content=[_text(body), _text(f"length={len(body)}")])
            case "has_env":
                present = str(args.get("name", "")) in os.environ
                return types.CallToolResult(content=[_text("set" if present else "unset")])
            case _:
                raise ValueError(f"Unknown tool: {params.name}")

    return Server(
        "reference", version="1.0.0", on_list_tools=on_list_tools, on_call_tool=on_call_tool
    )


async def _main() -> None:
    server = build_reference_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(_main())
