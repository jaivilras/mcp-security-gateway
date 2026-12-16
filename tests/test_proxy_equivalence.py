"""Phase 1: the proxy without an interceptor is observationally equivalent to
a direct connection, modulo the documented ``server__`` name prefix."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import mcp_types as types
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from mcp import Client, StdioServerParameters
from mcp.shared.exceptions import MCPError

from gateway.proxy.naming import NamingError, expose, resolve, validate_server_name
from gateway.proxy.router import Router
from gateway.proxy.server import build_server
from gateway.proxy.upstream import ClientUpstream, client_for
from lab.reference import build_reference_server

PREFIX = "ref__"

Call = tuple[str, dict[str, Any]]

FIXED_CALLS: list[Call] = [
    ("echo", {"text": "hello"}),
    ("echo", {"text": "ñandú ✓ 日本語 \u202e rtl"}),
    ("echo", {"text": ""}),
    ("add", {"a": 2, "b": 40}),
    ("add", {"a": -(2**40), "b": 1}),
    ("fail_soft", {}),
    ("fail_hard", {}),
    ("repeat", {"text": "ab", "times": 5000}),
    ("add", {"a": "not a number", "b": 1}),
    ("no_such_tool", {}),
    ("has_env", {"name": "PATH"}),
    ("echo", {}),
]


def _normalise_result(result: types.CallToolResult) -> dict[str, Any]:
    dumped = result.model_dump(by_alias=True, exclude_none=True)
    dumped.pop("_meta", None)  # carries the identity of whichever server answered
    return dumped


async def _observe(client: Client, name: str, arguments: dict[str, Any]) -> Any:
    try:
        return ("result", _normalise_result(await client.call_tool(name, arguments)))
    except MCPError as exc:
        return ("error", exc.code, exc.message, exc.data)


def _normalise_tools(tools: list[types.Tool], prefix: str) -> list[dict[str, Any]]:
    out = []
    for tool in tools:
        dumped = tool.model_dump(by_alias=True, exclude_none=True)
        assert dumped["name"].startswith(prefix)
        dumped["name"] = dumped["name"][len(prefix) :]
        out.append(dumped)
    return out


async def _run_both(calls: list[Call]) -> tuple[list[Any], list[Any]]:
    async with (
        client_for(build_reference_server()) as direct,
        client_for(build_reference_server()) as upstream_client,
    ):
        router = Router({"ref": ClientUpstream(upstream_client)})
        async with client_for(build_server(router)) as proxied:
            direct_seen = [await _observe(direct, name, args) for name, args in calls]
            proxied_seen = [await _observe(proxied, PREFIX + name, args) for name, args in calls]
            return direct_seen, proxied_seen


async def test_tool_listing_is_identical_modulo_prefix() -> None:
    async with (
        client_for(build_reference_server()) as direct,
        client_for(build_reference_server()) as upstream_client,
    ):
        router = Router({"ref": ClientUpstream(upstream_client)})
        async with client_for(build_server(router)) as proxied:
            direct_tools = _normalise_tools((await direct.list_tools()).tools, "")
            proxied_tools = _normalise_tools((await proxied.list_tools()).tools, PREFIX)
    assert proxied_tools == direct_tools
    assert len(direct_tools) == 6


async def test_fixed_calls_are_equivalent() -> None:
    direct_seen, proxied_seen = await _run_both(FIXED_CALLS)
    assert proxied_seen == direct_seen
    kinds = {seen[0] for seen in direct_seen}
    assert kinds == {"result", "error"}, "the fixture must cover both outcomes"


_json_scalars = st.one_of(
    st.none(), st.booleans(), st.integers(-(2**53), 2**53), st.text(max_size=40)
)
_arguments = st.dictionaries(
    st.sampled_from(["text", "a", "b", "times", "extra"]),
    st.one_of(_json_scalars, st.lists(_json_scalars, max_size=3)),
    max_size=4,
)
_calls = st.lists(
    st.tuples(
        st.sampled_from(["echo", "add", "fail_soft", "fail_hard", "repeat", "missing"]),
        _arguments,
    ),
    min_size=1,
    max_size=6,
)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(calls=_calls)
async def test_random_call_sequences_are_equivalent(calls: list[Call]) -> None:
    direct_seen, proxied_seen = await _run_both(calls)
    assert proxied_seen == direct_seen


async def test_unprefixed_or_unknown_server_is_rejected() -> None:
    async with client_for(build_reference_server()) as upstream_client:
        router = Router({"ref": ClientUpstream(upstream_client)})
        async with client_for(build_server(router)) as proxied:
            for name in ("echo", "other__echo", "__echo", "ref__"):
                with pytest.raises(MCPError) as excinfo:
                    await proxied.call_tool(name, {"text": "x"})
                assert excinfo.value.code == types.INVALID_PARAMS


@given(
    server=st.from_regex(r"[a-z][a-z0-9-]{0,31}", fullmatch=True),
    tool=st.text(min_size=1, max_size=40),
)
def test_namespacing_round_trips(server: str, tool: str) -> None:
    assert resolve(expose(server, tool)) == (server, tool)


@pytest.mark.parametrize("bad", ["", "a_b", "A", "1a", "a__b", "a.b", "x" * 33])
def test_server_names_that_would_be_ambiguous_are_refused(bad: str) -> None:
    with pytest.raises(NamingError):
        validate_server_name(bad)


@pytest.mark.stdio
async def test_equivalence_over_real_stdio(tmp_path: Path) -> None:
    """Agent -> gateway subprocess -> reference server subprocess."""
    config = tmp_path / "gateway.yaml"
    config.write_text(
        "mode: passthrough\n"
        "upstreams:\n"
        "  ref:\n"
        "    command: '{python}'\n"
        "    args: ['-m', 'lab.reference']\n",
        encoding="utf-8",
    )
    direct_params = StdioServerParameters(command=sys.executable, args=["-m", "lab.reference"])
    proxied_params = StdioServerParameters(
        command=sys.executable, args=["-m", "gateway.cli", "run", "--config", str(config)]
    )
    async with client_for(direct_params) as direct, client_for(proxied_params) as proxied:
        assert _normalise_tools((await proxied.list_tools()).tools, PREFIX) == _normalise_tools(
            (await direct.list_tools()).tools, ""
        )
        for name, args in FIXED_CALLS:
            assert await _observe(proxied, PREFIX + name, args) == await _observe(
                direct, name, args
            ), name
