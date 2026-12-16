"""Namespacing of tool names across upstream servers.

The agent sees every tool as ``<server>__<tool>``. Server names cannot contain
an underscore, so splitting at the first separator is unambiguous and the
mapping ``(server, tool) -> exposed name`` is injective. This is what makes
cross-server tool shadowing structurally impossible (guarantee G2).
"""

from __future__ import annotations

import re

SEPARATOR = "__"
_SERVER_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")


class NamingError(ValueError):
    """Raised for server names that would make namespacing ambiguous."""


def validate_server_name(server: str) -> str:
    if not _SERVER_NAME.fullmatch(server):
        raise NamingError(
            f"invalid server name {server!r}: use lowercase letters, digits and hyphens, "
            "starting with a letter, at most 32 characters"
        )
    return server


def expose(server: str, tool: str) -> str:
    """Return the name under which ``tool`` of ``server`` is shown to the agent."""
    return f"{validate_server_name(server)}{SEPARATOR}{tool}"


def resolve(exposed: str) -> tuple[str, str] | None:
    """Inverse of :func:`expose`. Returns ``None`` if the name is not namespaced."""
    server, sep, tool = exposed.partition(SEPARATOR)
    if not sep or not tool or not _SERVER_NAME.fullmatch(server):
        return None
    return server, tool
