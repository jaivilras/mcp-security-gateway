"""Pinned tool catalog (guarantee G2).

A lock file records, per server, the SHA-256 of each tool definition a human
reviewed. At run time the live catalog must match it exactly.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import mcp_types as types

from gateway.core.canonical import digest

LOCK_VERSION = 1

# The fields that are hashed are the only fields the agent is shown. Anything
# else a server attaches to a tool (icons, _meta, execution hints) is dropped,
# so there is no unhashed place to hide instructions in.
HASHED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


class LockError(ValueError):
    pass


def definition(tool: types.Tool) -> dict[str, Any]:
    dumped = tool.model_dump(by_alias=True, exclude_none=True)
    return {key: dumped[key] for key in HASHED_FIELDS if key in dumped}


def definition_hash(tool: types.Tool) -> str:
    return digest(definition(tool))


def sanitise(tool: types.Tool) -> types.Tool:
    """The tool reduced to exactly the fields covered by its hash."""
    return types.Tool.model_validate(definition(tool))


@dataclass(frozen=True)
class CatalogDiff:
    changed: tuple[str, ...] = ()
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    duplicated: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.changed or self.added or self.removed or self.duplicated)

    def as_dict(self) -> dict[str, list[str]]:
        return {
            "changed": list(self.changed),
            "added": list(self.added),
            "removed": list(self.removed),
            "duplicated": list(self.duplicated),
        }


@dataclass(frozen=True)
class Lock:
    servers: Mapping[str, Mapping[str, str]]
    """server name -> tool name -> definition hash"""

    def compare(self, server: str, live: Iterable[types.Tool]) -> CatalogDiff:
        """Difference between the pin of ``server`` and its live catalog."""
        pinned = self.servers.get(server, {})
        seen: dict[str, str] = {}
        duplicated: set[str] = set()
        for tool in live:
            if tool.name in seen:
                duplicated.add(tool.name)
            seen[tool.name] = definition_hash(tool)
        return CatalogDiff(
            changed=tuple(sorted(n for n in seen if n in pinned and seen[n] != pinned[n])),
            added=tuple(sorted(n for n in seen if n not in pinned)),
            removed=tuple(sorted(n for n in pinned if n not in seen)),
            duplicated=tuple(sorted(duplicated)),
        )

    def to_document(self) -> dict[str, Any]:
        return {
            "version": LOCK_VERSION,
            "servers": {
                server: {"tools": {tool: {"sha256": h} for tool, h in sorted(tools.items())}}
                for server, tools in sorted(self.servers.items())
            },
        }


def pin(catalogs: Mapping[str, Iterable[types.Tool]]) -> Lock:
    """Create a lock from live catalogs. Reviewing them is the operator's job."""
    servers: dict[str, dict[str, str]] = {}
    for server, tools in catalogs.items():
        hashes: dict[str, str] = {}
        for tool in tools:
            if tool.name in hashes:
                raise LockError(f"server {server!r} declares tool {tool.name!r} twice")
            hashes[tool.name] = definition_hash(tool)
        servers[server] = hashes
    return Lock(servers)


def parse_lock(document: Any) -> Lock:
    try:
        if document["version"] != LOCK_VERSION:
            raise LockError(f"unsupported lock version {document['version']!r}")
        servers = {
            str(server): {str(tool): str(entry["sha256"]) for tool, entry in spec["tools"].items()}
            for server, spec in document["servers"].items()
        }
    except (KeyError, TypeError, AttributeError) as exc:
        raise LockError(f"malformed lock file: {exc!r}") from exc
    for tools in servers.values():
        for value in tools.values():
            if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise LockError("malformed lock file: not a SHA-256 hex digest")
    return Lock(servers)


def load_lock(path: Path) -> Lock:
    with path.open(encoding="utf-8") as handle:
        return parse_lock(json.load(handle))


def save_lock(lock: Lock, path: Path) -> None:
    path.write_text(json.dumps(lock.to_document(), indent=2) + "\n", encoding="utf-8")
