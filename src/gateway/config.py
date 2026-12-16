"""Gateway configuration file (YAML)."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from gateway.proxy.naming import validate_server_name

Mode = Literal["passthrough", "enforce"]


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class UpstreamConfig:
    command: str
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    cwd: str | None = None


@dataclass(frozen=True)
class ApprovalConfig:
    directory: Path
    key_env: str = "MCPGW_APPROVAL_KEY"
    ttl_seconds: float = 120.0


@dataclass(frozen=True)
class AuditConfig:
    path: Path
    fsync: bool = True


@dataclass(frozen=True)
class GatewayConfig:
    mode: Mode
    upstreams: dict[str, UpstreamConfig]
    policy: Path | None = None
    lock: Path | None = None
    audit: AuditConfig | None = None
    approval: ApprovalConfig | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _require(mapping: dict[str, Any], key: str, where: str) -> Any:
    if key not in mapping:
        raise ConfigError(f"{where}: missing required key {key!r}")
    return mapping[key]


def parse_config(raw: Any) -> GatewayConfig:
    if not isinstance(raw, dict):
        raise ConfigError("configuration must be a mapping")
    mode = raw.get("mode", "enforce")
    if mode not in ("passthrough", "enforce"):
        raise ConfigError(f"mode must be 'passthrough' or 'enforce', got {mode!r}")

    upstreams: dict[str, UpstreamConfig] = {}
    for name, spec in (_require(raw, "upstreams", "config") or {}).items():
        validate_server_name(name)
        command = str(_require(spec, "command", f"upstreams.{name}"))
        if command == "{python}":
            command = sys.executable
        upstreams[name] = UpstreamConfig(
            command=command,
            args=tuple(str(a) for a in spec.get("args", [])),
            env=tuple((str(k), str(v)) for k, v in (spec.get("env") or {}).items()),
            cwd=spec.get("cwd"),
        )
    if not upstreams:
        raise ConfigError("at least one upstream is required")

    audit = None
    if "audit" in raw:
        audit = AuditConfig(
            path=Path(_require(raw["audit"], "path", "audit")),
            fsync=bool(raw["audit"].get("fsync", True)),
        )
    approval = None
    if "approval" in raw:
        spec = raw["approval"]
        approval = ApprovalConfig(
            directory=Path(_require(spec, "dir", "approval")),
            key_env=str(spec.get("key_env", "MCPGW_APPROVAL_KEY")),
            ttl_seconds=float(spec.get("ttl_seconds", 120.0)),
        )

    config = GatewayConfig(
        mode=mode,
        upstreams=upstreams,
        policy=Path(raw["policy"]) if "policy" in raw else None,
        lock=Path(raw["lock"]) if "lock" in raw else None,
        audit=audit,
        approval=approval,
    )
    if config.mode == "enforce":
        # Fail closed at start-up: enforcement without any of these is not enforcement.
        for attr in ("policy", "lock", "audit"):
            if getattr(config, attr) is None:
                raise ConfigError(f"mode 'enforce' requires {attr!r}")
    return config


def load_config(path: Path) -> GatewayConfig:
    with path.open(encoding="utf-8") as handle:
        return parse_config(yaml.safe_load(handle))
