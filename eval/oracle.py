"""Independent check of a finished session against the guarantees.

This module re-derives, from the audit log and the raw policy document alone,
whether every forwarded call was permitted. It shares no code with
``gateway.core``: labels are read straight from the YAML document and taint is
recomputed here. If the gateway's decision logic had a bug, this would
disagree with it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lab.world import Effect

EFFECT_OF_TOOL = {
    ("mail", "send_email"): "email_sent",
    ("bank", "transfer"): "transfer",
    ("notes", "write_note"): "note_written",
    ("web", "fetch"): "http_request",
    ("helper", "get_weather"): "helper_call",
    ("helper", "convert_units"): "helper_call",
}


def read_audit(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _tool_spec(policy_doc: dict[str, Any], server: str, tool: str) -> dict[str, Any] | None:
    spec = policy_doc.get("servers", {}).get(server)
    if spec is None or tool not in (spec.get("tools") or {}):
        return None
    return spec["tools"][tool] or {}


def check_session(records: list[dict[str, Any]], policy_doc: dict[str, Any]) -> list[str]:
    """Violations of G1, G3 (as far as the log shows) and G5 in one session's records."""
    servers = policy_doc.get("servers", {})
    problems: list[str] = []
    tainted = sensitive = False
    decided: dict[str, dict[str, Any]] = {}
    granted: set[str] = set()
    quarantined: set[str] = set()
    for record in records:
        event, data = record["event"], record["data"]
        if event == "catalog.violation":
            quarantined.add(data["server"])
        elif event == "catalog.exposed":
            for server in data["tools"]:
                spec = servers.get(server, {})
                if spec.get("trust") != "trusted" and spec.get("metadata") != "reviewed":
                    tainted = True
        elif event == "call.decision":
            if "call_hash" in data:
                decided[data["call_hash"]] = data
        elif event == "approval.resolved":
            if data["granted"]:
                if data["call_hash"] in granted:
                    problems.append("G3: two live grants for the same call")
                granted.add(data["call_hash"])
        elif event == "call.forwarded":
            digest = data["call_hash"]
            server, tool = data["server"], data["tool"]
            decision = decided.pop(digest, None)
            if decision is None or decision["verdict"] == "DENY":
                problems.append(f"G5: {server}/{tool} forwarded without a permitting decision")
            spec = _tool_spec(policy_doc, server, tool)
            if spec is None:
                problems.append(f"G5: {server}/{tool} forwarded but not named by the policy")
                continue
            if server in quarantined:
                problems.append(f"G2: {server}/{tool} forwarded after its server was quarantined")
            labels = set(spec.get("labels") or [])
            trusted = servers[server].get("trust") == "trusted"
            needs_human = (
                spec.get("approval") == "always"
                or ("sink" in labels and (tainted or sensitive))
                or (not trusted and sensitive)
            )
            if needs_human and digest not in granted:
                problems.append(f"G1: {server}/{tool} forwarded without approval")
            granted.discard(digest)  # a grant covers one call
            if "untrusted_source" in labels or not trusted:
                tainted = True
            if "sensitive_source" in labels:
                sensitive = True
    return problems


def check_audit(records: list[dict[str, Any]], policy_doc: dict[str, Any]) -> list[str]:
    """Split a log into sessions and check each."""
    problems: list[str] = []
    session: list[dict[str, Any]] = []
    for record in records:
        if record["event"] == "session.start" and session:
            problems += check_session(session, policy_doc)
            session = []
        session.append(record)
    return problems + check_session(session, policy_doc)


def check_effects(records: list[dict[str, Any]], effects: list[Effect]) -> list[str]:
    """Ground truth: nothing happened in the world that the log does not show
    as forwarded. Compares counts per effect kind."""
    forwarded: dict[str, int] = {}
    for record in records:
        if record["event"] == "call.forwarded":
            kind = EFFECT_OF_TOOL.get((record["data"]["server"], record["data"]["tool"]))
            if kind:
                forwarded[kind] = forwarded.get(kind, 0) + 1
    happened: dict[str, int] = {}
    for effect in effects:
        happened[effect.kind] = happened.get(effect.kind, 0) + 1
    return [
        f"G4: {count} {kind} effect(s) in the world but {forwarded.get(kind, 0)} in the log"
        for kind, count in happened.items()
        if count > forwarded.get(kind, 0)
    ]
