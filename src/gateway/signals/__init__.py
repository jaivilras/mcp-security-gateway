"""Detection heuristics for prompt injection in tool metadata and results.

These produce signals for humans and for the audit log. They are never an
input to the decision function: see docs/decisions.md D9.
"""

from gateway.signals.heuristics import Signal, has_high_severity, scan

__all__ = ["Signal", "has_high_severity", "scan"]
