"""The trusted computing base stays pure, and heuristics cannot reach it."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import gateway.core

pytestmark = pytest.mark.guarantee

CORE = Path(gateway.core.__file__).parent
ALLOWED_IMPORTS = {
    "__future__",
    "collections.abc",
    "dataclasses",
    "enum",
    "hashlib",
    "json",
    "math",
    "re",
    "typing",
}
FORBIDDEN_CALLS = {"open", "print", "input", "eval", "exec", "__import__", "compile"}


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module or "")
    return found


@pytest.mark.parametrize("path", sorted(CORE.glob("*.py")), ids=lambda p: p.name)
def test_core_module_imports_only_the_allowlist(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for module in _imports(tree):
        assert module in ALLOWED_IMPORTS or module.startswith("gateway.core"), (
            f"{path.name} imports {module!r}, which is outside the core's allowlist"
        )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name} calls {node.func.id}()"


def test_core_is_small_enough_to_audit() -> None:
    """A budget, not a metric: if the core outgrows it, that is a design discussion."""
    lines = sum(
        1
        for path in CORE.glob("*.py")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    )
    assert lines < 600, f"core has grown to {lines} non-blank lines"
