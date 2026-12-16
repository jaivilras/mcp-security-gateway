"""Command line interface: ``mcp-gateway``."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from gateway.app import run_gateway
from gateway.config import ConfigError, load_config
from gateway.core.compile import PolicyError
from gateway.policyfile import load_policy, run_policy_tests


def _cmd_run(args: argparse.Namespace) -> int:
    asyncio.run(run_gateway(load_config(args.config)))
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    tools = sum(len(server.tools) for server in policy.servers.values())
    print(f"ok: {len(policy.servers)} servers, {tools} tools allowed, everything else denied")
    return 0


def _cmd_policy_test(args: argparse.Namespace) -> int:
    results = run_policy_tests(args.tests)
    for result in results:
        print(f"{'PASS' if result.passed else 'FAIL'}  {result.name}")
        if result.detail:
            print(f"      {result.detail}")
    failed = sum(not r.passed for r in results)
    print(f"{len(results) - failed} passed, {failed} failed")
    return 1 if failed or not results else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-gateway", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="serve an agent on stdio")
    run.add_argument("--config", type=Path, required=True)
    run.set_defaults(func=_cmd_run)

    policy = sub.add_parser("policy", help="validate and test policies")
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    check = policy_sub.add_parser("check", help="validate a policy file")
    check.add_argument("policy", type=Path)
    check.set_defaults(func=_cmd_policy_check)
    test = policy_sub.add_parser("test", help="run a policy test file")
    test.add_argument("tests", type=Path)
    test.set_defaults(func=_cmd_policy_test)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # stdout carries the MCP protocol in `run`; diagnostics go to stderr only.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, format="%(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigError, PolicyError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
