"""Command line interface: ``mcp-gateway``."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from collections.abc import Sequence
from contextlib import AsyncExitStack
from pathlib import Path

from gateway.app import connect_upstreams, run_gateway
from gateway.approval.channel import KEY_ENV, key_from_env, pending_requests, record_decision
from gateway.approval.gate import APPROVE, DENY, ApprovalRequest
from gateway.audit.verify import main as verify_main
from gateway.catalog import definition_hash, pin, save_lock
from gateway.config import ConfigError, load_config
from gateway.core.compile import PolicyError
from gateway.policyfile import load_policy, run_policy_tests
from gateway.signals import scan


def _cmd_run(args: argparse.Namespace) -> int:
    asyncio.run(run_gateway(load_config(args.config)))
    return 0


async def _pin(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    output = args.output or config.lock
    if output is None:
        raise ConfigError("no lock path: set 'lock' in the configuration or pass --output")
    async with AsyncExitStack() as stack:
        upstreams = await connect_upstreams(config, stack)
        catalogs = {name: await upstream.list_tools() for name, upstream in upstreams.items()}
    flagged = 0
    for server, tools in catalogs.items():
        print(f"[{server}]")
        for tool in tools:
            print(f"  {tool.name}  sha256:{definition_hash(tool)[:16]}")
            print(f"    {tool.description or '(no description)'}")
            for signal in scan(tool.model_dump_json(by_alias=True)):
                flagged += 1
                print(f"    ! signal {signal.rule} ({signal.severity}): {signal.excerpt}")
    save_lock(pin(catalogs), output)
    print(f"\npinned {sum(len(t) for t in catalogs.values())} tools to {output}")
    if flagged:
        print(
            f"{flagged} signal(s) raised. Signals are advisory: read every description above "
            "before trusting this lock file."
        )
    return 0


def _cmd_pin(args: argparse.Namespace) -> int:
    return asyncio.run(_pin(args))


def _show(request: ApprovalRequest) -> None:
    remaining = max(0.0, request.expires_at - time.time())
    print(f"request   {request.request_id}  (expires in {remaining:.0f}s)")
    print(f"tool      {request.server}__{request.tool}")
    print(f"arguments {json.dumps(dict(request.arguments), indent=2, ensure_ascii=True)}")
    print(f"why       {', '.join(request.reasons)}")
    print(f"call hash {request.call_hash}")


def _cmd_approvals(args: argparse.Namespace) -> int:
    key = key_from_env(args.key_env)
    if args.action != "list" and key is None:
        print(f"environment variable {args.key_env} is not set", file=sys.stderr)
        return 2
    if args.action == "watch":
        assert key is not None
        print(f"watching {args.dir} for approval requests (Ctrl+C to stop)")
        seen: set[str] = set()
        while True:
            for request in pending_requests(args.dir):
                if request.request_id in seen:
                    continue
                seen.add(request.request_id)
                print()
                _show(request)
                answer = input("approve this exact call? [y/N] ").strip().lower()
                record_decision(args.dir, request, APPROVE if answer == "y" else DENY, key)
            time.sleep(0.2)
    waiting = pending_requests(args.dir)
    if args.action == "list":
        for request in waiting:
            _show(request)
            print()
        print(f"{len(waiting)} pending")
        return 0
    assert key is not None
    matches = [r for r in waiting if r.request_id.startswith(args.request_id)]
    if len(matches) != 1:
        print(f"{len(matches)} pending requests match {args.request_id!r}", file=sys.stderr)
        return 1
    record_decision(args.dir, matches[0], APPROVE if args.action == "approve" else DENY, key)
    print(f"{args.action}: {matches[0].request_id}")
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    argv = [str(args.path)]
    if args.expect_head:
        argv += ["--expect-head", args.expect_head]
    if args.expect_count is not None:
        argv += ["--expect-count", str(args.expect_count)]
    return verify_main(argv)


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

    pin_cmd = sub.add_parser("pin", help="list upstream tools and write the catalog lock")
    pin_cmd.add_argument("--config", type=Path, required=True)
    pin_cmd.add_argument("--output", type=Path)
    pin_cmd.set_defaults(func=_cmd_pin)

    approvals = sub.add_parser("approvals", help="operator side of the approval channel")
    approvals.add_argument("--dir", type=Path, required=True)
    approvals.add_argument("--key-env", default=KEY_ENV)
    approvals.add_argument("action", choices=["list", "watch", "approve", "deny"])
    approvals.add_argument("request_id", nargs="?", default="")
    approvals.set_defaults(func=_cmd_approvals)

    audit = sub.add_parser("audit", help="audit log tools")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    verify = audit_sub.add_parser("verify", help="verify the hash chain of an audit log")
    verify.add_argument("path", type=Path)
    verify.add_argument("--expect-head")
    verify.add_argument("--expect-count", type=int)
    verify.set_defaults(func=_cmd_audit_verify)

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
