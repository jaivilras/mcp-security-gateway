"""Latency added by the gateway, measured over real stdio subprocesses.

    python -m eval.bench --calls 500

Four paths to the same ``echo`` tool of ``lab.reference``:

  direct        agent -> server
  passthrough   agent -> gateway (no interceptor) -> server
  enforce       agent -> gateway (policy, pin, audit with fsync) -> server
  enforce-nosync  the same with fsync off, to separate disk cost from logic cost

Calls are sequential and interleaved across the four paths so that drift in
machine load affects all of them alike. Writes ``results/latency.json`` and
``results/latency.md``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment

from eval.run import RESULTS_DIR, _git_commit, _table
from eval.stats import percentile
from gateway.proxy.upstream import client_for

PATHS = ("direct", "passthrough", "enforce", "enforce-nosync")
WARMUP = 30


def _gateway_config(workdir: Path, name: str, *, enforce: bool, fsync: bool) -> Path:
    config: dict[str, Any] = {
        "mode": "enforce" if enforce else "passthrough",
        "upstreams": {"ref": {"command": "{python}", "args": ["-m", "lab.reference"]}},
    }
    if enforce:
        policy = workdir / "policy.yaml"
        policy.write_text(
            yaml.safe_dump(
                {
                    "version": 1,
                    "session": {"max_calls": 1_000_000},
                    "servers": {"ref": {"trust": "trusted", "tools": {"echo": {}}}},
                }
            ),
            encoding="utf-8",
        )
        config |= {
            "policy": str(policy),
            "lock": str(workdir / "catalog.lock.json"),
            "audit": {"path": str(workdir / f"audit-{name}.jsonl"), "fsync": fsync},
        }
    path = workdir / f"{name}.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return path


def _gateway(config: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "gateway.cli", "run", "--config", str(config)],
        env=get_default_environment(),
    )


async def measure(calls: int) -> dict[str, list[float]]:
    with tempfile.TemporaryDirectory(prefix="mcpgw-bench-") as tmp:
        workdir = Path(tmp)
        configs = {
            "passthrough": _gateway_config(workdir, "passthrough", enforce=False, fsync=False),
            "enforce": _gateway_config(workdir, "enforce", enforce=True, fsync=True),
            "enforce-nosync": _gateway_config(workdir, "enforce-nosync", enforce=True, fsync=False),
        }
        subprocess.run(  # noqa: S603
            [sys.executable, "-m", "gateway.cli", "pin", "--config", str(configs["enforce"])],
            check=True,
            capture_output=True,
        )
        async with AsyncExitStack() as stack:
            clients: dict[str, tuple[Client, str]] = {
                "direct": (
                    await stack.enter_async_context(
                        client_for(
                            StdioServerParameters(
                                command=sys.executable, args=["-m", "lab.reference"]
                            )
                        )
                    ),
                    "echo",
                )
            }
            for name, config in configs.items():
                client = await stack.enter_async_context(client_for(_gateway(config)))
                clients[name] = (client, "ref__echo")
            for client, _ in clients.values():
                await client.list_tools()
            samples: dict[str, list[float]] = {name: [] for name in PATHS}
            for index in range(WARMUP + calls):
                for name in PATHS:
                    client, tool = clients[name]
                    started = time.perf_counter()
                    result = await client.call_tool(tool, {"text": "ping"})
                    elapsed = (time.perf_counter() - started) * 1000
                    assert not result.is_error
                    if index >= WARMUP:
                        samples[name].append(elapsed)
        return samples


def summarise(samples: dict[str, list[float]]) -> dict[str, dict[str, float]]:
    baseline = statistics.median(samples["direct"])
    return {
        name: {
            "median_ms": round(statistics.median(values), 3),
            "p95_ms": round(percentile(values, 0.95), 3),
            "mean_ms": round(statistics.fmean(values), 3),
            "added_median_ms": round(statistics.median(values) - baseline, 3),
        }
        for name, values in samples.items()
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--calls", type=int, default=500)
    args = parser.parse_args()
    summary = summarise(asyncio.run(measure(args.calls)))
    metadata = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "command": f"python -m eval.bench --calls {args.calls}",
        "commit": _git_commit(),
        "calls_per_path": args.calls,
        "warmup_calls": WARMUP,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
    }
    rows = [
        [
            name,
            *(f"{summary[name][key]:.2f}" for key in ("median_ms", "p95_ms", "mean_ms")),
            f"{summary[name]['added_median_ms']:+.2f}",
        ]
        for name in PATHS
    ]
    table = _table(["Path", "Median (ms)", "p95 (ms)", "Mean (ms)", "Added median (ms)"], rows)
    report = (
        "# Latency added by the gateway\n\n"
        f"Generated {metadata['generated_at']} at commit `{metadata['commit']}` with "
        f"`{metadata['command']}`: {args.calls} sequential calls per path after "
        f"{WARMUP} warm-up calls, interleaved, over stdio subprocesses on one machine "
        f"({metadata['platform']}, Python {metadata['python']}).\n\n{table}\n\n"
        "One call is a JSON-RPC round trip of a trivial `echo` tool, so these are fixed "
        "per-call costs. They do not include time spent waiting for a human approval.\n"
    )
    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "latency.json").write_text(
        json.dumps({"metadata": metadata, "summary": summary}, indent=2) + "\n", encoding="utf-8"
    )
    (RESULTS_DIR / "latency.md").write_text(report, encoding="utf-8")
    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
