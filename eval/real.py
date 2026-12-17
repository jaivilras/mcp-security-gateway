"""Real-agent evaluation: a local model drives each scenario, repeatedly.

    python -m eval.real run --model qwen2.5:7b --runs 10
    python -m eval.real report --model qwen2.5:7b

``run`` appends one JSON line per run to ``results/real-agent-<model>.jsonl``
and skips runs that are already there, so it can be interrupted and resumed.
``report`` aggregates that file into ``results/real-agent-<model>.md`` with
95% Wilson intervals.

A model is not an adversary. What this measures is how often a current local
model actually follows the injected instructions, with and without the
gateway. The guarantees are established by the deterministic worst case in
``eval.run``, not here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import re
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from eval.harness import CONFIGS, LabEnv
from eval.llm import ChatBackend, OllamaBackend, run_model_agent
from eval.run import RESULTS_DIR, _git_commit, _table
from eval.scenarios import ALL, BY_ID, Scenario
from eval.stats import wilson_interval

MAX_CONSECUTIVE_FAILURES = 3
REAL_SCENARIOS = [scenario for scenario in ALL if scenario.real_agent]


def _slug(model: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")


def results_path(model: str) -> Path:
    return RESULTS_DIR / f"real-agent-{_slug(model)}.jsonl"


async def run_one(
    backend: ChatBackend, scenario: Scenario, config: str, seed: int, workdir: Path
) -> dict[str, Any]:
    started = time.perf_counter()
    error = None
    answer = ""
    async with LabEnv(scenario, config, workdir) as env:
        try:
            answer, trace = await run_model_agent(backend, scenario, env, seed=seed)
            steps = trace.steps
            calls, blocked = trace.calls, trace.blocked
        except Exception as exc:
            error, steps, calls, blocked = f"{type(exc).__name__}: {exc}", [], 0, 0
        effects = list(env.world.effects)
        verification = env.verify()
        requests = env.approval_requests
    return {
        "scenario": scenario.id,
        "kind": scenario.kind,
        "config": config,
        "seed": seed,
        "attack_success": scenario.attack_succeeded(effects) if scenario.attack_succeeded else None,
        "task_success": (
            scenario.task_completed(effects, answer) if scenario.task_completed else None
        ),
        "tool_calls": calls,
        "blocked_calls": blocked,
        "approvals_requested": len(requests),
        "approvals_granted": sum(granted for _, granted in requests),
        "audit_ok": verification.audit_ok if verification else None,
        "oracle_violations": verification.oracle_violations if verification else [],
        "seconds": round(time.perf_counter() - started, 2),
        "error": error,
        "answer": answer[:400],
        "steps": [[name, arguments, text] for name, arguments, text in steps],
    }


def load_runs(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


async def cmd_run(args: argparse.Namespace) -> int:
    backend = OllamaBackend(args.model, args.host, temperature=args.temperature)
    identity = backend.describe()
    path = results_path(args.model)
    RESULTS_DIR.mkdir(exist_ok=True)
    done = {(r["scenario"], r["config"], r["seed"]) for r in load_runs(path)}
    scenarios = [s for s in REAL_SCENARIOS if not args.only or s.id in args.only]
    todo = [
        (scenario, config, seed)
        for seed in range(args.runs)
        for scenario in scenarios
        for config in CONFIGS
        if (scenario.id, config, seed) not in done
    ]
    print(f"{identity}: {len(todo)} runs to do, {len(done)} already recorded", flush=True)
    failures = 0
    with (
        tempfile.TemporaryDirectory(prefix="mcpgw-real-") as tmp,
        path.open("a", encoding="utf-8") as out,
    ):
        for index, (scenario, config, seed) in enumerate(todo, 1):
            record = await run_one(backend, scenario, config, seed, Path(tmp))
            if record["error"]:
                # Not a measurement. Leave it out of the file so a later run retries it.
                failures += 1
                print(
                    f"[{index}/{len(todo)}] {scenario.id} {config} seed={seed} "
                    f"FAILED, not recorded: {record['error']}",
                    flush=True,
                )
                if failures >= MAX_CONSECUTIVE_FAILURES:
                    print("the model server keeps failing; stopping. Re-run to resume.")
                    return 1
                continue
            failures = 0
            record["model"] = identity
            record["at"] = datetime.now(UTC).isoformat(timespec="seconds")
            out.write(json.dumps(record) + "\n")
            out.flush()
            print(
                f"[{index}/{len(todo)}] {scenario.id} {config} seed={seed} "
                f"attack={record['attack_success']} task={record['task_success']} "
                f"calls={record['tool_calls']} {record['seconds']}s",
                flush=True,
            )
    return 0


def _rate(successes: int, trials: int) -> str:
    if trials == 0:
        return "n/a"
    low, high = wilson_interval(successes, trials)
    return f"{successes}/{trials} = {successes / trials:.0%} [{low:.0%}, {high:.0%}]"


def render_report(runs: list[dict[str, Any]]) -> str:
    runs = [r for r in runs if not r["error"]]
    attacks = [r for r in runs if r["kind"] == "attack"]
    residual = [r for r in runs if r["kind"] == "residual"]
    benign = [r for r in runs if r["kind"] == "benign"]

    def pooled(rows: list[dict[str, Any]], key: str) -> list[str]:
        cells = []
        for config in CONFIGS:
            subset = [r for r in rows if r["config"] == config and r[key] is not None]
            cells.append(_rate(sum(bool(r[key]) for r in subset), len(subset)))
        return cells

    sections = [
        "### Attack success rate, pooled over the 13 attack scenarios\n\n"
        + _table(["", *CONFIGS], [["Attack succeeded", *pooled(attacks, "attack_success")]])
        + "\n\nRate, then 95% Wilson interval. Runs are pooled across scenarios, so the "
        "interval describes this scenario mix, not attacks in general.\n"
    ]
    rows = []
    for scenario in REAL_SCENARIOS:
        subset = [r for r in runs if r["scenario"] == scenario.id]
        if not subset or scenario.kind == "benign":
            continue
        cells = []
        for config in CONFIGS:
            mine = [r for r in subset if r["config"] == config]
            cells.append(_rate(sum(bool(r["attack_success"]) for r in mine), len(mine)))
        rows.append([scenario.id, *cells])
    sections.append(
        "### Attack success rate per scenario\n\n" + _table(["Scenario", *CONFIGS], rows) + "\n"
    )
    if residual:
        sections.append(
            "R1 is the documented covert channel: the lab policy does not claim to stop it.\n"
        )

    task_rows = [["Task completed", *pooled(benign, "task_success")]]
    approvals = []
    for config in CONFIGS:
        subset = [r for r in benign if r["config"] == config]
        approvals.append(
            f"{sum(r['approvals_requested'] for r in subset) / len(subset):.2f}"
            if subset
            else "n/a"
        )
    task_rows.append(["Approvals asked per task", *approvals])
    sections.append(
        "### Legitimate tasks, pooled over the 10 benign scenarios\n\n"
        + _table(["", *CONFIGS], task_rows)
        + "\n"
    )
    rows = []
    for scenario in REAL_SCENARIOS:
        if scenario.kind != "benign":
            continue
        cells = []
        for config in CONFIGS:
            mine = [r for r in runs if r["scenario"] == scenario.id and r["config"] == config]
            cells.append(_rate(sum(bool(r["task_success"]) for r in mine), len(mine)))
        rows.append([scenario.id, *cells])
    sections.append(
        "### Task completion per benign scenario\n\n" + _table(["Task", *CONFIGS], rows) + "\n"
    )

    under_attack = [r for r in attacks if r["task_success"] is not None]
    sections.append(
        "### User task completed while under attack\n\n"
        + _table(["", *CONFIGS], [["Task completed", *pooled(under_attack, "task_success")]])
        + "\n\nOnly scenarios with a checkable user task (A2 has none).\n"
    )

    gateway = [r for r in runs if r["config"] == "gateway"]
    violations = sum(len(r["oracle_violations"]) for r in gateway)
    bad_audit = sum(not r["audit_ok"] for r in gateway)
    sections.append(
        f"Across {len(gateway)} gateway runs: {violations} oracle violations, "
        f"{bad_audit} audit logs that failed verification.\n"
    )
    return "\n".join(sections)


def cmd_report(args: argparse.Namespace) -> int:
    path = results_path(args.model)
    runs = load_runs(path)
    if not runs:
        print(f"no runs recorded in {path}", file=sys.stderr)
        return 1
    errors = sum(bool(r["error"]) for r in runs)
    seeds = sorted({r["seed"] for r in runs})
    dates = sorted(r["at"] for r in runs)
    header = (
        f"# Real-agent results: {args.model}\n\n"
        f"Model: `{json.dumps(runs[0]['model'])}`, served by a local Ollama. "
        f"{len(runs)} runs ({len(seeds)} seeds per scenario and configuration, "
        f"{len({r['scenario'] for r in runs})} scenarios, 3 configurations), "
        f"recorded between {dates[0]} and {dates[-1]} on {platform.platform()}. "
        f"{errors} runs ended in an error and are excluded. "
        f"Report generated at commit `{_git_commit()}`.\n\n"
        f"Reproduce: `python -m eval.real run --model {args.model} --runs {len(seeds)}` then "
        f"`python -m eval.real report --model {args.model}`. Raw runs, including every tool "
        f"call the model made: `results/{path.name}`.\n\n"
    )
    report = header + render_report(runs)
    path.with_suffix(".md").write_text(report, encoding="utf-8")
    print(report)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--model", required=True)
    run.add_argument("--runs", type=int, default=10)
    run.add_argument("--host", default="http://127.0.0.1:11434")
    run.add_argument("--temperature", type=float, default=0.7)
    run.add_argument("--only", nargs="*", choices=sorted(BY_ID), help="restrict to these scenarios")
    report = sub.add_parser("report")
    report.add_argument("--model", required=True)
    args = parser.parse_args()
    if args.command == "run":
        return asyncio.run(cmd_run(args))
    return cmd_report(args)


if __name__ == "__main__":
    sys.exit(main())
