# Latency added by the gateway

Generated 2026-12-17T08:14:44+00:00 at commit `1b35114` (a local commit rewritten before publication; `src/`, `lab/`, `policies/` and `eval/bench.py` are identical in the published commit `4e40e0d` that added these results) with `python -m eval.bench --calls 500`: 500 sequential calls per path after 30 warm-up calls, interleaved, over stdio subprocesses on one machine (Windows-11-10.0.26100-SP0, Python 3.12.10).

| Path | Median (ms) | p95 (ms) | Mean (ms) | Added median (ms) |
|---|---|---|---|---|
| direct | 2.07 | 2.79 | 2.10 | +0.00 |
| passthrough | 3.92 | 5.11 | 4.01 | +1.85 |
| enforce | 10.71 | 12.99 | 10.21 | +8.64 |
| enforce-nosync | 4.92 | 6.33 | 4.96 | +2.85 |

One call is a JSON-RPC round trip of a trivial `echo` tool, so these are fixed per-call costs. They do not include time spent waiting for a human approval.
