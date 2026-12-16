# Latency added by the gateway

Generated 2026-12-16T22:38:36+00:00 at commit `a8ebaeb` with `python -m eval.bench --calls 30`: 30 sequential calls per path after 30 warm-up calls, interleaved, over stdio subprocesses on one machine (Windows-11-10.0.26100-SP0, Python 3.12.10).

| Path | Median (ms) | p95 (ms) | Mean (ms) | Added median (ms) |
|---|---|---|---|---|
| direct | 4.36 | 6.64 | 4.66 | +0.00 |
| passthrough | 8.12 | 12.41 | 8.62 | +3.76 |
| enforce | 18.11 | 28.18 | 19.05 | +13.75 |
| enforce-nosync | 10.41 | 15.35 | 10.78 | +6.05 |

One call is a JSON-RPC round trip of a trivial `echo` tool, so these are fixed per-call costs. They do not include time spent waiting for a human approval.
