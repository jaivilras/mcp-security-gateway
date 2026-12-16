# Guarantees, stated as invariants

Each guarantee is written as a property of a session trace, so that it can be
tested mechanically and checked after the fact from the audit log. "Forwarded"
means the gateway sent the call to the upstream server. Nothing else can cause
an effect.

## Definitions

- A **call** `c = (server, tool, arguments)`.
- Policy assigns each allowed tool a set of **labels** `L(tool)` drawn from
  `untrusted_source`, `sensitive_source`, `sink`, and each server a trust
  level `trusted` or `untrusted`. Every tool of an untrusted server is
  implicitly an `untrusted_source`.
- **Session state** `s = (tainted, sensitive, counters, quarantined)`.
  - `tainted` becomes true when a call to an `untrusted_source` tool is
    forwarded, or when the catalog of an untrusted server whose metadata is
    not marked `reviewed` is exposed to the agent.
  - `sensitive` becomes true when a call to a `sensitive_source` tool is
    forwarded.
  - Both are monotonic: nothing in a session clears them.
- **Call hash** `H(c) = SHA-256(canonical_json({session, server, tool,
  arguments, definition_hash}))`.
- A **grant** is an operator decision `(request_id, H(c), expires_at)`
  authenticated with a key the agent never holds.

## G1. Information flow

> For every forwarded call `c` made in state `s`:
> if `sink ∈ L(c.tool)` and (`s.tainted` or `s.sensitive`),
> or `c.server` is untrusted and `s.sensitive`,
> then a grant for `H(c)` was consumed for this call.

The first clause is the integrity rule that was the original statement of G1
(untrusted input must not drive an effect). The `s.sensitive` conditions are
the confidentiality counterpart: sensitive data must not leave through a sink
or to a server outside the trust boundary. Both are needed for attack A2 to be
covered when the model, not the content, is the adversary.

Checked by: property tests over random policies and call sequences
(`tests/test_core_properties.py`), an independent trace oracle that recomputes
taint from the audit log without using the decision code (`eval/oracle.py`),
and the worst-case adversary suite (`eval/`).

## G2. Pinned catalog

> A tool definition is shown to the agent only if the SHA-256 of its
> canonical definition equals the hash recorded in the lock file for that
> server, and a call is forwarded only to a tool that passed that check at the
> most recent listing. If the live catalog of a server differs from its pin in
> any way (changed, added, removed or duplicated tool), or the server has no
> pin, the server is quarantined: none of its tools are shown or callable for
> the rest of the session.

The catalog is verified every time the agent lists tools and before the first
call of a session. G2 is a statement about what the model reads. A server can
change what a tool does without changing its definition, and no proxy can see
that; the result of such a tool is still subject to G1.

The definition hash covers name, title, description, input schema, output
schema and annotations. Fields outside that set are stripped before the agent
sees the tool, so nothing unhashed is ever shown. Tool names are namespaced `server__tool`, and the
mapping is injective, so a tool of one server can never be addressed by the
name of another.

Checked by: `tests/test_catalog.py`, rug pull and spoofing scenarios in `eval/`.

## G3. Bound approval

> A grant authorises exactly one forwarded call. It is accepted only if its
> authentication tag verifies, its `call_hash` equals `H(c)` recomputed from
> the payload about to be forwarded, the current time is before `expires_at`,
> and its `request_id` has not been consumed. In every other case, including
> an unavailable channel, the call is denied.

Checked by: `tests/test_approval.py` (expired, replayed, forged, swapped
arguments, mutated arguments during the wait, channel down).

## G4. Audit

> Every decision is appended to a hash-chained log before the call it
> authorises is forwarded. If the append fails the call is denied. Any edit,
> insertion, deletion or reordering of records below the head is detected by
> `gateway/audit/verify.py`, which imports nothing from the rest of the
> gateway. Truncation is detected when the caller supplies an anchored head.

Checked by: `tests/test_audit.py` (property test: any mutation of any record
is detected), tampering scenario in `eval/`.

## G5. Default deny, policy as code

> A call is forwarded only if the policy names its server and tool, every
> argument constraint holds and no limit is exceeded. Unknown servers, unknown
> tools, unpinned tools, quarantined servers and any internal error in the
> decision path produce a denial. Policies ship with test cases that run in
> CI.

Checked by: property tests, `policies/lab.tests.yaml` run by
`mcp-gateway policy test`.

## What detection heuristics are for

`gateway/signals` flags suspicious text in tool descriptions and results.
Signals are written to the audit log and shown to the operator at pin time and
at approval time. They are never an input to the decision function. This is
enforced structurally (the core does not import the signals package, checked
by a test) and demonstrated empirically (attack A8).
