# Design decisions

Short records of the decisions that shape the system, each with the
alternative that was rejected and why. The numbering is stable so that code
comments can refer to it.

## D1. Assume the model is the adversary

**Decision.** Every guarantee is stated so that it holds when the model's
output is chosen by the attacker. No control depends on the model refusing,
noticing, or following a system prompt.

**Alternative.** Harden the model side: system prompt defences, an LLM judge
that screens tool output, fine-tuned refusal.

**Why.** Those reduce the attack success rate; they do not bound it. A
defender needs to be right on every input, and the attacker picks the input.
A deterministic reference monitor outside the model can be reasoned about and
tested exhaustively. The price is that the monitor only sees calls, not
intent, which leads to D2.

## D2. Session-level, conservative taint

**Decision.** Track two monotonic bits per session (`tainted`, `sensitive`)
instead of per-value provenance.

**Alternative.** Fine-grained information-flow control as in CaMeL or FIDES,
where a planner separates control flow from untrusted data and labels follow
individual values.

**Why.** Fine-grained IFC needs control over how the agent plans. A proxy on
the MCP wire has no such control: once untrusted text is in the context
window, any later call may depend on it. Claiming finer granularity from this
vantage point would be unsound. The cost is extra approvals on legitimate
tasks, which the evaluation measures instead of hiding.

## D3. A small custom policy engine instead of OPA

**Decision.** The decision core is a few hundred lines of pure Python: frozen
dataclasses in, a verdict out, no I/O, no third-party imports. Policies are
declarative YAML compiled to those dataclasses.

**Alternative.** Open Policy Agent with Rego policies, evaluated through the
OPA binary or its WASM build.

**Why.** OPA is the right default when policies are many, authored by several
teams, and need a shared language. Here the policy language is tiny and the
priority is a small trusted computing base that one person can audit in an
afternoon. Using OPA would add a Go binary or a WASM runtime to the TCB, a
serialisation boundary on the hot path, and it would still need the stateful
part (taint, counters, quarantine) to live outside Rego. What OPA would give
in exchange (a known language, decision logs, bundles) is not needed at this
scale. The custom core is kept honest with property-based tests over random
policies and traces, and with an independent oracle that re-derives the
verdicts from the audit log. If the policy language ever needs to grow
(roles, time, data lookups), switching to OPA or Cedar is the expected move.

## D4. Decision core separated from transport

**Decision.** `gateway/core` knows nothing about MCP, asyncio, files or
clocks. `gateway/proxy` does transport and calls the core through one
interceptor interface.

**Why.** The security argument rests on the core. Keeping it pure makes it
testable with Hypothesis at thousands of cases per second and makes the claim
"heuristics never decide" checkable by looking at imports. It also means the
transparent proxy (phase 1) can be tested for equivalence with a direct
connection before any policy exists.

## D5. Strictly sequential calls per session

**Decision.** The gateway handles one tool call at a time per session:
decide, log, (approve), forward, record, return.

**Alternative.** Concurrent forwarding with careful ordering of state
updates.

**Why.** With sequential handling the taint state at decision time is exactly
the state produced by every earlier call, with no interleavings to reason
about, and the audit log is a total order. Agents that issue parallel tool
calls lose that parallelism. For a security boundary that trade is easy.

## D6. Quarantine the whole server on any catalog deviation

**Decision.** If one tool of a server differs from its pin, or a tool was
added or removed, every tool of that server is withdrawn for the session.

**Alternative.** Drop only the tool that changed.

**Why.** A server that changes one definition without re-review has shown
that its operator, or whoever compromised it, is willing to change behaviour
underneath the user. Its other tools run in the same process. Partial trust in
that server is not justified by anything the gateway can observe.

## D7. Approval is bound to a hash and authenticated

**Decision.** The operator's decision carries an HMAC over
`(request_id, call_hash, decision, expires_at)`. The gateway recomputes the
call hash from the exact payload it is about to forward.

**Alternative.** A yes/no prompt keyed by request id.

**Why.** A request id alone lets an approval for one call be spent on
another (confused deputy, or a file-writing tool forging a decision file).
Binding to the hash of the payload closes argument swapping. The HMAC key
lives in the environment of the gateway and of the operator CLI, never in a
file a tool can read, which closes forgery by an agent that has a
filesystem tool.

## D8. Plain hash chain for the audit log, anchoring left to the deployment

**Decision.** SHA-256 chain over canonical JSON records, verifier with zero
imports from the gateway, optional expected-head argument.

**Alternative.** Signed records, a Merkle tree with inclusion proofs, or a
transparency log.

**Why.** The threat model excludes host compromise, so the log's job is to
make after-the-fact edits detectable and to give an anchorable head. A hash
chain does that with nothing but the standard library. Signing every record
with a key on the same host adds little against an attacker who already owns
the host. A transparency log is the right next step when the head needs to be
anchored automatically.

## D9. Heuristics are a baseline to beat, not a control

**Decision.** Detection signals are logged and shown to humans. The
"heuristics only" configuration used in the evaluation is implemented in
`eval/`, outside the gateway package, as a comparison baseline.

**Why.** It keeps the product's enforcement path free of anything
probabilistic, and it makes the comparison fair: the baseline uses the same
detector the gateway ships.

## D10. Tools only, stdio only

**Decision.** v1 proxies `tools/list` and `tools/call` over stdio.

**Why.** Tools are where effects happen and where the published attacks are.
Leaving resources, prompts and sampling unforwarded fails closed. Remote
transport brings authentication, session binding and multi-tenancy, each of
which deserves its own threat model rather than a rushed implementation.
