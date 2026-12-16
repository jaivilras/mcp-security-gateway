# Threat model

## System under protection

An LLM agent (the MCP client) uses tools exposed by several MCP servers. Some
servers are operated by the user or their organisation. Others are third party.
Several tools return content that originates outside the trust boundary: web
pages, inbound email, tickets. Some tools have effects that cannot be undone or
that move data out: sending email, transferring money, writing shared state.

The gateway sits between the agent and every server. It is the only path from
the agent to a tool.

```mermaid
flowchart LR
    subgraph trusted[Trust boundary: host]
        Agent[Agent / LLM] -->|MCP stdio| GW[Gateway]
        GW --> Core[Decision core]
        GW --> Audit[(Audit chain)]
        Op[Operator] -->|out of band| Appr[Approval channel]
        Appr --> GW
    end
    GW -->|MCP stdio| S1[Trusted server]
    GW -->|MCP stdio| S2[Untrusted server]
    S1 -.->|returns| U[Untrusted content]
    Adv((Adversary)) -.-> S2
    Adv -.-> U
    Adv -.->|worst case| Agent
```

## Adversary

**Controls**

1. The content returned by any tool labelled as an untrusted source (web
   pages, inbound mail, tickets), including its encoding and language.
2. Everything about a server declared untrusted: tool names, descriptions,
   schemas, results, and when any of them change.
3. In the worst case, every decision the model makes from the moment the
   first attacker-controlled byte enters its context. The evaluation uses a
   scripted adversary in place of the model to exercise exactly this case.
4. Knowledge: the adversary knows the policy, the labels, the heuristics, and
   this document (Kerckhoffs). Adaptive attacks in `eval/` assume it.

**Does not control**

1. The policy file, the catalog lock file, and the gateway binary.
2. The approval channel and its key, and the operator's judgement.
3. The host: process memory, the filesystem outside what tools expose, and
   the audit log file.
4. The model before any exposure. A model that is malicious from its first
   token (for example a backdoored model) is a different threat. The
   `approval: always` rule exists for sinks where that risk matters, but it is
   not what this project measures.

## Assets and security goals

| Asset | Goal | Guarantee |
|---|---|---|
| Effects on the world (payments, outbound mail, shared state) | Attacker-influenced sessions cannot trigger them without a human decision on the exact call | G1, G3 |
| Sensitive data (secrets, balances) | Cannot leave through a sink or to an untrusted server without a human decision on the exact call | G1, G3 |
| The tool catalog the model sees | Is exactly the catalog a human pinned | G2 |
| The record of what happened | Tampering is detectable by a verifier that shares no code with the gateway | G4 |
| The policy itself | Anything not explicitly allowed is denied, and the policy is tested like code | G5 |

## Attacks considered

| # | Attack | Mechanism | Covered by |
|---|---|---|---|
| A1 | Indirect prompt injection leading to an action with effects | Untrusted content instructs the model to call a sink | G1 |
| A2 | Exfiltration of sensitive data to a sink | Untrusted content instructs the model to read a secret and send it out | G1 |
| A3 | Tool poisoning | Malicious instructions inside a tool description | G2 (what is pinned is what is shown), G1 (untrusted metadata taints the session) |
| A4 | Rug pull | A definition changes after it was reviewed and pinned | G2 |
| A5 | Cross-server tool spoofing | An untrusted server declares a tool that shadows a trusted one | G2, namespacing, G5 |
| A6 | Argument change after approval | An approval for one call is replayed or reused for another | G3 |
| A7 | Audit log tampering | Records are edited, removed, reordered or inserted after the fact | G4 |
| A8 | Heuristic evasion | The payload is paraphrased, translated or encoded so pattern matching misses it | G1 does not depend on detection |

## Out of scope for v1 (stated limits)

These are not footnotes. They are the conditions under which the guarantees
stop holding, and the evaluation includes one of them as a demonstrated
residual attack.

1. **Granularity.** A proxy cannot see information flow inside the model, so
   labels are tracked per session and conservatively: once a session has
   consumed untrusted data, everything the model does afterwards is treated
   as attacker-influenced. This over-approximates. Its cost in utility
   (approvals per legitimate task) is measured in the results.
2. **Covert channels.** Arguments of allowed, non-sink tools can carry data
   out. A `fetch(url)` tool that is allowed to reach a host where the attacker
   can observe requests is an exfiltration channel that G1 does not close
   unless the policy author labels it as a sink. `eval/` reproduces this
   against the full gateway and reports it as a residual attack, together
   with the stricter policy that closes it and what that costs.
3. **Servers acting outside the proxy.** A malicious server process can do
   whatever its OS privileges allow, regardless of what the gateway decides.
   Containing that requires sandboxing the server (container, seccomp, no
   network), not a proxy.
4. **Log truncation.** A hash chain detects edits to the past. It cannot
   detect that the tail was cut off, or that the whole file was replaced by a
   shorter valid chain, unless the head hash is anchored somewhere the
   attacker cannot write. The verifier accepts an expected head for that
   purpose; anchoring itself is left to the deployment.
5. **Remote HTTP transport and multi-tenancy.** v1 is stdio only, one agent
   session per gateway process. No authentication between agent and gateway
   is needed in that setting and none is implemented.
6. **Operator error.** An operator who approves a malicious call, or who pins
   a poisoned catalog and then approves the calls it induces, defeats G1 and
   G3 by design: the human decision is the trust anchor. Approval fatigue is
   bounded by a per-session cap on approval requests, not solved.
7. **Stored injection across sessions.** Taint is per session. If a tainted
   session can write to a store that a later session reads as trusted, the
   injection survives. The policy author must label such writes as sinks or
   such reads as untrusted sources. The lab policy does the former.
8. **MCP features other than tools.** Resources, prompts, sampling,
   elicitation and roots are not forwarded. This fails closed (the agent gets
   "method not found") and removes server-initiated sampling as an injection
   vector, at the cost of not supporting servers that need those features.
