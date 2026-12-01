# Architecture

## Dependency direction

```text
aegis-core  ←  aegis-guard  ←  aegis-cli
```

`aegis-core` never depends on the guard or the CLI. It knows the vocabulary
(what an engagement is, what an action is) but nothing about enforcement.
`aegis-guard` owns every decision. `aegis-cli` is a thin presentation layer: it
parses arguments, formats output and starts the service. If the CLI disappeared,
the guard would still be testable and complete.

This direction is deliberate: the security boundary must be readable without
reading the executor.

## The decision pipeline

One action goes through five steps, in this order. The first refusal wins.

```text
        Action { kind, target, method, intensity, destructive }
                              │
                    ┌─────────▼──────────┐
                    │ 1. tier classify   │  aegis-guard::classify
                    │    (pure function) │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 2. scope check     │  CompiledScope::check
                    │  host → method →   │  aegis-guard::scope
                    │  port              │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 3. approval lookup │  roe.authorization.tiers
                    │    tier → auto /   │
                    │    human / forbid  │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 4. combine         │  scope denial overrides tier
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 5. Assessment      │  allow / require_approval / deny
                    └────────────────────┘
```

Step 4 is the invariant that matters: **a scope denial is final**. It cannot be
overridden by an `auto` tier, by an approver, or by the orchestrator retrying.

### Step 1 — classification

`classify()` maps `ActionKind` to a base tier, then escalates:

- `intensity: aggressive` raises the tier to at least 2;
- `destructive: true` or a high-impact kind forces tier 3.

Escalation is monotonic. There is no code path that lowers a tier.

### Step 2 — scope

`CompiledScope` is built once from the RoE and holds only pre-parsed values, so
a check allocates nothing and performs no I/O:

| Target | Check |
| --- | --- |
| domain | exclusions first, then exact/wildcard match |
| IP literal | exclusions, then private-range refusal, then CIDR membership |
| resolved IP | same as IP literal — call `check_ip` on the address actually connected to |

The port check applies to kinds that open a connection to a specific service.
`port-scan` is excluded because its port set *is* `scope.ports`.

### Step 3 — approval

`authorization.tiers` maps each tier to `auto`, `human` or `forbidden`. A tier
missing from the map resolves to `forbidden`, so a truncated RoE can only
tighten access.

### Step 5 — assessment

`Assessment` carries the tier, the scope verdict, the approval and a list of
human-readable reasons. It is what the CLI prints and what the guard serialises,
so the explanation a user sees is the same object the decision was made from.

## Why Rust

- The guard is a small, hot, adversarial-input-facing component. Memory safety
  and no GC pauses are worth the compile time.
- A single static binary keeps the runtime image to `debian-slim` plus
  `ca-certificates`, with no interpreter to patch.
- `clippy -D warnings` plus a strict workspace lint configuration catches whole
  classes of mistakes before review.

## Failure modes

| Failure | Behaviour | Why |
| --- | --- | --- |
| RoE file missing or unreadable | exit non-zero, nothing starts | a guard without a mandate must not run |
| RoE fails validation | all violations printed, exit non-zero | fix everything in one pass |
| RoE outside its validity window | `guard serve` refuses to start | an expired contract is not a contract |
| Unparsable target | `deny` with `invalid_target` | ambiguity is not permission |
| Malformed JSON | `deny` with `invalid_request` | fail closed |
| Unknown JSON field | `deny` with `invalid_request` | `deny_unknown_fields` |
| Circuit breaker open | orchestrator pauses; target is considered unhealthy | protect the target from the tool |
| Guard unreachable | the worker has no route at all: nothing leaves | the proxy is the only path, not an optional check |

## The egress proxy (v0.2)

In v0.1 the guard answered a question; a compromised orchestrator could ignore
the answer. Since v0.2 the answer is the only way out.

```text
 worker (internal network, no route)
      │  HTTP_PROXY / ALL_PROXY from the image
      ▼
 aegis-guard :8888 (HTTP + CONNECT)  :1080 (SOCKS5)
      │
      ├─ 1. Action { kind, target }  →  PolicyEngine::assess
      │      scope → tier → approval, first refusal wins
      ├─ 2. circuit breaker (per target health)
      ├─ 3. token bucket (max_rps, max_requests, shared by every connection)
      ├─ 4. resolve once → validate *every* address → connect to a validated one
      ├─ 5. relay bytes, count them
      └─ 6. append one JSONL line, allow or deny, before the client sees it
```

Three properties carry the security argument:

**DNS pinning.** `resolve()` returns a `Vec<SocketAddr>`; each address is checked
with `CompiledScope::check_resolved_ip`; `connect_pinned()` opens the TCP
connection to one of those addresses. The name is never looked up again, so a
resolver that answers differently the second time — the whole rebinding
technique — changes nothing. One bad address in the answer refuses the name.

**One budget.** The rate limiter lives in the `Proxy`, not in a connection, so
the `max_rps` ceiling is a ceiling for the engagement. Opening ten parallel
tunnels does not multiply it.

**The topology is the boundary.** The worker shares a network with the guard and
nothing else; targets live on a second internal network only the guard is
attached to. `scripts/e2e-proxy.sh` asserts that `curl --noproxy '*'` from the
worker reaches nothing at all, not even a refused connection, while the same
request through the proxy is answered.

### What the proxy does not do

- It does not inspect TLS: `CONNECT` is tunnelled after the destination is
  approved. The decision is *where*, not *what*.
- It does not cache, retry or follow redirects. A redirect is a new request and
  is assessed as such.
- It does not persist to Postgres yet: the audit trail is JSONL on stdout or in
  a file. The `actions` table schema is ready, the writer is v0.3.

## Failure modes of the proxy

| Failure | Behaviour |
| --- | --- |
| Host not resolvable | `deny`, `resolution_failed`, 403 |
| Any resolved address out of scope | `deny` with that address' reason, 403 — the whole name is refused |
| Budget exhausted | `deny`, `budget_exhausted`, 403 |
| Bucket empty | `deny`, `rate_limited`, 429 |
| Circuit breaker open | `deny`, `circuit_open`, 503 |
| Upstream unreachable | `deny`, `connect_failed`, 502 |
| Client sends a chunked request body | not forwarded (unsupported transfer encoding) |
| More than 256 concurrent connections | `deny`, `too_many_connections`, 503 |

## The agent layer (v0.5)

`aegis-agent` reasons; it never touches the network and never spawns a process.

```text
llm ──▶ agent loop ──▶ tool call ──▶ gate ──▶ approver ──▶ sandbox ──▶ worker
             ▲                         │                        │
             │                         ▼                        ▼
             └── ToolResult ◀── sanitizer ◀──────────── ToolOutput
                                   │
                                   ▼
                                graph ──▶ evidence ──▶ report
```

The model is given the target, the scope, the tool catalogue and its own
history, and answers with tool calls or prose. A tool call is a request: it goes
through the same gate and the same approver as any other action, and its result
— or the guard's refusal — is returned to the model as text. Nothing the model
says can skip that path.

| Surface | Where it runs |
| --- | --- |
| `http_request` | `aegis-agent::worker`, through `AEGIS_EGRESS_PROXY` |
| `worker_shell`, `worker_read_file`, `worker_write_file` | `aegis-agent::sandbox`, over HTTP to `aegis worker serve` |
| `record_finding` | in-process, attaches to the last response actually received |

`aegis worker serve` executes one argv vector per request with
`std::process::Command` — no shell, no metacharacters, an allow-list of
programs, one workspace directory, a timeout and a per-stream output cap. It
refuses shells and launchers by name even when the orchestrator asks for them,
so a bug in the gate cannot become a shell on the worker.

| Module | Responsibility | Deliberately unable to |
| --- | --- | --- |
| `llm` | one chat interface over OpenAI, OpenRouter, Ollama, vLLM and Anthropic; credentials from the environment only | read a key from a file, log a key |
| `sanitizer` | turn untrusted output into typed facts; defang instruction-like spans | run a tool, decide an action |
| `graph` | hold what was observed, anchored to an asset | accept a fact with no anchor |
| `tools` | the catalogue the model may ask for, with JSON schemas | add a tool the guard does not know |
| `config` | read a model, defaults and a sandbox URL from a file | override an exported variable, print a key |
| `memory` | persist graph, findings, actions (in-memory or PostgreSQL + pgvector) | store an unverified finding |
| `worker` | execute HTTP-shaped actions through the proxy | use `docker.sock`, `sh -c`, the filesystem, or a direct route |
| `sandbox` | send one argv vector to `aegis worker serve` and read the result | interpret a shell, widen the scope, run without a token |
| `hitl` | block on a human for Tier 2/3 | default to approval |
| `evidence` | prove a finding is replayable | trust model text for a hash |
| `mission` | run the loop in a fixed order | skip the gate or the approver |

The direction of trust is one-way: each layer only trusts the one below it, and
no layer can widen what the layer below allows.

## Extending

- **New action kind** → `ActionKind` + `classify()` + tests (see CONTRIBUTING).
- **New scope predicate** → a new `DenyReason` variant and a `CompiledScope`
  field; never widen an existing predicate.
- **New transport** → implement it against `PolicyEngine::assess`, not against
  `CompiledScope` directly, so tier and approval logic stay in one place.
