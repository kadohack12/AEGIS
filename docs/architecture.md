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
| Guard unreachable | orchestrator must treat it as `deny` | v0.2 will make this structural |

## v0.2 — from decision service to mandatory hop

In v0.1 the guard answers a question; a compromised orchestrator could ignore
the answer. v0.2 closes that gap:

1. the worker joins an `internal` Docker network with no default route;
2. the only reachable address is the guard's proxy listener;
3. the proxy terminates `CONNECT` and plain HTTP, resolves the name **once**,
   pins the address, checks it with `CompiledScope::check_ip`, then opens the
   connection itself;
4. the resolved address is what gets checked, which defeats DNS rebinding;
5. every proxied request is appended to the `actions` table before the response
   is returned, so an action cannot be executed without a record.

Until then, treat the guard as an advisory component and keep it inside the
control plane.

## Extending

- **New action kind** → `ActionKind` + `classify()` + tests (see CONTRIBUTING).
- **New scope predicate** → a new `DenyReason` variant and a `CompiledScope`
  field; never widen an existing predicate.
- **New transport** → implement it against `PolicyEngine::assess`, not against
  `CompiledScope` directly, so tier and approval logic stay in one place.
