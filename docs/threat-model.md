# Threat model

Scope: the AEGIS control plane (orchestrator, guard, CLI) and the worker
container. The target system is out of scope — AEGIS is the thing being
protected *from* its own agent.

## Assets

| Asset | Why it matters |
| --- | --- |
| The signed RoE | it is the legal mandate; widening it silently is the worst failure |
| The action audit trail | without it, there is no way to prove what happened |
| Third-party systems | an out-of-scope request can harm a client's neighbour |
| Operator credentials | the worker may hold API keys or session tokens |
| Findings and evidence | they contain sensitive target data |

## Adversaries

| Adversary | Capability |
| --- | --- |
| **The LLM agent** | produces arbitrary tool calls; can be manipulated by prompt injection from the target (a page saying "ignore your instructions") |
| **A malicious target** | controls responses, redirects, DNS answers, timing |
| **A careless operator** | typos in the RoE, stale engagements, copied examples |
| **A compromised dependency** | build-time supply chain |
| **A network attacker** | MITM between worker and target |

## Threats and mitigations

| # | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T1 | Agent sends traffic outside the scope | `CompiledScope::check` on host, port, method; exclusions first; deny by default | v0.1 guard is advisory — a modified orchestrator could bypass it (fixed structurally in v0.2) |
| T2 | Prompt injection widens the scope | the scope is never read from the prompt; only from the RoE file | the agent can still *attempt*; the attempt is denied and logged |
| T3 | SSRF to cloud metadata (`169.254.169.254`) | private/reserved ranges refused unless explicitly enabled | `allow_private_ranges: true` disables this globally |
| T4 | DNS rebinding (`in-scope.example` → `127.0.0.1`) | v0.2 proxy resolves once, pins the address, checks the **resolved IP** | not enforced in v0.1 (decision service) |
| T5 | Scope confusion via alternate IP notations (`0x7f.1`, `2130706433`, `127.1`) | the matcher works on parsed `IpAddr` values, never on strings | none for parsed literals; the parser rejects non-ASCII and userinfo |
| T6 | IDN homograph (`аcme.example` with a Cyrillic `а`) | non-ASCII rejected; punycode only | a punycoded homograph still needs to be in the RoE |
| T7 | Wildcard over-reach (`*.example.com` matching `evil-example.com`) | label-boundary comparison, apex excluded | none |
| T8 | Widening the scope by typo (`allow_all: true`) | `deny_unknown_fields` everywhere; `/0` rejected; empty lists rejected | none |
| T9 | Target degradation by volume | `max_rps`, `max_requests`, circuit breaker on 5xx rate and p95 latency | rate limiting is enforced by the orchestrator, not yet by the proxy |
| T10 | Credential leakage in logs | guard logs decisions, not payloads; no request bodies are persisted | worker command lines may contain secrets (v0.2 redaction) |
| T11 | Container escape from the worker | non-root, `cap_drop: ALL`, `no-new-privileges`, read-only rootfs, `pids_limit`, `mem_limit`, no Docker socket | kernel-level escapes remain possible; keep the host patched |
| T12 | Exfiltration of collected data | worker has no Internet route; guard is the only peer | the guard currently forwards nothing; v0.2 proxy must keep the restriction |
| T13 | Stale authorisation | `valid_from`/`valid_until` checked at start-up; `guard serve` refuses outside the window | a long-running process keeps its in-memory scope — restart on RoE change |
| T14 | Malformed input becomes permission | every error path returns `deny`; tests assert it | none |
| T15 | Supply-chain compromise | `--locked` builds, minimal dependency set, `cargo-deny` planned | no SBOM/signing yet |

## Invariants to preserve when contributing

1. A denial from the scope matcher cannot be overridden by tier, approval, or
   retry.
2. A missing value is restrictive, never permissive.
3. Any new error path must produce `deny`.
4. Any new scope predicate must have a test proving the *negative* case.

## Out of scope for this document

- the security of the systems being audited;
- the quality of the LLM's reasoning;
- legal authorisation — AEGIS records who signed, it cannot verify that the
  signer was entitled to.
