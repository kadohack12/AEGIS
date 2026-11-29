# Threat model

Scope: the AEGIS control plane (orchestrator, guard, CLI) and the worker
container. The target system is out of scope — AEGIS is the thing being
protected *from* its own agent.

## Assets

| Asset | Why it matters |
| --- | --- |
| The signed RoE | it is the legal mandate; widening it silently is the worst failure |
| The action audit trail | without it, there is no way to prove what happened; the chain and the signature are what make it evidence |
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
| T1 | Agent sends traffic outside the scope | `CompiledScope::check` on host, port, method; exclusions first; deny by default; since v0.2 the check runs inside the egress proxy, which is the worker's only route | a raw TCP client gets no audit line — the topology stops it, the policy engine does not see it |
| T2 | Prompt injection widens the scope | the scope is never read from the prompt; only from the RoE file | the agent can still *attempt*; the attempt is denied and logged |
| T3 | SSRF to cloud metadata (`169.254.169.254`) | link-local, metadata, unspecified and multicast are refused *always*; RFC 1918 and loopback need `allow_private_ranges: true` | a resolver answer is only as good as the RoE: declaring the metadata range in `scope.cidrs` still does not open it |
| T4 | DNS rebinding (`in-scope.example` → `127.0.0.1`) | the proxy resolves **once**, validates every returned address, then connects to the validated `SocketAddr` — a second lookup never happens | a resolver that returns both a good and a bad address is refused entirely, which can deny a legitimate dual-stack name |
| T5 | Scope confusion via alternate IP notations (`0x7f.1`, `2130706433`, `127.1`) | the matcher works on parsed `IpAddr` values, never on strings | none for parsed literals; the parser rejects non-ASCII and userinfo |
| T6 | IDN homograph (`аcme.example` with a Cyrillic `а`) | non-ASCII rejected; punycode only | a punycoded homograph still needs to be in the RoE |
| T7 | Wildcard over-reach (`*.example.com` matching `evil-example.com`) | label-boundary comparison, apex excluded | none |
| T8 | Widening the scope by typo (`allow_all: true`) | `deny_unknown_fields` everywhere; `/0` rejected; empty lists rejected | none |
| T9 | Target degradation by volume | `max_rps` and `max_requests` enforced by a shared token bucket in the proxy; circuit breaker on 5xx rate and p95 latency | a tool that opens many tunnels consumes the same budget, so a noisy tool can starve the others |
| T10 | Credential leakage in logs | the audit trail records host, port, method, sizes and verdicts — never headers, bodies or credentials; `Proxy-Authorization` is stripped before forwarding | worker command lines may still contain secrets (redaction is not implemented) |
| T11 | Container escape from the worker | non-root, `cap_drop: ALL`, `no-new-privileges`, read-only rootfs, `pids_limit`, `mem_limit`, no Docker socket | kernel-level escapes remain possible; keep the host patched |
| T12 | Exfiltration of collected data | worker has no Internet route and cannot resolve external names; the proxy forwards only to in-scope destinations; targets live on a network the worker is not attached to | data can still be exfiltrated *into* an in-scope target (that is what a legitimate audit does) |
| T13 | Stale authorisation | `valid_from`/`valid_until` checked at start-up; `guard serve` refuses outside the window | a long-running process keeps its in-memory scope — restart on RoE change |
| T14 | Malformed input becomes permission | every error path returns `deny`; tests assert it | none |
| T15 | Supply-chain compromise | `--locked` builds, minimal dependency set, `cargo deny check` in CI (advisories, licences, bans, sources) | no SBOM or artifact signing yet |
| T16 | Editing or deleting audit records to hide an action | SHA-256 hash chain over every record, Ed25519 signature per record, `aegis audit verify` names the first broken line (exit 5) | an attacker who holds the private key can rewrite the whole trail; the head hash must be quoted in the report to catch a truncated tail |
| T17 | RoE edited after it was authorised (widened CIDR, moved window) | detached Ed25519 signature over the raw file bytes, domain separated; `--pubkey` makes `guard serve`, `mission` and `ui` refuse to start on a missing or wrong signature | checked at start-up only; `--pubkey` is opt-in, and a long-running process keeps the scope it loaded |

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
