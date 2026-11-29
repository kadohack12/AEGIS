<div align="center">

# AEGIS

**Autonomous security auditing, bounded by scope and authorization.**

[![CI](https://github.com/kadohack12/AEGIS/actions/workflows/ci.yml/badge.svg)](https://github.com/kadohack12/AEGIS/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.84%2B-orange.svg)](rust-toolchain.toml)
[![Status](https://img.shields.io/badge/status-v0.1%20guardrails-yellow.svg)](#roadmap)

[Why](#why-aegis) · [Security model](#the-security-model) · [Architecture](#architecture) · [Quickstart](#quickstart) · [RoE format](#the-rules-of-engagement) · [Roadmap](#roadmap)

</div>

---

AEGIS is an orchestration layer for AI-driven security audits. It gives an agent
real tooling, then puts a deterministic guard between that agent and the
network. Every action is checked against a signed **Rules of Engagement** file
before it runs, and the check is plain Rust — not a sentence in a prompt.

```console
$ aegis policy check --roe examples/roe.example.yaml \
    --kind http-request --target https://acme.example/ --method GET
action    : http-request https://acme.example/
tier      : 1 - safe active probing within rate limits
scope     : in_scope
decision  : allow

$ aegis policy check --roe examples/roe.example.yaml \
    --kind exploit-attempt --target https://acme.example/
action    : exploit-attempt https://acme.example/
tier      : 3 - high impact, denied by default
scope     : in_scope
decision  : deny
```

## Why AEGIS

Autonomous pentest tooling has two hard problems, and most projects solve only
one of them.

1. **Capability** — the agent needs shells, scanners, HTTP clients, memory and
   long-running plans.
2. **Accountability** — someone has to be able to prove, afterwards, that the
   agent stayed inside the contract.

AEGIS is built around the second problem. The orchestrator may be an LLM; the
guardrails are not.

| | Approach | Consequence |
| --- | --- | --- |
| Prompt-only guardrails | "never scan outside the scope" in a system prompt | one injection, one hallucination, and the rule is gone |
| Container-only isolation | the agent is jailed but can still reach the Internet | the jail does not know what is in scope |
| **AEGIS** | signed RoE → deterministic matcher → tier policy → human for Tier 2/3 | out-of-scope traffic is refused by code, and every decision is logged |

AEGIS borrows what works from the projects that came before it — CAI's
lightweight handoffs and evidence-driven reporting, PentAGI's sandboxed workers
and graph memory — and adds the part both leave to convention: **scope
enforcement as a hard, testable boundary**.

> AEGIS is not a licence to attack. It is a way to prove you did not.

## The security model

Five invariants, each backed by a test in this repository.

| # | Invariant | Where |
| --- | --- | --- |
| 1 | **Deny by default.** Anything not explicitly allowed is refused. An empty scope is a validation error, not a wildcard. | `aegis-core::roe` |
| 2 | **Exclusions always win.** An excluded asset is refused even if a broader rule allows it. | `aegis-guard::scope` |
| 3 | **Scope beats tier.** An out-of-scope action is denied even when its tier would be auto-approved. | `aegis-guard::policy` |
| 4 | **Private ranges are blocked.** RFC 1918, loopback, link-local, CGNAT and reserved addresses are refused unless the RoE sets `allow_private_ranges: true`. This is the SSRF backstop. | `aegis-core::net` |
| 5 | **Fail closed on error.** Malformed JSON, unknown fields, unparsable targets and truncated requests all produce `deny`. | `aegis-guard::server` |

Tiers decide *how* an action is authorised:

| Tier | Typical actions | Default |
| --- | --- | --- |
| **0** | offline analysis, DNS resolution | auto |
| **1** | TLS handshake, `GET`/`HEAD`, light port scan | auto |
| **2** | content discovery, fuzzing, `POST`/`PUT`/`DELETE`, aggressive scan | human approval |
| **3** | exploitation, credential attacks, data exfiltration | denied |

Tier assignment is monotonic: `destructive: true` or an `aggressive` intensity
can only raise a tier, never lower it. The mapping lives in
[`classify()`](crates/aegis-guard/src/policy.rs) — a match statement, not a
model.

## Architecture

```mermaid
flowchart TB
    subgraph operator["Operator"]
        CLI["aegis CLI / TUI<br/>ratatui + clap"]
    end

    subgraph control["Control plane"]
        ORCH["Orchestrator<br/>aegis-core<br/>LLM clients - loop detector"]
        GUARD["aegis-guard<br/>scope matcher - tier policy<br/>circuit breaker"]
        ROE[("roe.yaml<br/>signed scope")]
    end

    subgraph sandbox["Sandbox - internal network, no Internet route"]
        WORKER["Worker<br/>non-root - cap_drop ALL<br/>nmap - curl - openssl"]
    end

    subgraph data["Memory"]
        PG[("PostgreSQL + pgvector<br/>findings - actions")]
    end

    TARGET["In-scope target"]

    CLI -->|"start, approve Tier 2/3"| ORCH
    ROE -->|"compiled once"| GUARD
    ORCH -->|"1. propose action"| GUARD
    GUARD -->|"2. allow / require_approval / deny"| ORCH
    ORCH -->|"3. dispatch approved action"| WORKER
    WORKER -.->|"4. egress (v0.2 transparent proxy)"| GUARD
    GUARD -->|"5. connection opened"| TARGET
    ORCH -->|"findings + audit trail"| PG
    GUARD -.->|"Tier 2/3"| CLI
```

Today (v0.1) the guard is a **decision service**: the orchestrator asks
`POST /v1/evaluate` and only dispatches on `allow`. From v0.2 the worker loses
its default route and the guard becomes a transparent proxy with DNS pinning, so
the worker *cannot* skip the check. The diagram shows the target state; the
dashed edge is the part still being built. See
[docs/architecture.md](docs/architecture.md).

### Crates

| Crate | Responsibility |
| --- | --- |
| `aegis-core` | RoE model and validation, action vocabulary, strict target parser, loop detector. No I/O beyond reading the RoE file. |
| `aegis-guard` | Compiled scope, tier policy, circuit breaker, HTTP evaluation service. This is the security boundary. |
| `aegis-cli` | `aegis` binary: CLI, TUI dashboard, guard service entrypoint. |

## Quickstart

### CLI (Rust)

```bash
git clone https://github.com/kadohack12/AEGIS.git
cd AEGIS
cargo build --release

# 1. Validate the engagement file and print the compiled perimeter
./target/release/aegis roe validate examples/roe.example.yaml

# 2. Ask the guard about a single action
./target/release/aegis policy check \
  --roe examples/roe.example.yaml \
  --kind http-request --target https://acme.example/ --method GET

# 3. Same question, machine-readable
./target/release/aegis policy check \
  --roe examples/roe.example.yaml \
  --kind http-request --target https://evil.test/ --json

# 4. Run the guard as a local service
./target/release/aegis guard serve --roe examples/roe.example.yaml

# 5. Interactive dashboard (Human-in-the-Loop for Tier 2/3)
./target/release/aegis tui --roe examples/roe.example.yaml
```

`aegis policy check` is designed for CI:

| Exit code | Meaning |
| --- | --- |
| `0` | `allow` |
| `3` | `require_approval` |
| `4` | `deny` |
| `1` | error (bad file, bad argument) |

### Docker

```bash
docker compose up --build guard worker

curl -s http://127.0.0.1:8787/healthz
# {"engagement":"ACME-EXTERNAL-Q4","status":"ok"}

curl -s -X POST http://127.0.0.1:8787/v1/evaluate \
  -H 'content-type: application/json' \
  -d '{"kind":"http-request","target":"https://acme.example/","method":"GET"}'
# {"approval":"auto","reasons":[...],"scope":"in_scope","tier":1,"verdict":"allow"}

# SSRF attempt against the cloud metadata endpoint
curl -s -X POST http://127.0.0.1:8787/v1/evaluate \
  -d '{"kind":"http-request","target":"http://169.254.169.254/latest/meta-data/"}'
# {"scope":"private_address","verdict":"deny",...}
```

What the compose file guarantees by default:

- every published port is bound to `127.0.0.1`, never `0.0.0.0`;
- the worker sits on an `internal` network with **no Internet route**, and the
  guard is its only reachable peer;
- `read_only` root filesystems, `cap_drop: ALL`, `no-new-privileges`, non-root
  UIDs (10001/10002), PID and memory limits;
- the RoE is mounted read-only — the guard never writes to its own mandate.

Reproduce the isolation yourself:

```console
$ docker compose exec -T worker curl -s -m 5 https://example.com
curl: (6) Could not resolve host: example.com

$ docker compose exec -T worker curl -s -m 5 http://1.1.1.1
curl: (7) Failed to connect to 1.1.1.1 port 80

$ docker compose exec -T worker grep CapEff /proc/self/status
CapEff: 0000000000000000
```

### Guard API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | liveness + engagement name |
| `GET` | `/v1/scope` | compiled perimeter (domains, CIDRs, ports, methods, exclusions) |
| `POST` | `/v1/evaluate` | `{kind, target, method?, intensity?, destructive?}` → `{verdict, tier, scope, approval, reasons}` |

There is no authentication on this API in v0.1, which is why it binds to
loopback. Do not expose it.

## The Rules of Engagement

One file, signed by a human, listing exactly what is allowed. Unknown fields are
rejected: a typo cannot silently widen the perimeter.

```yaml
apiVersion: aegis.dev/v1
kind: RulesOfEngagement

metadata:
  engagement: ACME-EXTERNAL-Q4
  client: ACME Corp
  operator: kadohack12
  authorized_by: "CISO ACME <ciso@acme.example>"
  authorization_ref: PO-2026-0421
  valid_from: 2026-11-01T00:00:00Z
  valid_until: 2027-06-30T23:59:59Z

scope:
  domains: [acme.example, "*.acme.example"]
  cidrs: [203.0.113.0/24]
  ports: [80, 443, "8000-8010"]
  methods: [GET, HEAD]
  exclude:
    domains: [admin.acme.example, "*.billing.acme.example"]
    cidrs: [203.0.113.128/25]

constraints:
  max_rps: 5
  max_requests: 20000
  allow_private_ranges: false

authorization:
  tiers: {0: auto, 1: auto, 2: human, 3: forbidden}
  approvers: [kadohack12]
  hitl: tui
```

Rules the validator enforces:

- `*.example.com` matches subdomains at any depth, never the apex;
- `*example.com`, `a.*.com` and bare `*` are rejected;
- `0.0.0.0/0` and `::/0` are rejected;
- an empty `scope`, an empty `ports` list or an empty `methods` list is an error;
- all four tiers must be declared (a missing tier defaults to `forbidden`, never
  `auto`);
- `valid_until` must be after `valid_from`.

Full field reference: [docs/roe-reference.md](docs/roe-reference.md).

## Repository layout

```text
.
├── crates/
│   ├── aegis-core/        # RoE model, action vocabulary, loop detector
│   ├── aegis-guard/       # scope matcher, tier policy, circuit breaker, HTTP service
│   └── aegis-cli/         # `aegis` binary (CLI + TUI)
├── docker/                # orchestrator + worker images, Postgres/pgvector schema
├── examples/              # roe.example.yaml, roe.lab.yaml
├── docs/                  # architecture, threat model, RoE reference
├── docker-compose.yml
└── .github/workflows/     # fmt - clippy - test - docker build
```

## Roadmap

| Version | Theme | Content |
| --- | --- | --- |
| **v0.1** | Guardrails & CLI | RoE parser + validator, deterministic scope matcher, tier policy, circuit breaker, evaluation service, TUI, CI. **← you are here** |
| **v0.2** | Docker workers & memory | Transparent guard proxy with DNS pinning, worker dispatch over a job queue, pgvector findings, evidence capture, signed audit log |
| **v0.3** | Multi-agent handoffs | Agent registry, handoff protocol, loop/regression detection wired to the orchestrator, evidence-only reporting (no claim without an artefact) |

Non-goals, stated up front: AEGIS will not ship exploit payloads, will not run
outside a declared window, and will not produce a finding without evidence.

## What is not there yet

Being explicit is cheaper than being wrong:

- no LLM client yet — v0.1 ships the guard and the contract, not the agent;
- the guard is consulted, not yet a mandatory network hop (v0.2);
- no persistence wiring (the schema exists, the writers do not);
- no authentication on the guard API (loopback only);
- code comments are in French; user-facing strings and docs are in English.

## Contributing

Issues and pull requests are welcome — especially adversarial ones. If you can
get an out-of-scope action through the guard, that is a bug worth a CVE-grade
report: see [SECURITY.md](SECURITY.md).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

## License

Apache-2.0 — see [LICENSE](LICENSE).

AEGIS is only to be used on systems you own or are explicitly authorised to
test. The operator remains responsible for the use of this software.
