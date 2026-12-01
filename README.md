<div align="center">

<img src="docs/assets/banner.jpg" alt="AEGIS — Autonomous security auditing, bounded by scope and authorization." width="720">

[![CI](https://github.com/kadohack12/AEGIS/actions/workflows/ci.yml/badge.svg)](https://github.com/kadohack12/AEGIS/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.84%2B-orange.svg)](rust-toolchain.toml)
[![Status](https://img.shields.io/badge/status-v0.5%20agentic%20mission%20engine-yellow.svg)](#roadmap)

[Why](#why-aegis) · [Security model](#the-security-model) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Mission](#running-a-mission) · [RoE format](#the-rules-of-the-engagement) · [Roadmap](#roadmap)

</div>

---

AEGIS is an orchestration layer for AI-driven security audits. It gives an agent
real tooling, then puts a deterministic guard between that agent and the
network. Every action is checked against a signed **Rules of Engagement** file
before it runs, and the check is plain Rust — not a sentence in a prompt.

```console
$ aegis worker serve &                       # the only process that executes
$ aegis lab --target http://192.168.1.10:8080/
no RoE file: synthesising a `lab` engagement (the guard is unchanged)
console : http://127.0.0.1:8788/?token=…
```

The agent gets a target, a scope and real tools — `http_request`,
`worker_shell`, file reads and writes — and every tool call is judged by the
guard before anything runs. A refusal comes back to the model as text, so it
pivots instead of dying. See [docs/quickstart.md](docs/quickstart.md).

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

Since v0.2 the guard is also the worker's **only network path**. The worker sits
on an `internal` network with no default route and no way to resolve external
names; every HTTP, HTTPS and SOCKS5 client in the worker image is pointed at the
guard's proxy listener. The proxy resolves a name once, validates *every*
returned address against the scope, then connects to the validated address
itself — which is what makes DNS rebinding useless. The orchestrator still uses
`POST /v1/evaluate`, but it is no longer the only check. See
[docs/architecture.md](docs/architecture.md).

### Crates

| Crate | Responsibility |
| --- | --- |
| `aegis-core` | RoE model and validation, action vocabulary, strict target parser, loop detector. No I/O beyond reading the RoE file. |
| `aegis-guard` | Compiled scope, tier policy, circuit breaker, HTTP evaluation service, egress proxy (HTTP/CONNECT/SOCKS5) with DNS pinning, JSONL audit trail. This is the security boundary. |
| `aegis-cli` | `aegis` binary: CLI, TUI dashboard, guard service entrypoint. |

## Quickstart

### CLI (Rust)

```bash
git clone https://github.com/kadohack12/AEGIS.git
cd AEGIS
cargo build --release

# 1. Validate the engagement file and print the compiled perimeter
./target/release/aegis roe validate examples/roe.example.yaml

# 1b. Sign it offline, then make the guard refuse anything unsigned
./target/release/aegis roe keygen --out ops             # ops.key, ops.pub
./target/release/aegis roe sign examples/roe.example.yaml --key ops.key
./target/release/aegis roe verify examples/roe.example.yaml --pubkey ops.pub

# 2. Ask the guard about a single action
./target/release/aegis policy check \
  --roe examples/roe.example.yaml \
  --kind http-request --target https://acme.example/ --method GET

# 3. Same question, machine-readable
./target/release/aegis policy check \
  --roe examples/roe.example.yaml \
  --kind http-request --target https://evil.test/ --json

# 4. Run the guard as a local service (evaluation API + egress proxy)
#    --pubkey makes it refuse to start unless roe.example.yaml.sig verifies
./target/release/aegis guard serve --roe examples/roe.example.yaml --pubkey ops.pub

# 5. Send traffic through the proxy: only what the RoE allows gets out
curl -x http://127.0.0.1:8888 http://acme.example/            # allowed
curl -x http://127.0.0.1:8888 http://169.254.169.254/         # 403 reserved_address
curl -x socks5h://127.0.0.1:1080 https://acme.example/        # SOCKS5, same policy

# 6. Interactive dashboard (Human-in-the-Loop for Tier 2/3)
./target/release/aegis tui --roe examples/roe.example.yaml
```

`aegis policy check` is designed for CI:

| Exit code | Meaning |
| --- | --- |
| `0` | `allow` |
| `3` | `require_approval` |
| `4` | `deny` |
| `1` | error (bad file, bad argument) |

### Running a mission

A mission is the whole pipeline: the planner proposes, the guard decides, a
human answers for Tier 2/3, the worker executes through the proxy, the
sanitizer reduces the output to typed facts, and a finding is stored only if its
evidence verifies.

```bash
# 1. The worker: the only process that runs commands (argv only, no shell).
./target/release/aegis worker serve --workspace /tmp/aegis-workspace &

# 2. Optional: a standalone guard. Without AEGIS_EGRESS_PROXY the mission runs
#    its own in-process proxy; with it, this process is the chokepoint and its
#    trail is the one you archive.
./target/release/aegis guard serve --roe examples/roe.lab.yaml \
  --listen 127.0.0.1:8787 --proxy-listen 127.0.0.1:8888 --audit-log audit.jsonl &
export AEGIS_EGRESS_PROXY=127.0.0.1:8888

# 3. Point the agent at a model. A config file works too:
#    ~/.config/aegis/config.toml, see examples/config.example.toml
export AEGIS_LLM_PROVIDER=openrouter
export AEGIS_LLM_MODEL=anthropic/claude-sonnet-4.5
export AEGIS_LLM_API_KEY=...            # or api_key_env = "…" in the config file

# 4. Run it. Tier 2/3 actions stop and ask on the terminal.
./target/release/aegis mission \
  --target http://127.0.0.1:8080/ --mode lab \
  --sandbox http://127.0.0.1:8789 --max-steps 12 --out reports

# Or skip the RoE file entirely:
./target/release/aegis lab --target http://192.168.1.10:8080/
./target/release/aegis hunt --scope "*.example.com"
```

`--mode` decides how much the engagement allows when there is no RoE file:

| Mode | Private ranges | Tier 2 | Tier 3 | Use it for |
| --- | --- | --- | --- | --- |
| `strict` | refused | human | refused | a first run, or a fragile target |
| `pentest` | refused | auto | human | an ordinary engagement |
| `lab` | allowed | auto | human | a machine you own |

`lab` refuses a public IP literal: it is for an address on your own network, not
a way to scan the internet. For a public domain, use `hunt --scope`.

```console
$ ./target/release/aegis mission --target http://127.0.0.1:8080/ --mode lab \
    --sandbox http://127.0.0.1:8789 --yes --out reports
aegis mission — engagement "LAB-127-0-0-1"
  target  : http://127.0.0.1:8080/
  scope   : cidrs: 127.0.0.1/32; ports: 8080; methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS
  sandbox : http://127.0.0.1:8789
mission   : LAB-127-0-0-1
stopped   : finished
actions   : 4
refusals  : 1
findings  : 2
hosts     : 1
report    : reports/LAB-127-0-0-1.md
machine   : reports/LAB-127-0-0-1.json
```

The offline demo needs no token and no internet access: a fake target, the real
guard proxy and a scripted model. It is what CI runs.

```bash
bash scripts/e2e-mission.sh
```

See [docs/mission.md](docs/mission.md) for the pipeline, the guarantees and every
environment variable.

### Watching and steering a mission

`aegis mission` prints a progress line and asks on the terminal. Two richer
surfaces share the same event stream, and neither of them can grant anything the
guard would refuse:

```bash
# Terminal chat: type to steer the agent, /summary /findings /approve /deny ...
aegis mission chat --target http://127.0.0.1:8080/ --mode lab

# Local web console: live transcript, tool calls, approval bar, findings, audit
aegis lab --target http://127.0.0.1:8080/
aegis hunt --scope "*.example.com"          # bug-bounty scope, no RoE file
```

<img src="docs/assets/console.png" alt="The AEGIS console: the planner's transcript on the left, the target graph and verified findings in the middle, the guard's own audit trail at the bottom, and the state chip reading waiting for you." width="900">

The console binds loopback, serves its page from the binary (no CDN, no
telemetry — the icon comes from the same bytes), and requires a token on every
API call. A Tier 2/3 action waits for an explicit approve or deny, and silence
is a refusal. The shot above is the offline demo target: four requests, two
verified findings, every replayable. See [docs/web-ui.md](docs/web-ui.md).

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
- the worker sits on an `internal` network with **no Internet route** and cannot
  resolve external names, so the guard proxy is its only way out;
- engagement targets live on a second internal network that the worker is not
  attached to: there is no route, not even a refused one;
- the guard appends every proxied request to `audit.jsonl` (volume `audit`),
  allowed or blocked, before the client sees the answer;
- `read_only` root filesystems, `cap_drop: ALL`, `no-new-privileges`, non-root
  UIDs (10001/10002), PID and memory limits;
- the RoE is mounted read-only — the guard never writes to its own mandate.

Reproduce the isolation yourself:

```console
$ docker compose exec -T worker curl -s -m 5 --noproxy '*' https://example.com
curl: (6) Could not resolve host: example.com

$ docker compose exec -T worker curl -s -m 5 --noproxy '*' http://1.1.1.1
curl: (7) Failed to connect to 1.1.1.1 port 80

# The same request through the guard is answered, and refused when out of scope
$ docker compose exec -T worker curl -s -x http://guard:8888 https://example.com
{"verdict":"deny","code":"not_in_scope","status":403}

$ docker compose exec -T worker grep CapEff /proc/self/status
CapEff: 0000000000000000
```

### Guard API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | liveness + engagement name |
| `GET` | `/v1/scope` | compiled perimeter (domains, CIDRs, ports, methods, exclusions) |
| `POST` | `/v1/evaluate` | `{kind, target, method?, intensity?, destructive?}` → `{verdict, tier, scope, approval, reasons}` |

There is no authentication on this API, which is why it binds to loopback. Do
not expose it.

### Egress proxy

`aegis guard serve` also starts two listeners:

| Listener | Flag | Default | Protocols |
| --- | --- | --- | --- |
| proxy | `--proxy-listen` | `127.0.0.1:8888` | HTTP forward proxy, `CONNECT` tunnels |
| socks5 | `--socks5-listen` | `127.0.0.1:1080` | SOCKS5 `CONNECT` (no auth, no UDP) |

Pass `none` to disable one. `--audit-log` accepts a path, `stderr` or `none`.

Every request, whatever the protocol, goes through the same pipeline:

1. the request becomes an `Action` and is assessed by the policy engine (scope,
   tier, approval);
2. the global circuit breaker and the shared rate limiter are consulted — the
   `max_rps` ceiling is enforced per proxy, not per client, so one agent cannot
   multiply its budget by opening more connections;
3. the hostname is resolved **once**, every returned address is checked against
   the scope, and the TCP connection is opened to one of those addresses. A
   second lookup never happens, so a rebinding resolver cannot swap the address
   between the check and the connection;
4. the outcome is appended to the audit trail before the client sees it.

```json
{"seq":1,"prev":"0000000000000000000000000000000000000000000000000000000000000000",
 "ts_ms":1795947395695,
 "entry":{"ts_ms":1795947395695,"engagement":"LOCAL-PROXY","protocol":"http",
          "method":"GET","host":"localhost","port":9000,"resolved":["127.0.0.1:9000"],
          "tier":1,"verdict":"allow","code":"in_scope","status":200,
          "bytes_up":97,"bytes_down":198,"duration_ms":1},
 "hash":"9d0f…","sig":"4a1c…","key":"eb40…"}
```

`scripts/e2e-proxy.sh` proves all of this inside Docker: allowed traffic on the
three protocols, refused metadata endpoint, refused out-of-scope name, refused
Tier 2 method, no route without the proxy, and the matching audit lines.

### Signed audit trail

Each line above is a record in a SHA-256 hash chain, and each record can carry
an Ed25519 signature over its own hash. A reviewer needs one command and one
public key to check that nothing was edited, removed or reordered:

```bash
aegis audit keygen --out engagement.key          # secret half, mode 0600
aegis guard serve --roe engagement.yaml --audit-log audit.jsonl \
                  --audit-key engagement.key      # every record signed

aegis audit verify --log audit.jsonl --pubkey <hex> --require-signature
# records   : 42
# signed    : 42/42
# head      : f36a97e8…
# status    : verified
```

An edited record, a deleted one, a swapped pair or a re-hashed rewrite all fail
with the line number and exit code `5`. A truncated tail is caught by quoting
the head hash: `--expect-head f36a97e8… --expect-count 42`.

The format, the exact hash recipe and the limits of what this proves are in
[docs/audit-log.md](docs/audit-log.md).

## The Rules of Engagement

One file, signed by a human, listing exactly what is allowed. Unknown fields are
rejected: a typo cannot silently widen the perimeter.

```yaml
apiVersion: aegis.dev/v1
kind: RulesOfEngagement

metadata:
  engagement: ACME-EXTERNAL-Q4
  client: ACME Corp
  operator: secops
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
  approvers: [secops]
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
│   ├── aegis-agent/       # planner, sanitizer, memory, worker, mission, evidence
│   └── aegis-cli/         # `aegis` binary (CLI + TUI)
├── docker/                # orchestrator + worker images, Postgres/pgvector schema
├── examples/              # roe.example.yaml, roe.lab.yaml
├── docs/                  # architecture, mission, audit log, threat model, RoE
├── tests/fixtures/        # RoE used by the Docker e2e harness
├── scripts/e2e-proxy.sh   # end-to-end proof of the egress proxy
├── scripts/e2e-mission.sh # offline mission + signed trail, tamper checks
├── deny.toml              # cargo-deny policy (advisories, licences, sources)
├── docker-compose.yml
├── docker-compose.e2e.yml
├── .github/workflows/     # fmt - clippy - test - deny - e2e - docker - release
└── crates/aegis-cli/tests/# CLI contract tests (audit keygen / verify)
```

## Roadmap

| Version | Theme | Content |
| --- | --- | --- |
| **v0.1** | Guardrails & CLI | RoE parser + validator, deterministic scope matcher, tier policy, circuit breaker, evaluation service, TUI, CI. |
| **v0.2** | Egress proxy | HTTP/CONNECT/SOCKS5 proxy with DNS pinning and per-address validation, global rate limiter, JSONL audit trail, Docker e2e proof, `cargo deny` in CI. |
| **v0.3** | Agent & mission | Provider-agnostic LLM client, prompt-injection sanitizer, target graph, role-scoped planner, pgvector memory, restricted worker, HITL approvals, verified-only evidence, Markdown/JSON reports, offline mission e2e. **← you are here** |
| **v0.4** | Dispatch & scale | Signed audit trail ✅, job queue across several workers, port-scan and TLS actions, agent registry |

Non-goals, stated up front: AEGIS will not ship exploit payloads, will not run
outside a declared window, and will not produce a finding without evidence.

## What is not there yet

Being explicit is cheaper than being wrong:

- the worker only executes HTTP-shaped actions (`http-request`,
  `content-discovery`, `service-probe`, `tls-handshake`); port scanning,
  exploitation and credential attacks are refused, not faked;
- the proxy enforces the scope for anything that speaks HTTP or SOCKS5; a raw
  TCP client written by an agent is stopped by the network topology (no route),
  not by the policy engine, so it gets no audit line;
- TLS traffic is tunnelled, not inspected: the proxy decides *where* a connection
  goes, not what it contains;
- the mission runs one action at a time on a single worker: no job queue yet,
  and no resumption after a crash (the graph is persisted, the transcript is
  not);
- findings are verified structurally (replayable request, body hash, allow
  decision), not re-executed automatically;
- no authentication on the guard API (loopback only).

## Contributing

Issues and pull requests are welcome — especially adversarial ones. If you can
get an out-of-scope action through the guard, that is a bug worth a CVE-grade
report: see [SECURITY.md](SECURITY.md).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check          # advisories, licences, banned crates, sources
bash scripts/e2e-mission.sh # offline mission, no token needed; ~5 seconds
bash scripts/e2e-proxy.sh   # needs Docker; ~3 minutes
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

## License

Apache-2.0 — see [LICENSE](LICENSE).

AEGIS is only to be used on systems you own or are explicitly authorised to
test. The operator remains responsible for the use of this software.
