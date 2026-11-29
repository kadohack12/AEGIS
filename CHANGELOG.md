# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `aegis mission chat`: the mission runs while you watch it, and a typed line
  steers the planner. `/summary`, `/findings`, `/scope`, `/pause`, `/resume`,
  `/approve`, `/deny` and `/abort` are answered from the event hub, so they work
  even while the mission waits for an approval.
- `aegis ui`: a local web console fed by one SSE stream — live transcript,
  approval bar for Tier 2/3 actions, target tree, findings with replayable
  requests, and the proxy's own audit rows with breaker and rate budget. Loopback
  by default, token on every API call, assets embedded in the binary.
- `aegis-agent::event`: a typed event hub shared by both surfaces. It folds
  mission events into a `MissionState` snapshot, fans them out to subscribers,
  and carries operator commands back to the mission.
- `docs/web-ui.md`: the console's zones, its HTTP surface, and what it cannot do.

### Added

- `aegis-core::sign`: the Ed25519 primitives shared by the RoE signature and
  the audit trail, so there is one implementation to audit. `aegis-guard`'s
  `audit::key` re-exports them under its old path.
- `aegis roe keygen | sign | verify`: a detached signature over the raw RoE
  bytes, domain separated with `AEGIS-ROE-v1`.
- `--pubkey` on `guard serve`, `mission run`, `mission chat` and `ui`: the
  process refuses to start unless `<ROE>.sig` verifies. Without the flag the RoE
  is trusted as-is and a warning is printed.

### Security

- Operator chat reaches the planner prompt flattened to a single line and capped
  at 200 characters: it steers the strategy and cannot pose as a new prompt
  section. The guard still decides from the RoE file alone.
- An approval that nobody answers is a refusal, and the resolution is published
  as an event, so the transcript always shows why an action did not run.

- Signed, tamper-evident audit trail. Every proxy decision is now a record in a
  SHA-256 hash chain, optionally signed with Ed25519. A restarted guard resumes
  the chain instead of starting a new one, and refuses to extend a log whose
  tail does not parse.
- `aegis audit keygen`: writes a 32-byte Ed25519 seed with mode 0600 and prints
  the public half, ready to paste into a report.
- `aegis audit verify`: walks a JSONL trail, checks every link, hash and
  signature, and names the first line that no longer adds up. `--pubkey`,
  `--require-signature`, `--expect-count` and `--expect-head` pin what the
  reviewer expects; exit code `5` means "tampered", `1` means "misconfigured".
- `aegis guard serve --audit-key` (or `AEGIS_AUDIT_KEY`) signs every record.
- `docs/audit-log.md`: the record format, the exact hash recipe, what a verified
  trail proves and what it cannot prove.
- Release workflow: builds `aegis` for `x86_64-unknown-linux-gnu`,
  `aarch64-apple-darwin` and `x86_64-apple-darwin`, packs one tarball per
  target and attaches the three archives plus a `SHA256SUMS` file to the
  release. Runnable by hand for an existing tag.

### Added

- `aegis-core::sign`: the Ed25519 primitives shared by the RoE signature and
  the audit trail, so there is one implementation to audit. `aegis-guard`'s
  `audit::key` re-exports them under its old path.
- `aegis roe keygen | sign | verify`: a detached signature over the raw RoE
  bytes, domain separated with `AEGIS-ROE-v1`.
- `--pubkey` on `guard serve`, `mission run`, `mission chat` and `ui`: the
  process refuses to start unless `<ROE>.sig` verifies. Without the flag the RoE
  is trusted as-is and a warning is printed.

### Security

- `ed25519-dalek` 3.0 replaces 2.2, which resolves `curve25519-dalek` 5.1.0 and
  clears RUSTSEC-2026-0620 (a scalar multiplication bug in the AVX-512 backend).
  Signatures are byte-for-byte unchanged, and a test pins one vector so a future
  bump cannot invalidate the audit logs already written.
- `sha2` 0.11 and `getrandom` 0.3 follow the same bump; `getrandom::getrandom`
  became `getrandom::fill`.
- A RoE can now be signed, and every front end that enforces it can be told to
  check the signature before compiling the scope (threat T17).

### Changed

- The audit trail is now one JSON object per line with `seq`, `prev`, `ts_ms`,
  `hash`, `sig` and `key` around the decision, which moved under `entry`. The
  decision fields themselves are unchanged.
- `AuditEntry` is deserialisable and rejects unknown fields, so a line with an
  extra key fails verification instead of being quietly ignored.

### Planned

- Job queue across several workers (v0.4).
- Port-scan and TLS actions in the worker (v0.4).

## [0.3.0] - 2026-11-29

The agent exists, and it is bounded end to end: the mission engine wires the
planner, the deterministic guard, the human approver, the restricted worker,
the sanitizer, the graph, memory and the evidence rule together, and an offline
harness proves the whole path in CI.

### Added

- `aegis-agent::llm`: one `LlmClient` trait over OpenAI, OpenRouter, Ollama,
  vLLM and the Anthropic Messages API, plus a scripted `mock` provider. Keys
  come from the environment only and are redacted from `Debug`.
- `aegis-agent::sanitizer`: privilege-separated extraction. Output is capped at
  256 KiB, control characters stripped, wrapper tags escaped, instruction-like
  spans and role markers neutralised, and only a typed whitelist of facts is
  kept. Cross-origin links are rejected, not promoted. The deterministic parser
  needs no model at all; an LLM extractor is available for pages it cannot read.
- `aegis-agent::graph`: target graph with anchoring — a fact that cannot be tied
  to a known asset is dropped and counted.
- `aegis-agent::planner`: one action per turn, per-role action whitelists, a
  strict JSON contract, bounded retries and `LoopDetector` integration.
- `aegis-agent::memory`: `MemoryStore` with an in-memory implementation and a
  PostgreSQL one. With pgvector, recall uses the HNSW cosine index; without an
  embedding it falls back to `pg_trgm`, so Anthropic-only setups still work.
- `aegis-agent::worker`: the restricted runner. No Docker socket, no process
  spawn, no filesystem; four action kinds; `AEGIS_EGRESS_PROXY` is mandatory, so
  a worker cannot be started without the guard in front of it.
- `aegis-agent::hitl`: approvals that fail closed — the default approver denies
  everything, and a timeout or a closed terminal is a refusal.
- `aegis-agent::evidence` and `aegis-agent::report`: a finding needs a
  replayable request, a sha256 of the body and an `allow` guard decision.
  Reports exist in Markdown and JSON, list what stayed unverified, and state the
  limits of the run.
- `aegis-agent::mission`: the fixed pipeline (gate, human, worker, sanitizer,
  graph, evidence), deterministic role handoffs and named stop conditions.
- `aegis mission` command, `scripts/e2e-mission.sh`, `scripts/fake-target.py` and
  `scripts/mock-mission.json`: a full offline mission in CI, with no token.
- `docs/mission.md`: the pipeline, its guarantees and every environment variable.

### Changed

- The v0.3 database schema ships with the code and is applied from the same
  SQL file the Docker image mounts, so the two cannot drift.
- The README, the architecture note and the roadmap describe v0.3 instead of
  promising it.

## [0.2.0] - 2026-11-29

### Added

- `aegis-guard::proxy`: egress proxy speaking HTTP forward proxying, `CONNECT`
  tunnelling and SOCKS5 `CONNECT`, with one shared decision pipeline for all
  three. The hostname is resolved once, **every** returned address is validated
  against the scope, and the TCP connection is opened to a validated address —
  never to a second lookup (DNS pinning).
- `aegis-guard::ratelimit`: token bucket enforcing `constraints.max_rps` and
  `constraints.max_requests` per proxy, not per connection.
- `aegis-guard::audit`: JSONL audit trail (stdout, stderr, file or discarded)
  with one line per proxied request, allowed or blocked, written before the
  client receives the answer.
- The circuit breaker is now consulted by the proxy, and upstream 5xx responses
  feed it.
- `aegis guard serve` gained `--proxy-listen`, `--socks5-listen` and
  `--audit-log` (path, `stderr` or `none`).
- `docker-compose.e2e.yml`, `tests/fixtures/roe.proxy.yaml` and
  `scripts/e2e-proxy.sh`: a Docker harness proving allowed traffic on the three
  protocols, refusal of the metadata endpoint, of an out-of-scope name and of a
  Tier 2 method, absence of any route without the proxy, and the matching audit
  lines.
- `deny.toml` plus two CI jobs: `cargo deny check` (advisories, licences, bans,
  sources) and the egress e2e harness.

### Changed

- Address classification distinguishes **private** (RFC 1918, loopback, CGNAT)
  from **reserved** (link-local, metadata, unspecified, multicast, broadcast).
  `allow_private_ranges: true` opens the first class only: the metadata endpoint
  is refused even in lab mode.
- The Docker worker sets `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` and lives on
  a network shared with the guard alone; engagement targets sit on a second
  internal network the worker is not attached to.
- All source comments, documentation, example RoE files and CLI strings are in
  English. Commit messages too.
- `SECURITY.md` points at GitHub private advisories instead of a personal email
  address.
- `cargo deny` replaces the "planned" mention in the threat model: the
  supply-chain check now runs on every push.

### Fixed

- The audit directory is created with the runtime UID in the orchestrator image,
  so the named volume is writable by the unprivileged guard.

## [0.1.0] - 2026-11-29

### Added

- `aegis-core`: RoE model (`apiVersion`, `metadata`, `scope`, `constraints`,
  `authorization`), exhaustive validator, strict target parser, loop detector.
- `aegis-guard`: compiled scope matcher (exact domains, `*.suffix` wildcards,
  CIDR, port ranges, HTTP methods, exclusions), tier policy (0–3), circuit
  breaker with injected clock, and an HTTP evaluation service
  (`/healthz`, `/v1/scope`, `/v1/evaluate`).
- `aegis-cli`: `roe validate`, `roe show`, `policy check` (CI exit codes),
  `guard serve`, `tui` (ratatui dashboard with Human-in-the-Loop approval),
  `doctor`.
- Docker: multi-stage orchestrator image, unprivileged worker image,
  `docker-compose.yml` with an internal worker network, loopback-only ports,
  `cap_drop: ALL`, read-only root filesystems.
- Postgres/pgvector schema for findings and the action audit trail.
- Documentation: README, architecture, threat model, RoE reference.
- CI: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`,
  example RoE validation, and both Docker image builds.

### Added

- `aegis-core::sign`: the Ed25519 primitives shared by the RoE signature and
  the audit trail, so there is one implementation to audit. `aegis-guard`'s
  `audit::key` re-exports them under its old path.
- `aegis roe keygen | sign | verify`: a detached signature over the raw RoE
  bytes, domain separated with `AEGIS-ROE-v1`.
- `--pubkey` on `guard serve`, `mission run`, `mission chat` and `ui`: the
  process refuses to start unless `<ROE>.sig` verifies. Without the flag the RoE
  is trusted as-is and a warning is printed.

### Security

- Deny-by-default validation: empty scope, empty ports, empty methods, missing
  tiers, `/0` CIDRs and malformed wildcards are rejected.
- Unknown YAML fields are rejected so a typo cannot widen the perimeter.
- Private, loopback, link-local, CGNAT and reserved addresses are refused unless
  `allow_private_ranges: true` is set explicitly.
- Every malformed request to the guard service returns `deny`.
