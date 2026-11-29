# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned

- Worker dispatch over a job queue (v0.3).
- pgvector-backed findings and signed audit log (v0.3).
- Agent registry, handoffs and evidence-only reporting (v0.4).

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

### Security

- Deny-by-default validation: empty scope, empty ports, empty methods, missing
  tiers, `/0` CIDRs and malformed wildcards are rejected.
- Unknown YAML fields are rejected so a typo cannot widen the perimeter.
- Private, loopback, link-local, CGNAT and reserved addresses are refused unless
  `allow_private_ranges: true` is set explicitly.
- Every malformed request to the guard service returns `deny`.
