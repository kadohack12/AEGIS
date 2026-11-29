# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned

- Transparent guard proxy with DNS pinning (v0.2).
- Worker dispatch over a job queue (v0.2).
- pgvector-backed findings and signed audit log (v0.2).
- Agent registry, handoffs and evidence-only reporting (v0.3).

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
