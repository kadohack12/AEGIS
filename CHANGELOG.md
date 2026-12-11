# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

A run against `http://192.168.100.1/` with Ollama and `qwen2.5-coder:7b` — a
local model, a real device, no demo — showed that the agent gave up after one
sentence, that the console kept a stale approval banner, and that a target with
an unparseable body left the graph at zero. This fixes all of it; the guard is
untouched.

### Added

- `llm::inline`: a provider-agnostic rescue for models that put their tool call
  in the prose instead of the `tool_calls` field. A bare JSON object and a
  `<tool_call>…</tool_call>` block are both accepted, the matched span is
  removed from the text, and the turn becomes a tool turn. Calls naming a tool
  that is not offered stay prose. Without it a Qwen or Llama run through Ollama
  never executed anything.
- `MissionEvent::Idle` plus `MissionConfig::interactive`: the end of a turn is
  now distinct from the end of a session. `mission chat`, `lab` and `hunt` keep
  the history, the graph and the guard, publish `idle` and resume on the next
  operator line; `mission run` still ends on a prose answer.
- `sanitizer::request_facts`: the exchange itself feeds the graph. An
  `http_request` that got a status line records its host, port and endpoint even
  when the body is a JSON API, an image or an empty `204` the extractor cannot
  read.
- `Proxy::drain`, called before the report is built: a handler writes its audit
  record after the client has the bytes, so a mission that stopped on the spot
  could exit before that write and lose the last entry.
- The console serves its own icon (`assets/favicon.png`, the shield at 64 px,
  `include_bytes!`), so a tab is recognisable without a request leaving the
  machine. Like every other route it needs the token or the cookie.
- Branding in the docs: `docs/assets/banner.jpg`, `docs/assets/logo.jpg`, and a
  real console capture (`docs/assets/console.png`) referenced by the README and
  `docs/web-ui.md`.

### Fixed

- The approval banner could never disappear: the panels set `display`, which
  beats the user-agent rule for `hidden`. The operator saw "tier 2 approval
  required" for the rest of the session.
- The banner also appeared while no approval was pending, during the model call.
  It is now hidden as soon as the request is resolved, and the state chip reads
  `agent thinking…` or `waiting for you`.
- The console duplicated itself: a snapshot is the whole state at the moment it
  is sent, but the page appended it to what was already on screen. A reconnect
  — or any Pause/Resume/Abort button, which refreshes the session — painted a
  second copy of the transcript and of every finding. The snapshot now repaints.
- The same proof appeared twice: the bootstrap request and the model's own first
  call hit the same URL, and the two identical observations became two findings
  with the same evidence hash. Same asset, same anomaly, same bytes is one
  finding.
- `model_error` said nothing. A mission that stopped because the model timed out,
  returned a 404 for an unknown model or refused the API key showed the same
  seven letters in the console, the chat and the web transcript. The stop now
  carries the provider's own words (`model_error: model unavailable: provider
  returned 404: …`) while `as_str()` keeps the machine-readable slug.
- An 85 KB page could not flood the prompt, but a long session could: the
  conversation kept 48 messages and a tool result carries a 4000-character
  excerpt, so forty pages filled a context a 7B model cannot hold. The history
  now also respects a 16 000-character budget, dropping the oldest exchanges in
  call/result pairs.

### Changed

- The release workflow no longer loses a whole release when one platform leg is
  cancelled: `attach to the release` runs regardless, warns with the name of each
  target that produced no archive, and fails only when nothing was built. A
  cancelled macOS job (exhausted runner quota) used to skip the upload of the
  Linux archive that had built and passed its smoke test.

### Security

- `serde_json` 1.0.157, `serde` 1.0.230 and `sha2` 0.11.3. The lock carried
  `serde_json` 1.0.154, which RUSTSEC-2026-0649, -0650 and -0659 flag, and four
  yanked crates (`serde`, `serde_core`, `serde_derive` 1.0.229 and `sha2`
  0.11.2) that turned `cargo deny` red on `main`. `pin-project-lite` jumped to
  0.2.19, the only version of the line still on the registry. No version
  requirement changed: the manifests already allowed every fix.

## [0.5.0] - 2026-12-01

An audit run against a real target exposed four things that made AEGIS unusable
outside a demo: a RoE file had to be written before the first request, the agent
guessed `https://host/` instead of using the port it was given, it could describe
an attack but never run one, and a closed port ended the run. This release fixes
all four without moving the guard.

### Added

- `aegis lab` and `aegis hunt`: a console on a target you own, or on a
  bug-bounty scope, with no RoE file to write. `aegis-core::mode` synthesises an
  engagement — `strict`, `pentest` or `lab` — that is then compiled and enforced
  by the same `PolicyEngine`. `lab` allows private ranges, `hunt` does not, and
  `strict`/`pentest` refuse a target in `10.0.0.0/8` before anything is sent.
- `--mode`, `--scope` and `--sandbox` on `mission`, `mission chat` and `ui`;
  `--roe` is now optional.
- `aegis worker serve`: the worker side as a process. It accepts an **argv
  vector** — never a shell — runs it with `std::process::Command` in one
  workspace directory, under a timeout, with the output capped per stream, and
  requires a bearer token. Shells and launchers (`sh`, `bash`, `env`, `xargs`,
  `sudo`, …) are refused by name even if the orchestrator asks for them, and
  `/workspace` is the only writable root.
- `aegis-agent::sandbox`: `Sandbox` trait, `HttpSandbox` client and `NoSandbox`.
  Without `AEGIS_SANDBOX_URL` the shell tools are not offered to the model at
  all, so there is no half-configured path.
- `aegis-core::shell`: `analyse_command(argv)` — an allow-list of programs, no
  metacharacters, no shell, and every URL, `host:port` and `-p` port extracted
  and checked against the compiled scope. `PolicyEngine::assess_command` applies
  the same tier table as `assess`, so a command and an equivalent `Action` can
  never disagree.
- Tool calling in the model clients: `ToolSpec`, `ToolCall` and `Role::Tool` for
  OpenAI-compatible endpoints and Anthropic (`tool_use` / `tool_result` blocks).
  `AEGIS_LLM_MOCK_SCRIPT` now accepts `{"content": …, "tool_calls": […]}` so CI
  exercises the tool path with no provider.
- `aegis-agent::tools`: the five tools the agent may request — `http_request`,
  `worker_shell`, `worker_read_file`, `worker_write_file`, `record_finding`.
- `~/.config/aegis/config.toml` and a `.env` reader (`aegis-cli::config`): a
  model, defaults and a sandbox URL in one file. An exported variable always
  wins; a key is never printed; an unknown key is a parse error, not a silent
  typo. `aegis doctor` reports what was loaded and what is missing.
- Live UX: `Thinking`, `ToolCall`, `ToolResult` and `TargetError` events reach
  the terminal chat and the web console, so a model turn is visible instead of
  a frozen screen.

### Changed

- **The agent is conversational.** Instead of one JSON object per turn, the
  model gets the target, the scope, the tools and its own history, and answers
  with tool calls or prose. Prose with no tool call ends the run. Tool results,
  including refusals, are fed back, so a blocked action becomes a pivot rather
  than a stop.
- **The operator's target is probed first**, with the exact scheme, host and
  port that were typed, before the model is asked anything.
- **A transport failure is an observation, not a stop.** `TooManyErrors` is
  gone: a refused connection, a timeout or a TLS error is recorded and passed to
  the model, which is expected to try something else.
- `record_finding` attaches to the last response the agent actually received and
  its severity is re-derived from the evidence text; a claim of `critical` does
  not make a finding critical.
- `mission run` now builds its session through `Session`, like `ui` and
  `mission chat`, so the three front ends cannot wire the scope differently.
- The console moves to the next free port when the default one is busy, and
  prints the URL it actually bound.
- `docker/worker.Dockerfile` ships the `aegis` binary and runs
  `aegis worker serve` instead of `sleep infinity`.

### Fixed

- A `.env` or config value can no longer shadow an explicitly exported variable.
- The worker refuses an absolute path outside `/workspace` instead of silently
  remapping it.

## [0.4.0] - 2026-11-29

### Added

- `aegis-agent::event`: a typed event hub shared by both new surfaces. It folds
  mission events into a `MissionState` snapshot, fans them out to subscribers,
  and carries operator commands back to the mission.
- `aegis mission chat`: the mission runs while you watch it, and a typed line
  steers the planner. `/summary`, `/findings`, `/scope`, `/pause`, `/resume`,
  `/approve`, `/deny` and `/abort` are answered from the event hub, so they work
  even while the mission waits for an approval.
- `aegis ui`: a local web console fed by one SSE stream — live transcript,
  approval bar for Tier 2/3 actions, target tree, findings with replayable
  requests, and the proxy's own audit rows with breaker and rate budget. Loopback
  by default, token on every API call, assets embedded in the binary.
- `aegis roe keygen | sign | verify`: a detached Ed25519 signature over the raw
  RoE bytes, domain separated with `AEGIS-ROE-v1`.
- `--pubkey` on `guard serve`, `mission run`, `mission chat` and `ui`: the
  process refuses to start unless `<ROE>.sig` verifies. Without the flag the RoE
  is trusted as-is and a warning is printed.
- `aegis-core::sign`: the key and signature primitives, shared by the RoE
  signature and the audit trail so there is one implementation to audit.
  `aegis-guard`'s `audit::key` re-exports them under its old path.
- Signed, tamper-evident audit trail. Every proxy decision is a record in a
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
- `docs/web-ui.md`: the console's zones, its HTTP surface, and what it cannot do.
- `docs/audit-log.md`: the record format, the exact hash recipe, what a verified
  trail proves and what it cannot prove.
- Release workflow: builds `aegis` for `x86_64-unknown-linux-gnu`,
  `aarch64-apple-darwin` and `x86_64-apple-darwin`, packs one tarball per
  target and attaches the three archives plus a `SHA256SUMS` file to the
  release. Runnable by hand for an existing tag.

### Changed

- The audit trail is now one JSON object per line with `seq`, `prev`, `ts_ms`,
  `hash`, `sig` and `key` around the decision, which moved under `entry`. The
  decision fields themselves are unchanged.
- `AuditEntry` is deserialisable and rejects unknown fields, so a line with an
  extra key fails verification instead of being quietly ignored.

### Security

- Operator chat reaches the planner prompt flattened to a single line and capped
  at 200 characters: it steers the strategy and cannot pose as a new prompt
  section. The guard still decides from the RoE file alone.
- An approval that nobody answers is a refusal, and the resolution is published
  as an event, so the transcript always shows why an action did not run.
- `ed25519-dalek` 3.0 replaces 2.2, which resolves `curve25519-dalek` 5.1.0 and
  clears RUSTSEC-2026-0620 (a scalar multiplication bug in the AVX-512 backend).
  Signatures are byte-for-byte unchanged, and a test pins one vector so a future
  bump cannot invalidate the audit logs already written.
- `sha2` 0.11 and `getrandom` 0.3 follow the same bump; `getrandom::getrandom`
  became `getrandom::fill`.

### Planned

- Job queue across several workers.
- Port-scan and TLS actions in the worker.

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
