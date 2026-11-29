# Contributing to AEGIS

Thanks for taking the time. This project has one non-negotiable rule:

> **No capability lands without a deterministic check and a test that proves it.**

## Getting started

```bash
git clone https://github.com/kadohack12/AEGIS.git
cd AEGIS
cargo build
cargo test --workspace
```

Requirements: Rust 1.84 or newer (`rust-toolchain.toml` pins the channel), and
Docker only if you touch the images.

## Before you open a pull request

Run the same gates as CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All three must pass. A pull request that fails clippy will not be reviewed.

## Design rules

1. **Guardrails are code, not prose.** A rule that only exists in a prompt or a
   README is not a guardrail.
2. **Fail closed.** Every new branch that can answer "can this run?" must default
   to `deny` on error, ambiguity or missing data.
3. **Deny by default in the schema.** New RoE fields are optional and restrictive;
   nothing becomes permissive by omission.
4. **Monotonic escalation.** New heuristics may raise a tier, never lower one.
5. **No silent widening.** Never normalise an ambiguous input into something
   broader — reject it.
6. **Evidence or it did not happen.** Findings need an artefact: a request, a
   response, a hash, a timestamp.

## Adding an action kind

1. Add the variant to `ActionKind` in `crates/aegis-core/src/action.rs`, plus its
   `as_str` and `ALL` entry.
2. Map it to a tier in `classify()` in `crates/aegis-guard/src/policy.rs`.
3. Decide whether it requires a port check (`requires_port_check`).
4. Add table-driven tests: in-scope allow, out-of-scope deny, tier escalation.
5. Update `docs/roe-reference.md` and the README tier table.

## Tests

- Unit tests live next to the code they cover.
- Guard tests must include the negative case: a test that only shows the happy
  path proves nothing about a security boundary.
- Prefer real code paths. Mocks are acceptable only for network I/O that cannot
  be made deterministic.
- Determinism matters: the circuit breaker takes an injected clock, keep it that
  way.

## Commit and PR style

- [Conventional Commits](https://www.conventionalcommits.org/): `feat(guard): …`,
  `fix(core): …`, `docs: …`, `test: …`, `chore: …`.
- One logical change per pull request. Refactors and features in separate PRs.
- Describe *why* in the body, and show the decision before/after for anything
  that touches the guard.
- Do not add a `Co-authored-by` trailer unless your co-author is a human who
  reviewed the work.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Code of conduct

Be precise, be kind, argue with evidence. Harassment or gatekeeping gets you
removed from the project.
