## What changed

<!-- One paragraph. What does this PR make possible or correct? -->

## Why

<!-- The reasoning. For guard changes: what decision changes, before and after. -->

## Guard impact

- [ ] This PR does not change any authorisation decision.
- [ ] This PR changes a decision; the before/after is documented below.
- [ ] This PR adds a new action kind, scope predicate or error path.

```text
before:
after:
```

## Checks

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] New negative-case tests added (deny path, out-of-scope, malformed input)
- [ ] Documentation updated (`README.md`, `docs/`, CHANGELOG)

## Notes for reviewers

<!-- Anything subtle: ordering, locking, DNS resolution, compatibility. -->
