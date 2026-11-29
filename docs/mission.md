# The mission pipeline

A mission is one bounded run of the agent against one target. This page states
what happens, in what order, and what each step guarantees. If any of it is
wrong, the code is the bug.

## Order of operations

```text
planner  ──proposal──▶  guard  ──decision──▶  human  ──approval──▶  worker
                                                                      │
                                                                      ▼
report  ◀──evidence──  memory  ◀──facts──  sanitizer  ◀──────── tool output
```

Nothing reorders these steps. Concretely, for every proposed action:

1. **The model proposes.** It emits one JSON object, parsed into
   `aegis_core::Action`. Free-form text, several actions in one reply, or an
   unknown kind is rejected; the planner retries a bounded number of times.
2. **The guard decides.** `aegis_guard::PolicyEngine::assess` checks the scope,
   the port, the method and the tier. A refusal is final: the action is never
   sent to the worker, and the reason is fed back to the planner.
3. **A human decides, for Tier 2 and 3.** The mission blocks. Silence,
   a closed terminal or a timeout all mean *refuse*.
4. **The worker executes.** Only through `AEGIS_EGRESS_PROXY`. A worker without
   a proxy refuses to start, so there is no direct-egress path.
5. **The sanitizer reads the output.** It is truncated, control characters are
   stripped, wrapper tags escaped, instruction-like spans neutralised, and the
   result reduced to typed facts (hosts, services, endpoints, technologies,
   anomalies). Links pointing outside the observed origin are dropped.
6. **The graph absorbs the facts.** A fact that cannot be anchored to an asset
   already in the graph is discarded and counted.
7. **Evidence is built, then verified.** A finding is stored only if the bundle
   carries a replayable request, a sha256 of the body, and an `allow` guard
   decision.

The model never sees raw output, and the sanitizer never sees the model. A
compromise of either one does not grant the other any capability.

## Guarantees

| Guarantee | Where it is enforced |
| --- | --- |
| No action outside the RoE | `aegis-guard::policy`, before the worker is called |
| No traffic without the proxy | `RunnerConfig::from_env` fails when `AEGIS_EGRESS_PROXY` is unset |
| No unbounded output | worker cap (256 KiB) then sanitizer cap, both applied before the model |
| No finding without proof | `EvidenceBundle::verify` inside `Finding::to_record` |
| No prompt-injection shortcut | instruction spans neutralised; facts validated against a typed whitelist |
| No silent failure | refusals, transport errors and unverified observations all reach the report |

## Stop conditions

The mission stops on the first of:

- the step budget (`--max-steps`, default 12);
- the loop detector (`LoopDetector` in `aegis-core`), when the same action
  signature repeats too often;
- three consecutive transport failures;
- the operator answering `abort`;
- a model that cannot produce a valid proposal after its retries.

Every stop is named in the report (`stopped: max_steps`, `loop_broken`,
`too_many_errors`, `aborted`, `invalid_proposals`, `model_error`), because a
mission that ends without saying why is not auditable.

## Roles and handoffs

Three roles exist, each with its own action whitelist and its own system prompt:

| Role | May propose |
| --- | --- |
| `recon` | `http-request`, `service-probe`, `tls-handshake`, `content-discovery` |
| `audit` | the above plus `vulnerability-scan` (refused by the worker in this build) |
| `verifier` | read-only requests to confirm an observation |

Handoffs are deterministic, not model-driven:

- `recon → audit` once the graph holds an endpoint or a second host;
- `audit → verifier` once a finding exists;
- every handoff resets the loop detector, because a new role legitimately looks
  at the same asset again.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `AEGIS_EGRESS_PROXY` | `host:port` of the guard proxy. **Required.** |
| `AEGIS_WORKER_TIMEOUT_SECS` | per-action timeout, 1–600, default 30 |
| `AEGIS_WORKER_MAX_OUTPUT_BYTES` | worker output cap, 1 KiB–256 KiB |
| `AEGIS_LLM_PROVIDER` | `openai`, `openrouter`, `ollama`, `anthropic`, `mock` |
| `AEGIS_LLM_MODEL` | model name; required for every provider but `mock` |
| `AEGIS_LLM_API_KEY` | key, environment only; never read from a file |
| `AEGIS_LLM_BASE_URL` | override the endpoint (vLLM, a proxy, a gateway) |
| `AEGIS_LLM_TIMEOUT_SECS`, `AEGIS_LLM_MAX_TOKENS` | request bounds |
| `AEGIS_LLM_MOCK_SCRIPT` | for `mock`: a JSON array of replies, or `@file` |
| `AEGIS_DATABASE_URL` | PostgreSQL + pgvector DSN; in-memory store when unset |

## Command

```console
aegis mission --roe ROE --target TARGET [--max-steps N] [--out DIR] [--yes]
              [--approval-timeout SECS] [--llm-extraction]
```

| Flag | Effect |
| --- | --- |
| `--roe` | the engagement that bounds every decision |
| `--target` | the asset to start from; it must be inside the compiled scope |
| `--max-steps` | hard budget on actions, default 12 |
| `--out` | where the Markdown and JSON reports are written |
| `--yes` | approve every human-gated action without asking. Rehearsal only |
| `--approval-timeout` | seconds before an unanswered prompt becomes a refusal |
| `--llm-extraction` | use the model for extraction instead of the deterministic parser |

## Report format

Two files are written, one Markdown for humans and one JSON for pipelines. Both
contain only verified findings; anything else is listed under *Not verified*.

````markdown
### 1. [high] passwd-style file content in the response — `127.0.0.1`

Reproduce:

```bash
curl -sS -i -X GET 'http://127.0.0.1:8080/files' -H 'accept: */*'
```

- observed: 2026-11-29T14:06:57Z — HTTP 200 (151 bytes, sha256 `52568a08…`)
- guard: verdict `allow`, scope `in_scope`, audit #2
- sanitizer: deterministic mode, 0 injection marker(s), truncated: false
````

The hash lets a reviewer check that the excerpt came from the body that was
actually served; the audit number links the finding to the proxy's JSONL trail.

## The offline demo

`scripts/e2e-mission.sh` runs the whole thing with no token and no internet:

1. `scripts/fake-target.py` serves an open directory listing (with an injected
   instruction) and a passwd-style file;
2. `aegis guard serve` provides the egress proxy and the audit trail;
3. `AEGIS_LLM_PROVIDER=mock` replays `scripts/mock-mission.json`;
4. the script asserts two verified findings, a replay command and a neutralised
   injection marker in the report.

That harness is a CI job, so a regression in the pipeline fails the build.
