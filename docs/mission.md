# The mission pipeline

A mission is one bounded run of the agent against one target. This page states
what happens, in what order, and what each step guarantees. If any of it is
wrong, the code is the bug.

## Order of operations

The agent is conversational: it is given a target, a scope summary, a set of
tools and the history of what it already did. It answers either with prose or
with tool calls. A tool call is a *request*, never an execution.

A prose answer means "nothing more to try right now". In a one-shot run
(`aegis mission run`) that ends the mission; in an interactive front end
(`aegis mission chat`, `aegis lab`, `aegis hunt`) it ends the *turn*: the
mission publishes `idle`, keeps its history, and waits for the operator.

Local models are not reliable about the `tool_calls` field: Qwen and Llama
routinely paste the call into the prose, as a bare JSON object or inside a
`<tool_call>` block. `llm::inline` rescues those calls — the object is removed
from the text and the turn is treated as a tool turn — so a call is never lost
just because the provider did not encode it.

The exchange itself is also evidence: once an `http_request` gets a status line,
the host, the port and the endpoint are recorded in the graph even if the body
is a JSON API the heuristic extractor cannot read.

```text
model ──tool call──▶ guard ──decision──▶ human ──approval──▶ sandbox ──argv──▶ worker
  ▲                                                                              │
  └──────────────────────── result, sanitized ───────────────────────────────────┘
```

Nothing reorders these steps. Concretely, for every tool call:

1. **The model asks.** `http_request`, `worker_shell`, `worker_read_file`,
   `worker_write_file` or `record_finding`. Arguments that do not match the
   tool's JSON schema are rejected and the model is told why, once per call.
2. **The guard decides.** `http_request` becomes an `aegis_core::Action` and goes
   through `PolicyEngine::assess`; `worker_shell` is parsed by
   `aegis_core::shell::analyse_command` — no shell, no metacharacters, an
   allow-list of programs, and every URL, `host:port` and `-p` port checked
   against the same scope — then through `PolicyEngine::assess_command`. A
   refusal is final: nothing reaches the sandbox, and the reason is returned to
   the model as the tool's result.
3. **A human decides, for Tier 2 and 3.** The mission blocks. Silence,
   a closed terminal or a timeout all mean *refuse*.
4. **The sandbox executes.** `worker_shell` and the file tools go over HTTP to
   `aegis worker serve`, which runs the argv vector with no shell, in one
   directory, with a timeout and a capped output. `http_request` goes through
   `AEGIS_EGRESS_PROXY`, and a worker without a proxy refuses to start.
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
- the loop detector, when the same tool call repeats too often;
- the operator answering `abort`;
- the model answering with prose and no tool call — that is the agent saying it
  is done, and it ends the mission in `mission run`; an interactive session goes
  `idle` instead and resumes on the operator's next line;
- the model erroring twice in a row (a bad key, an unreachable endpoint).

Every stop is named in the report (`stopped: max_steps`, `loop_broken`,
`aborted`, `finished`, `model_error`), because a mission that ends without saying
why is not auditable.

**A transport failure is not a stop.** A refused connection, a timeout or a TLS
error on a target is what a closed port looks like; it is recorded as an
observation and fed back to the model, which is expected to pivot. Ending the run
there — as 0.4 did after three of them — made a scan of a host with one open port
out of five look like a broken tool.

## The first action

Before the model is asked anything, the session sends one `GET` to the target the
operator typed, with the exact scheme, host and port. That request goes through
the guard like any other. It exists because a model that starts from "audit this
host" will guess `https://host/` and burn a step on a port that was never open;
the operator already said which port they meant.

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
| `AEGIS_EGRESS_PROXY` | `host:port` of an **external** guard proxy. Unset, the mission starts its own in-process proxy; set, that process is the chokepoint and its audit trail is the one to archive |
| `AEGIS_WORKER_TIMEOUT_SECS` | per-action timeout, 1–600, default 30 |
| `AEGIS_WORKER_MAX_OUTPUT_BYTES` | worker output cap, 1 KiB–256 KiB |
| `AEGIS_LLM_PROVIDER` | `openai`, `openrouter`, `ollama`, `anthropic`, `mock` |
| `AEGIS_LLM_MODEL` | model name; required for every provider but `mock` |
| `AEGIS_LLM_API_KEY` | key, environment only; never read from a file |
| `AEGIS_LLM_BASE_URL` | override the endpoint (vLLM, a proxy, a gateway) |
| `AEGIS_LLM_TIMEOUT_SECS`, `AEGIS_LLM_MAX_TOKENS` | request bounds |
| `AEGIS_LLM_MOCK_SCRIPT` | for `mock`: a JSON array of replies, or `@file`. An entry is a string (prose) or `{"content": …, "tool_calls": […]}` |
| `AEGIS_SANDBOX_URL` | `http://host:port` of `aegis worker serve`; unset disables the shell tools |
| `AEGIS_SANDBOX_TOKEN` | bearer token the worker requires |
| `AEGIS_SANDBOX_PROXY` | proxy the worker exports to every command it runs |
| `AEGIS_CONFIG` | config file to load instead of `~/.config/aegis/config.toml` |
| `AEGIS_DATABASE_URL` | PostgreSQL + pgvector DSN; in-memory store when unset |

## Command

```console
aegis mission --target TARGET [--mode strict|pentest|lab] [--sandbox URL]
              [--max-steps N] [--out DIR] [--yes] [--approval-timeout SECS]
aegis mission --roe ROE --target TARGET     # explicit engagement
```

| Flag | Effect |
| --- | --- |
| `--roe` | the engagement that bounds every decision; optional |
| `--mode` | `strict`, `pentest` or `lab`; synthesises an engagement when there is no `--roe` |
| `--scope` | in-scope pattern (`*.example.com`) instead of, or with, `--target` |
| `--sandbox` | worker URL; without it the shell tools are not offered |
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
