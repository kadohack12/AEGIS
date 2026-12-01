# The live console

AEGIS runs a mission that proposes, refuses, executes and records. This page
covers the two ways to watch that mission and steer it while it runs: a terminal
chat, and a local web console. Both read the same event stream and both send the
same operator commands, so a session can be followed from either.

Neither surface can grant anything. Chat text reaches the planner prompt; the
guard reads the Rules of Engagement, never the conversation.

## Terminal chat

```bash
aegis mission chat --target http://127.0.0.1:8080/ --mode lab
aegis mission chat --roe examples/roe.lab.yaml --target http://127.0.0.1:8080/
```

The mission starts immediately. Each proposal, each guard decision and each
worker result is printed as it happens, interleaved with what you type:

```console
  agent: LAB-LOCAL on http://127.0.0.1:8080/ — probing the target you gave me
  agent: thinking… (step 2)
  agent: tool worker_shell ["curl", "-sS", "-i", "http://127.0.0.1:8080/admin/"] — look for an admin panel
  HITL · tier 2 needs a human: worker_shell curl -sS -i http://127.0.0.1:8080/admin/
  agent: /approve to run it, /deny to refuse (30s, then a refusal)
> focus on the login form
  operator: focus on the login form
  agent: guidance noted, it applies at the next step: focus on the login form
  agent: tool result worker_shell → HTTP/1.1 200 OK, 1 204 bytes, 0.08s
  agent: idle — nothing more to try unseen; answer with a line, a /command or /abort
```

An `idle` line means the turn is over, not the session: the history, the graph
and the guard stay as they are, and your next line resumes the same
conversation. `/abort` ends it.

A tool call is shown before it is judged, and its result — or the reason it was
refused — is shown after. A refusal is not an error: the model receives it as
the tool's result and is expected to try something else.

A plain line becomes guidance for the planner at the next step. It is flattened
to one line and capped at 200 characters, so it cannot pose as a new section of
the prompt. It still cannot widen the scope: the guard decides on the action, not
on the intent.

| Command | Effect |
| --- | --- |
| `/summary`, `/status` | one-line state: role, steps, refusals, assets, findings |
| `/findings` | the verified findings, one per line |
| `/scope` | the scope exactly as the RoE file defines it |
| `/pause`, `/resume` | stop before the next action, or continue |
| `/approve`, `/deny` | answer the pending Tier 2/3 request |
| `/abort` | stop the mission now |
| `/help` | the list above |

Slash commands are answered from the state the event hub already holds, so they
work even while the mission thread is blocked on an approval.

## Web console

<img src="assets/console.png" alt="The AEGIS console: planner transcript, target graph with endpoints, verified findings with replayable curl, and the guard's audit table." width="900">

```bash
# No RoE file: `lab` synthesises one for a target on your own network.
aegis lab --target http://127.0.0.1:8080/

# A bug-bounty scope, no private ranges.
aegis hunt --scope "*.example.com"

# Explicit engagement.
aegis ui --roe examples/roe.lab.yaml --target http://127.0.0.1:8080/ \
  --listen 127.0.0.1:8788 --audit-log audit.jsonl --token "$(openssl rand -hex 32)"
```

```console
aegis ui — engagement "LAB-LOCAL"
  target  : http://127.0.0.1:8080/
  console : http://127.0.0.1:8788/auth?token=...
  token   : ...  (required on every API call)
  proxy   : 127.0.0.1:41293 (in-process; every worker request goes through it)
  audit   : hash chain, unsigned
```

Opening the printed URL exchanges the token for an `HttpOnly` cookie and
redirects to `/`. Without `--token`, one is generated and printed. If the
requested port is busy the console takes the next free one and says so:

```console
$ aegis lab --target http://127.0.0.1:8080/
port 8788 is busy, using 127.0.0.1:8789 instead
```

The page has four zones, all fed by one `text/event-stream` connection:

- **Planner** — the live transcript: what the agent is thinking (a single
  animated line, replaced at the next event — the state chip reads `agent
  thinking…`, then `waiting for you` at the end of a turn), the tool calls it
  requests with
  their rationale, the guard's decision with its reasons, the tool's result or
  refusal, sanitizer notes, target errors, HITL events and the chat. Text from
  the operator is right-aligned and labelled; everything the agent does is
  left-aligned with a stage label.
- **Approval bar** — appears only when a Tier 2/3 action waits for a human, with
  the tier, the agent, the action and the guard's reasons. Approve and deny are
  the only buttons that can release it. Silence is a refusal: the request times
  out and the mission carries on without the action.
- **Target and findings** — hosts, services and endpoints seen so far, and every
  finding with its severity, replayable `curl` and evidence hash. Report links
  appear when the operator ends the session, after the proxy has landed the
  record of the last answer.
- **Guard and audit** — the proxy's own record, newest first: sequence, time,
  verdict, tier, request, reason, status and the first bytes of the chain hash,
  plus the breaker state and the rate budget.

The console is a local tool, not a service:

- it binds `127.0.0.1` by default; `--listen` can widen it, at your own risk;
- every `/api` call needs the token, checked in constant time;
- the page is served from the binary itself: no CDN, no font, no telemetry, no
  external request at all;
- the token is never written to disk, and the audit trail holds no token.

## One event hub, two surfaces

`crates/aegis-agent/src/event.rs` defines the hub. The mission publishes typed
events; the hub folds each one into a `MissionState` snapshot and fans it out to
every subscriber. Commands travel the other way through a single channel.

```text
planner ─┐                                     ┌─ chat.rs (terminal)
         ├─ MissionEvent ─→ Control ─ fan-out ─┼─ /api/events (SSE)
guard   ─┤   Proposal        ├─ state          └─ /api/session (snapshot)
worker  ─┤   Guard           └─ approvals
hitl    ─┘   Worker, Finding, Chat, HITL, Stopped
```

Consequences worth knowing:

- a reload is not a lost session: `/api/session` returns the current snapshot,
  including the pending approval and the chat history (capped at 200 lines);
- the transcript is live: the snapshot restores the current picture, not the
  full history;
- the state is capped: 200 chat lines, 8 guidance lines, so a long mission
  cannot grow the console's memory without bound.

## HTTP surface

All routes need `Authorization: Bearer <token>` or the `aegis_token` cookie.

| Route | Method | Purpose |
| --- | --- | --- |
| `/auth?token=…` | GET | exchange the token for the cookie, redirect to `/` |
| `/` | GET | the console page (embedded assets) |
| `/api/session` | GET | engagement, scope, state, guard status, report readiness |
| `/api/events` | GET | `text/event-stream` of mission events |
| `/api/chat` | POST | `{"text": "..."}` — guidance or a slash command |
| `/api/control` | POST | `{"action": "pause"\|"resume"\|"abort"}` |
| `/api/approvals/{id}` | POST | `{"decision": "approve"\|"deny"}` |
| `/api/guard/state` | GET | breaker state, rate budget, recent audit lines |
| `/api/report.md`, `/api/report.json` | GET | the report, once the mission has ended |

## What the console does not change

The guard sits between the worker and the network, not between the operator and
the guard. Everything the console can do, the terminal can do, and neither can:

- widen the scope, add a target, or change a method — the RoE file is read once
  at start and the gate decides from it;
- approve on the operator's behalf — a request is resolved by an explicit
  approve, a deny, an abort, or the timeout, and the resolution is published as
  an event;
- hide an action — every request the worker makes still passes the proxy and
  lands in the audit chain, including the ones a human refused.
