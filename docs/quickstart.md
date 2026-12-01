# Quickstart

Three commands, no YAML to write. The guardrails are the same ones described in
[the mission pipeline](mission.md); what changes is how much paperwork stands
between you and the first request.

```console
$ aegis worker serve &            # the process that runs commands
$ aegis lab --target http://192.168.1.10:8080/    # console + agent
$ aegis hunt --scope "*.example.com"              # bug-bounty scope
```

## 1. Tell AEGIS which model to use

Either export the variables:

```console
$ export AEGIS_LLM_PROVIDER=groq
$ export AEGIS_LLM_MODEL=llama-3.3-70b-versatile
$ export AEGIS_LLM_API_KEY=...        # or AEGIS_LLM_BASE_URL for a local Ollama
```

or write `~/.config/aegis/config.toml` once:

```toml
[llm]
provider = "groq"
model = "llama-3.3-70b-versatile"
api_key_env = "GROQ_API"     # reads $GROQ_API, keeps the key out of the file
max_tokens = 4096
temperature = 0.2

[defaults]
mode = "pentest"
max_steps = 20

[sandbox]
url = "http://127.0.0.1:8789"
token_env = "AEGIS_SANDBOX_TOKEN"
```

A `.env` in the working directory is read first. **An exported variable always
wins over both files**, so `AEGIS_LLM_MODEL=… aegis lab …` overrides the file for
one run. `aegis doctor` prints which file was read and which variables are still
missing — never a key.

Copy [`examples/config.example.toml`](../examples/config.example.toml) to start.

## 2. Start the worker

The worker is the only process that executes anything. It takes an **argv
vector** — never a shell — inside one directory, with a timeout and a capped
output.

```console
$ aegis worker serve --workspace /tmp/aegis-workspace
aegis worker — executing argv only, no shell
  listen    : http://127.0.0.1:8789
  workspace : /tmp/aegis-workspace
  proxy     : none (commands reach the network directly)
  token     : 6f0c… (generated)
```

Keep the token: pass it as `AEGIS_SANDBOX_TOKEN`, or set it yourself with
`--token`. Without `--proxy`, commands reach the network directly; with a guard
proxy running, pass `--proxy http://127.0.0.1:8888` so every request is also
recorded by the guard.

For real engagements, run it in a container with no route out except the proxy
([`docker/worker.Dockerfile`](../docker/worker.Dockerfile)):

```console
$ docker compose up -d guard worker
```

## 3. Point it at something you own

```console
$ aegis lab --target http://192.168.1.10:8080/
no RoE file: synthesising a `lab` engagement (the guard is unchanged)
aegis ui — engagement "LAB-192-168-1-10"
  target  : http://192.168.1.10:8080/
  scope   : cidrs: 192.168.1.10/32; ports: 8080; methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS; private ranges: true
  console : http://127.0.0.1:8788/?token=…
```

`lab` is exactly what it says: private ranges allowed, tier 3 still needs a
human, and a **public IP literal is refused** — a mode named `lab` must not
become a way to scan the internet. For a public domain you own, use
`hunt --scope`.

```console
$ aegis hunt --scope "*.example.com"
aegis ui — engagement "HUNT-EXAMPLE-COM"
  scope   : domains: *.example.com; ports: 80, 443; methods: GET, HEAD, POST; private ranges: false
```

`hunt` derives the ports from the scheme, keeps tier 2 unattended and asks for
tier 3. Nothing outside the pattern is reachable: the guard compares the
resolved address, not the string the model typed.

## What you get

- **The operator's target is probed first.** The session forces one request to
  the exact scheme, host and port you typed, before the model is asked anything.
  No guessing 443 when you said 8080.
- **Real tool calls.** The model can request `http_request`, `worker_shell`,
  `worker_read_file`, `worker_write_file` and `record_finding`. Each request is
  judged by the guard first; a refusal comes back to the model as text, so it
  pivots instead of dying.
- **A closed port is an observation.** A refused connection, a timeout or a TLS
  error becomes a line in the transcript and a hint in the next prompt. The run
  no longer stops after three of them.
- **Findings need evidence.** `record_finding` attaches to the last response the
  agent really received; severity is re-derived from the evidence, not taken from
  the model's claim.
- **The console shows what is happening.** Thinking, tool calls and tool results
  stream into the transcript; the port moves to the next free one instead of
  failing.

## When something goes wrong

| Symptom | Cause |
| --- | --- |
| `worker_shell` is never offered | `--sandbox` / `AEGIS_SANDBOX_URL` is unset |
| `401` from the worker | `AEGIS_SANDBOX_TOKEN` does not match `--token` |
| `refusing to listen on 0.0.0.0` | the worker is loopback-only; set `AEGIS_SANDBOX_ALLOW_REMOTE=1` only inside an isolated container |
| `no LLM provider configured` | nothing set `AEGIS_LLM_PROVIDER`; run `aegis doctor` |
| the console moved ports | `8788` was busy; the chosen URL is printed |
| `lab` refuses the target | the address is public; `lab` only allows private ranges |

Everything the console shows is also on the command line: `aegis mission
--target … --mode lab --sandbox …` runs once and writes `reports/<engagement>.md`
and `.json`, `aegis mission chat` does the same with a terminal chat.
