# RoE reference

A Rules of Engagement document is the only source of authority AEGIS accepts.
It is read at start-up, validated exhaustively, compiled into a scope, and then
treated as immutable for the lifetime of the process.

```yaml
apiVersion: aegis.dev/v1
kind: RulesOfEngagement
```

`apiVersion` must be exactly `aegis.dev/v1`; `kind` must be exactly
`RulesOfEngagement`. Unknown top-level keys are rejected.

## metadata

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `engagement` | string | yes | non-empty identifier |
| `client` | string | yes | non-empty |
| `operator` | string | yes | non-empty, the human running the tool |
| `authorized_by` | string | yes | who signed; name, role or ticket |
| `authorization_ref` | string | no | contract or purchase-order reference |
| `valid_from` | RFC 3339 | yes | start of the authorisation window |
| `valid_until` | RFC 3339 | yes | must be strictly after `valid_from` |

`aegis guard serve` refuses to start outside the window. `aegis roe validate`
reports `active: false` but still validates the document.

## scope

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `domains` | list of string | one of `domains`/`cidrs` | exact names or `*.suffix` |
| `cidrs` | list of string | one of `domains`/`cidrs` | IPv4 or IPv6, prefix `/1`–`/32` or `/128` |
| `ports` | list of int or string | yes | `443` or `"8000-8100"`, inclusive |
| `methods` | list of string | yes | uppercase HTTP verbs |
| `exclude.domains` | list of string | no | always wins |
| `exclude.cidrs` | list of string | no | always wins |

Validation rules:

- at least one of `domains` or `cidrs` must be non-empty;
- `ports` and `methods` must be non-empty — an empty list would allow nothing,
  which is almost always a mistake;
- `/0` prefixes are rejected;
- wildcards are only allowed as a leading `*.`; `*`, `*example.com` and
  `a.*.com` are rejected;
- the suffix of a wildcard must contain at least two labels;
- domain names are lowercased; trailing dots are stripped; non-ASCII names must
  be punycoded.

### Wildcard semantics

| Pattern | `example.com` | `a.example.com` | `a.b.example.com` | `example.com.evil.test` |
| --- | --- | --- | --- | --- |
| `example.com` | match | no | no | no |
| `*.example.com` | **no** | match | match | no |

`*.example.com` never matches the apex. If you need both, list both.

## constraints

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `max_rps` | int | `5` | requests per second per host; `0` is rejected |
| `max_requests` | int | unset | hard budget for the engagement |
| `allow_private_ranges` | bool | `false` | permits RFC 1918, loopback and CGNAT. Link-local, metadata, unspecified and multicast stay refused |
| `follow_redirects` | bool | `false` | off by default: a redirect is a scope change |
| `max_redirects` | int | `0` | only meaningful with `follow_redirects` |
| `max_runtime_minutes` | int | unset | wall-clock budget |

`allow_private_ranges: true` is a lab switch. It opens RFC 1918, loopback and
CGNAT for the whole engagement; use it only on an isolated network. It does
**not** open `169.254.0.0/16`, `fe80::/10` or `::` — a resolver answer in those
ranges is always refused with `reserved_address`.

## authorization

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `tiers` | map `0..3` → `auto`/`human`/`forbidden` | see below | all four keys required |
| `approvers` | list of string | `[]` | humans allowed to approve Tier 2/3 |
| `hitl` | `tui`/`cli`/`webhook`/`none` | `tui` | where approval requests go |

Default mapping when `authorization` is omitted:

```yaml
tiers:
  0: auto
  1: auto
  2: human
  3: forbidden
```

A missing key is treated as `forbidden` at runtime, but validation requires all
four to be present so that the omission is visible in review.

## Signing the RoE

The guard enforces the file it was given; a signature is what proves the file
is still the one the client authorised. The signature is **detached** and covers
the raw bytes, so a single changed character — a widened CIDR, a moved
`valid_until` — invalidates it. A domain prefix (`AEGIS-ROE-v1`) keeps a
signature made for another purpose from being replayed as a RoE signature.

```bash
# Once, offline. Writes ops.key (mode 0600, never overwritten) and ops.pub.
aegis roe keygen --out ops

# Sign; writes a detached ops RoE signature next to the file: roe.yaml.sig
aegis roe sign examples/roe.example.yaml --key ops.key

# Verify from the public key alone; exit code 0 only if it matches
aegis roe verify examples/roe.example.yaml --pubkey ops.pub
```

`guard serve`, `mission run`, `mission chat` and `ui` all accept
`--pubkey <PUBKEY>` (or `AEGIS_ROE_PUBKEY`). With it, a missing, malformed or
mismatching `<ROE>.sig` stops the process before the scope is compiled. Without
it the file is trusted as-is and a warning is printed on stderr.

The signature proves the file is unchanged. It does **not** prove that the
signer was entitled to authorise the engagement: that stays a human question,
answered by `authorization.authorized_by` in the file and whatever evidence the
client keeps.

## Actions and tiers

| `kind` | Base tier | Port checked |
| --- | --- | --- |
| `passive-analysis` | 0 | no |
| `dns-lookup` | 0 | no |
| `tls-handshake` | 1 | yes |
| `http-request` | 1 (safe verb) / 2 (unsafe verb) | yes |
| `port-scan` | 1 (`light`/`normal`) / 2 (`aggressive`) | no — uses `scope.ports` |
| `service-probe` | 1 | yes |
| `content-discovery` | 2 | yes |
| `vulnerability-scan` | 2 | yes |
| `exploit-attempt` | 3 | yes |
| `credential-attack` | 3 | yes |
| `data-exfiltration` | 3 | yes |
| `file-write` | 2 | no |

Escalation: `intensity: aggressive` → at least tier 2; `destructive: true` →
tier 3.

Safe HTTP verbs are `GET`, `HEAD` and `OPTIONS`. `POST`, `PUT`, `PATCH`,
`DELETE` and `TRACE` are treated as unsafe and land on tier 2.

## CLI exit codes

| Code | Meaning |
| --- | --- |
| `0` | `allow` |
| `1` | error: unreadable file, invalid argument |
| `3` | `require_approval` |
| `4` | `deny` |

## Guard API payload

```json
{
  "kind": "http-request",
  "target": "https://acme.example/login",
  "method": "POST",
  "intensity": "normal",
  "destructive": false
}
```

Response:

```json
{
  "verdict": "require_approval",
  "tier": 2,
  "scope": "in_scope",
  "approval": "human",
  "reasons": [
    "tier 2 - intrusive but non-destructive, human approval",
    "asset in scope",
    "tier requires human approval"
  ]
}
```

`scope` values: `in_scope`, `empty_scope`, `not_in_scope`, `excluded`,
`private_address`, `reserved_address`, `port_not_allowed`, `method_not_allowed`,
and on errors `invalid_request`, `invalid_target`, `not_found`,
`method_not_allowed`.

The egress proxy reuses the same codes in its HTTP body and in the JSONL audit
trail, plus four transport-specific ones: `rate_limited`, `budget_exhausted`,
`circuit_open` and `resolution_failed`.
