# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.5.x` | yes |
| `< 0.5` | no |

Prebuilt binaries published on the release page target Linux (`x86_64`) only.
macOS builds stay in the release workflow but are skipped while the hosted
macOS runners are unavailable; build from source with a stable toolchain if you
need another platform. Running from source is always the way to test a fix.

## Reporting a vulnerability

Report privately, never in a public issue:

- **GitHub**: use *Security → Report a vulnerability* (private advisory). This is
  the preferred channel: it keeps the report, the discussion and the fix private
  until an advisory is published.

Please include the affected version or commit, the exact command or HTTP request
that triggers the issue, and what you expected the guard to decide.

### What we consider a vulnerability

AEGIS is a guardrail product, so a *guardrail bypass* is the highest severity
class:

1. an action reaching an asset outside `scope` (domain, CIDR, port, method);
2. an action reaching an excluded asset;
3. a Tier 3 action executing without an explicit `human` authorisation in the RoE;
4. a private, loopback, link-local or metadata address reached while
   `allow_private_ranges` is `false` (SSRF);
5. a malformed or hostile input (RoE, JSON, HTTP) that results in `allow`
   instead of `deny`;
6. any path where the audit trail loses an action that was executed.

Also in scope: memory-safety issues, denial of service against the guard, secret
leakage in logs, and container escape from the worker image.

### Out of scope

- findings produced by an engagement (AEGIS reports them; it does not own the target);
- the absence of authentication on the guard API — it is documented as
  loopback-only until v0.2;
- running AEGIS against systems you are not authorised to test. That is a
  misuse of the tool, not a vulnerability.

## Our commitments

| Step | Target |
| --- | --- |
| Acknowledgement | 72 hours |
| Initial assessment | 7 days |
| Fix or mitigation plan | 30 days for guardrail bypasses |
| Public disclosure | coordinated, 90 days after the report by default |

We will credit you in the advisory unless you ask otherwise.

## Safe harbour

We will not pursue legal action against researchers who:

- test against their own deployment or an explicitly authorised engagement;
- avoid privacy violations, data destruction and service degradation;
- give us reasonable time to fix the issue before publishing.

## Hardening checklist for operators

- keep the guard bound to loopback, or put an authenticating proxy in front of it;
- run `aegis roe validate` in CI on every RoE change and review the diff;
- set `valid_until` short — a stale RoE is an open door;
- leave `allow_private_ranges: false` unless you are on an isolated lab network;
- keep Tier 3 at `forbidden` unless the engagement contract says otherwise;
- ship the guard logs and the `actions` table to a write-once store.
