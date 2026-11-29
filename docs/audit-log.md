# The signed audit trail

Every decision the egress proxy makes lands in one JSONL file. This page says
what a line contains, what `aegis audit verify` proves, and what it cannot
prove. If the code and this page disagree, the code is the bug.

## Why a chain and a signature

A log file that anyone can edit is not evidence. AEGIS uses two layers, because
each one catches something the other cannot:

| Layer | Catches | Misses |
| --- | --- | --- |
| SHA-256 hash chain | an edited line, a deleted line, a swapped pair, an inserted line | a rewrite of the *whole* file by someone who recomputes every hash |
| Ed25519 signature per record | exactly that rewrite, as long as the private key stayed off the machine | nothing, if the key leaks |
| Head hash quoted elsewhere (`--expect-head`) | a truncated tail, which the chain alone cannot see | a truncated tail nobody ever quoted |

The chain is on by default. The signature is on when `--audit-key` is passed.

## One line, one decision

```json
{"seq":1,
 "prev":"0000000000000000000000000000000000000000000000000000000000000000",
 "ts_ms":1795967059437,
 "entry":{"ts_ms":1795967059437,"engagement":"LAB-LOCAL","protocol":"http",
          "method":"GET","host":"127.0.0.1","port":8080,"resolved":["127.0.0.1:8080"],
          "tier":1,"verdict":"allow","code":"in_scope","status":200,
          "bytes_up":97,"bytes_down":198,"duration_ms":1},
 "hash":"627725fcd8dd0ffdb7b147323ba446c96841c34d20e8a78c0acb930a49a5e980",
 "sig":"6a98c56938541855cfbff4d346de8bbd3ffbebd0ae760705bf4d062d53ca6325f…",
 "key":"eb40a1050686478df7d6716c589106bfc6109c9a6cb0d591a1534af65f488728"}
```

| Field | Meaning |
| --- | --- |
| `seq` | 1-based position. A gap or a repeat is a broken chain. |
| `prev` | hash of the previous record, or 64 zeros for the first one. |
| `ts_ms` | when the line was written, not when the request was decided. |
| `entry` | the decision itself: target, tier, verdict, reason code, traffic. |
| `hash` | see below. |
| `sig` | Ed25519 signature over the **32 raw bytes** of `hash`, hex. |
| `key` | public key of the signer, so the file says who vouched for it. |

The hash is:

```text
sha256( "aegis-audit-v1" ‖ seq_be_u64 ‖ ts_ms_be_u64 ‖ prev_raw32
        ‖ len(canonical_entry)_be_u64 ‖ canonical_entry )
```

`canonical_entry` is the JSON serialisation of `entry` in struct field order,
with no spaces. Parsing then re-serialising an entry reproduces the bytes that
were hashed, so the verifier never trusts the way the line was formatted —
re-indenting a line changes nothing, editing a value changes everything. The
domain separator and the explicit length make a hash from this version
unusable in any other context.

The format is reproducible outside Rust: a 30-line Python script recomputes the
same hashes, which is what the tamper test in `scripts/e2e-mission.sh` relies
on.

## Commands

```bash
# 1. One key per engagement. The secret stays off the machine that runs audits.
aegis audit keygen --out engagement.key
#    secret key : engagement.key (mode 0600)
#    public key : eb40a1050686478df7d6716c589106bfc6109c9a6cb0d591a1534af65f488728

# 2. Sign every record the guard writes.
aegis guard serve --roe engagement.yaml --audit-log audit.jsonl \
                  --audit-key engagement.key
#    AEGIS_AUDIT_KEY=/run/secrets/audit.key also works.

# 3. Check the trail before you believe the report.
aegis audit verify --log audit.jsonl \
                   --pubkey eb40a1050686478df7d6716c589106bfc6109c9a6cb0d591a1534af65f488728 \
                   --require-signature
#    records   : 42
#    signed    : 42/42
#    signer    : eb40a105…
#    head      : f36a97e8554b94e469fccda60e98b07abd14620e3260c336a7a8473102fa0fbe
#    status    : verified
```

A failure names the first line that no longer adds up and exits with code `5`,
which is distinct from `1` (usage error) so CI can tell "tampered" from
"misconfigured":

```console
$ aegis audit verify --log audit.jsonl
tampered  : line 1: the record hash does not match its contents
$ echo $?
5
```

| Flag | Effect |
| --- | --- |
| `--pubkey HEX` | refuse a trail signed by any other key (`AEGIS_AUDIT_PUBKEY` also works) |
| `--require-signature` | refuse an unsigned record |
| `--expect-count N` | refuse a trail that does not hold exactly `N` records |
| `--expect-head HEX` | refuse a trail whose last hash is not `HEX` |
| `--json` | machine-readable report, same exit codes |

## Handling the key

- `keygen` writes the seed as 64 hex characters with mode `0600`. It refuses to
  overwrite an existing file unless `--force` is given.
- The guard only **reads** the key. It never writes it, never prints it, and
  `Debug` on the signer shows the public half only.
- Keep the private key off the machine that runs the audit. Sign on the guard
  host, verify anywhere: `aegis audit verify` needs nothing but the file and
  the public key.
- Rotate per engagement. A key that signed two engagements cannot tell them
  apart, and a leaked key invalidates every trail it touched.

## What a verified trail proves

- every line was written by someone holding the private key, in this order;
- no line was added, removed, reordered or edited after signing;
- if `--expect-head` was quoted from the report, the trail was not truncated
  after the fact.

## What it does not prove

- **that the decisions were correct** — a guard with a wrong scope signs wrong
  decisions just as faithfully;
- **that nothing happened off the record** — a request that never reached the
  proxy is invisible here, which is why the worker refuses to start without
  `AEGIS_EGRESS_PROXY`;
- **when** a record was written, beyond the host clock: `ts_ms` is not attested
  by any external time source;
- **that the key was not copied** — file mode `0600` is a local control, not a
  hardware boundary. Use an HSM or an offline signer if your threat model
  includes a root compromise of the guard host.

## Where it is wired

| Piece | File |
| --- | --- |
| chain, hashes, verification | `crates/aegis-guard/src/audit/chain.rs` |
| keys, hex, signatures | `crates/aegis-guard/src/audit/key.rs` |
| JSONL sink, resume on restart | `crates/aegis-guard/src/audit/mod.rs` |
| `aegis audit keygen` / `verify` | `crates/aegis-cli/src/commands.rs` |
| CLI contract tests | `crates/aegis-cli/tests/audit.rs` |
| end-to-end proof | `scripts/e2e-mission.sh` |

A guard that restarts appends after the last record instead of starting a new
chain, so one engagement stays one trail. If the last line does not parse, the
guard refuses to start rather than extend a trail it cannot vouch for: rotate
the file.
