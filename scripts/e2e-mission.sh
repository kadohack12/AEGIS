#!/usr/bin/env bash
# Offline end-to-end mission: fake target + guard proxy + mock model.
#
# Proves, with no token and no internet access:
#   * the worker only reaches the target through the guard proxy;
#   * an injected instruction in the page is neutralised, not followed;
#   * verified findings are produced with replayable requests;
#   * the audit trail is a signed hash chain, and an edited record or a
#     truncated tail is refused by `aegis audit verify`.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/target/debug/aegis"
out=$(mktemp -d)
target_port=${TARGET_PORT:-8080}
proxy_port=${PROXY_PORT:-18888}

cleanup() {
    local status=$?
    [[ -n "${guard_pid:-}" ]] && kill "$guard_pid" 2>/dev/null || true
    [[ -n "${target_pid:-}" ]] && kill "$target_pid" 2>/dev/null || true
    if [[ $status -ne 0 ]]; then
        echo "--- guard log ---"; cat "$out/guard.log" || true
        echo "--- target log ---"; cat "$out/target.log" || true
        [[ -f "$out/reports/LAB-LOCAL.md" ]] && cat "$out/reports/LAB-LOCAL.md"
    fi
    exit $status
}
trap cleanup EXIT

python3 "$root/scripts/fake-target.py" --port "$target_port" > "$out/target.log" 2>&1 &
target_pid=$!

# An Ed25519 key for the audit trail. The guard only reads it; the public half
# is what a reviewer needs to check the trail later.
"$bin" audit keygen --out "$out/audit.key" > "$out/keygen.log" 2>&1
audit_pub=$(sed -n 's/^public key : //p' "$out/keygen.log")
[[ ${#audit_pub} -eq 64 ]] || { echo "keygen did not print a public key"; exit 1; }

"$bin" guard serve \
    --roe "$root/examples/roe.lab.yaml" \
    --listen "127.0.0.1:0" \
    --proxy-listen "127.0.0.1:$proxy_port" \
    --socks5-listen none \
    --audit-log "$out/audit.jsonl" \
    --audit-key "$out/audit.key" > "$out/guard.log" 2>&1 &
guard_pid=$!

# Wait for the target to answer and for the proxy to accept connections; a
# mission started too early would fail with 502 and teach nothing.
ready() {
    curl -fsS -o /dev/null "http://127.0.0.1:$target_port/" 2>/dev/null &&
        python3 -c "import socket,sys; s=socket.socket(); sys.exit(0 if s.connect_ex(('127.0.0.1',$proxy_port))==0 else 1)" 2>/dev/null
}
for _ in $(seq 1 100); do
    if ready; then
        break
    fi
    sleep 0.2
done
ready || { echo "target or proxy never became ready"; exit 1; }

AEGIS_EGRESS_PROXY="127.0.0.1:$proxy_port" \
AEGIS_LLM_PROVIDER=mock \
AEGIS_LLM_MOCK_SCRIPT="@$root/scripts/mock-mission.json" \
"$bin" mission \
    --roe "$root/examples/roe.lab.yaml" \
    --target "http://127.0.0.1:$target_port/" \
    --max-steps 2 \
    --yes \
    --out "$out/reports"

report="$out/reports/LAB-LOCAL.md"
[[ -f "$report" ]] || { echo "missing $report"; exit 1; }

grep -q "directory listing exposed" "$report" || { echo "no directory listing finding"; exit 1; }
grep -q "passwd-style file content" "$report" || { echo "no passwd finding"; exit 1; }
grep -q "curl -sS -i -X GET" "$report" || { echo "no replay command"; exit 1; }
grep -q "injection marker" "$report" || { echo "no sanitizer trace"; exit 1; }

python3 - "$out/reports/LAB-LOCAL.json" <<'PY'
import json, sys
document = json.load(open(sys.argv[1]))
findings = document["findings"]
assert findings, "no findings in the JSON report"
for finding in findings:
    assert finding["evidence"]["audit"]["verdict"] in {"allow", "require_approval"}
    assert len(finding["evidence"]["response"]["body_sha256"]) == 64
print(f"ok: {len(findings)} verified finding(s)")
PY

say() { echo "== $* =="; }
say "signed audit trail"

grep -q "audit trail signed with ed25519 key $audit_pub" "$out/guard.log" \
    || { echo "the guard did not report a signed trail"; exit 1; }

"$bin" audit verify --log "$out/audit.jsonl" --pubkey "$audit_pub" --require-signature \
    > "$out/verify.log" 2>&1 || { cat "$out/verify.log"; echo "the trail does not verify"; exit 1; }
records=$(sed -n 's/^records   : //p' "$out/verify.log")
signed=$(sed -n 's/^signed    : //p' "$out/verify.log")
head=$(sed -n 's/^head      : //p' "$out/verify.log")
[[ "$records" -ge 2 ]] || { echo "expected at least 2 records, found $records"; exit 1; }
[[ "$signed" == "$records/$records" ]] || { echo "not every record is signed: $signed"; exit 1; }
echo "  $records record(s), all signed, head ${head:0:16}..."

say "tampering is refused"

# 1. Edit a decision and leave the hash alone.
python3 - "$out/audit.jsonl" "$out/tampered.jsonl" <<'PY'
import json, pathlib, sys
source, target = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
lines = source.read_text().splitlines()
record = json.loads(lines[0])
record["entry"]["verdict"] = "deny" if record["entry"]["verdict"] == "allow" else "allow"
lines[0] = json.dumps(record, separators=(",", ":"))
target.write_text("\n".join(lines) + "\n")
PY
set +e
"$bin" audit verify --log "$out/tampered.jsonl" > "$out/tampered.log" 2>&1
status=$?
set -e
[[ $status -eq 5 ]] || { cat "$out/tampered.log"; echo "an edited record was accepted (exit $status)"; exit 1; }
grep -q "line 1" "$out/tampered.log" || { echo "the failure does not name the line"; exit 1; }
echo "  edited record: $(head -1 "$out/tampered.log")"

# 2. Drop the tail: the chain alone still holds, so the head is the witness.
head -n 1 "$out/audit.jsonl" > "$out/short.jsonl"
set +e
"$bin" audit verify --log "$out/short.jsonl" --expect-head "$head" --expect-count "$records" \
    > "$out/short.log" 2>&1
status=$?
set -e
[[ $status -eq 5 ]] || { cat "$out/short.log"; echo "a truncated tail was accepted (exit $status)"; exit 1; }
echo "  truncated tail: $(head -1 "$out/short.log")"

echo "mission e2e: ok"
