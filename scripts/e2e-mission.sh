#!/usr/bin/env bash
# Offline end-to-end mission: fake target + guard proxy + mock model.
#
# Proves, with no token and no internet access:
#   * the worker only reaches the target through the guard proxy;
#   * an injected instruction in the page is neutralised, not followed;
#   * verified findings are produced with replayable requests.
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

"$bin" guard serve \
    --roe "$root/examples/roe.lab.yaml" \
    --listen "127.0.0.1:0" \
    --proxy-listen "127.0.0.1:$proxy_port" \
    --socks5-listen none \
    --audit-log "$out/audit.jsonl" > "$out/guard.log" 2>&1 &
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

echo "mission e2e: ok"
