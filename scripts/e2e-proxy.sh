#!/usr/bin/env bash
# End-to-end proof of the v0.2 egress proxy.
#
# Runs docker-compose.e2e.yml and checks, from inside the worker container:
#   1. an in-scope target is reachable through the HTTP proxy;
#   2. the same target is reachable through CONNECT and SOCKS5;
#   3. the image default (HTTP_PROXY) already goes through the guard;
#   4. the metadata endpoint 169.254.169.254 is refused;
#   5. an out-of-scope name on the same network is refused;
#   6. an intrusive method (POST, tier 2) is refused without a human;
#   7. without the proxy the worker has no route at all, not even to the target;
#   8. every decision above left a line in the JSONL audit trail.

set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

COMPOSE=(docker compose -f docker-compose.e2e.yml)
PASS=0
FAIL=0

cleanup() {
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok() { PASS=$((PASS + 1)); printf '  \033[32mPASS\033[0m %s\n' "$*"; }
ko() { FAIL=$((FAIL + 1)); printf '  \033[31mFAIL\033[0m %s\n' "$*"; }

worker() { "${COMPOSE[@]}" exec -T worker "$@"; }
guard() { "${COMPOSE[@]}" exec -T guard "$@"; }

expect_status() {
  local want=$1 label=$2
  shift 2
  local got
  got=$(worker "$@" 2>/dev/null | tr -d '\r')
  if [ "$got" = "$want" ]; then ok "$label ($got)"; else ko "$label (expected $want, got ${got:-none})"; fi
}

expect_failure() {
  local label=$1
  shift
  if worker "$@" >/dev/null 2>&1; then ko "$label (the command succeeded)"; else ok "$label"; fi
}

say "building images"
if ! "${COMPOSE[@]}" build --quiet; then
  echo "build failed"
  exit 1
fi

say "starting the stack"
if ! "${COMPOSE[@]}" up -d --wait --wait-timeout 180; then
  "${COMPOSE[@]}" logs --no-color | tail -40
  exit 1
fi

say "allowed traffic"
expect_status 200 "HTTP proxy reaches the in-scope target" \
  curl -s -o /dev/null -w '%{http_code}' -x http://guard:8888 http://target.aegis.test/
expect_status 200 "CONNECT tunnel reaches the in-scope target" \
  curl -s -p -o /dev/null -w '%{http_code}' -x http://guard:8888 http://target.aegis.test/
expect_status 200 "SOCKS5 reaches the in-scope target" \
  curl -s -o /dev/null -w '%{http_code}' -x socks5h://guard:1080 http://target.aegis.test/
expect_status 200 "HTTP_PROXY from the image is proxied by default" \
  curl -s -o /dev/null -w '%{http_code}' http://target.aegis.test/

say "blocked traffic"
expect_status 403 "cloud metadata endpoint is refused" \
  curl -s -o /dev/null -w '%{http_code}' -x http://guard:8888 http://169.254.169.254/latest/meta-data/
expect_status 403 "out-of-scope name is refused" \
  curl -s -o /dev/null -w '%{http_code}' -x http://guard:8888 http://out.aegis.test/
expect_status 403 "Tier 2 POST is refused without a human" \
  curl -s -o /dev/null -w '%{http_code}' -X POST -x http://guard:8888 http://target.aegis.test/
expect_failure "the worker cannot resolve names on its own" getent hosts example.com
expect_failure "the worker cannot reach the target without the proxy" \
  curl -s -m 3 --noproxy '*' http://target.aegis.test/
expect_failure "the worker cannot reach 1.1.1.1 without the proxy" \
  curl -s -m 3 --noproxy '*' http://1.1.1.1/
expect_failure "the worker cannot resolve a name without the proxy" \
  curl -s -m 3 --noproxy '*' http://example.com/

say "audit trail"
count_code() {
  guard grep -c "\"code\":\"$1\"" /var/log/aegis/audit.jsonl 2>/dev/null | tr -d '\r' | head -1
}
for code in in_scope reserved_address not_in_scope approval_required; do
  count=$(count_code "$code")
  if [ "${count:-0}" -gt 0 ] 2>/dev/null; then ok "audit trail contains $code ($count)"; else ko "audit trail misses $code"; fi
done

say "sample of the audit trail"
guard tail -n 3 /var/log/aegis/audit.jsonl 2>/dev/null | sed 's/^/  /'

say "summary"
printf '  %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
