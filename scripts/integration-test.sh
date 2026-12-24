#!/usr/bin/env bash
# End-to-end integration test for the shallot container image.
#
# Usage: scripts/integration-test.sh [image]
# The image defaults to shallot:test and must already be built. Requires Docker
# and curl on the host; no Tor or static-web-server install is needed on the
# host. Exits 0 only if every labeled step passes. On failure it dumps container
# logs, state, and the last probe results before cleaning up temporary Docker
# resources.

set -euo pipefail

image="${1:-shallot:test}"
workdir="$(mktemp -d)"
service_container="shallot-it"
client_container="shallot-client"
volume="shallot-it-tor"
network="shallot-net"
# Pinned test-only HTTP client used to probe static-web-server inside the
# service container's network namespace without installing curl in the image.
probe_image="curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c"

last_health_code=""
last_health_body=""
direct_code=""
direct_body=""
direct_headers=""
last_onion_status=""
last_onion_body=""

pass() {
  printf 'PASS: %s\n' "$1"
}

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

dump_diagnostics() {
  printf '\n=== diagnostics: last probe results ===\n' >&2
  printf 'health status: %s\n' "${last_health_code:-<none>}" >&2
  printf 'health body: %s\n' "${last_health_body:-<none>}" >&2
  printf 'direct web probe status: %s\n' "${direct_code:-<none>}" >&2
  printf 'direct web probe body: %s\n' "${direct_body:-<none>}" >&2
  printf 'direct web security headers:\n%s\n' "${direct_headers:-<none>}" >&2
  printf 'onion fetch status: %s\n' "${last_onion_status:-<none>}" >&2
  printf 'onion fetch body: %s\n' "${last_onion_body:-<none>}" >&2
  printf '\n=== diagnostics: service container state ===\n' >&2
  docker inspect -f 'status={{.State.Status}} running={{.State.Running}} exit_code={{.State.ExitCode}} oom_killed={{.State.OOMKilled}} error={{.State.Error}}' \
    "$service_container" >&2 || true
  printf '\n=== diagnostics: service container logs ===\n' >&2
  docker logs --tail 400 "$service_container" >&2 || true
  printf '\n=== diagnostics: client container state ===\n' >&2
  docker inspect -f 'status={{.State.Status}} running={{.State.Running}} exit_code={{.State.ExitCode}} error={{.State.Error}}' \
    "$client_container" >&2 || true
  printf '\n=== diagnostics: client container logs ===\n' >&2
  docker logs --tail 200 "$client_container" >&2 || true
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    dump_diagnostics
  fi
  docker rm -f "$service_container" "$client_container" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$workdir"
  exit "$status"
}
trap cleanup EXIT

# Remove leftovers from a previous interrupted run with the same names.
docker rm -f "$service_container" "$client_container" >/dev/null 2>&1 || true
docker volume rm "$volume" >/dev/null 2>&1 || true
docker network rm "$network" >/dev/null 2>&1 || true

# --- Step 1: default torrc validates -------------------------------------
echo "=== Step 1: default torrc validates with tor --verify-config ==="
verify_output="$(docker run --rm --entrypoint /usr/local/bin/run-tor "$image" --verify-config -f /etc/tor/torrc 2>&1)" || {
  printf '%s\n' "$verify_output" >&2
  fail "default torrc failed tor --verify-config"
}
grep -q 'Configuration was valid' <<<"$verify_output" \
  || fail "tor --verify-config did not report a valid configuration"
pass "default torrc validated with tor --verify-config"

# --- Step 2: start container and wait for supervisor health --------------
echo "=== Step 2: start container and wait for /health 200 ==="
chmod 0755 "$workdir"
mkdir -p "$workdir/site"
chmod 0755 "$workdir/site"
printf '%s\n' '<!doctype html><title>shallot integration</title><p>shallot integration page</p><p>hello-world</p>' \
  > "$workdir/site/index.html"
chmod 0644 "$workdir/site/index.html"
: > "$workdir/empty-torrc"
chmod 0644 "$workdir/empty-torrc"

docker volume create "$volume" >/dev/null
docker network create "$network" >/dev/null

# Give Tor a generous grace period on slow CI networks. Run the service with a
# read-only root filesystem and only the capabilities needed by the root
# supervisor and its privilege-dropping wrappers: CHOWN and FOWNER to prepare
# the Tor volume, DAC_READ_SEARCH to read the 0600 Tor cookie and traverse the
# 0700 onion directory, SETUID/SETGID for setpriv, and KILL to stop children
# that have dropped to debian-tor/www-data. All other root capabilities are
# dropped, the container enforces no-new-privileges, and /tmp is a small
# noexec tmpfs.
docker run -d --name "$service_container" --network "$network" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --security-opt no-new-privileges:true \
  --cap-drop=ALL \
  --cap-add=CHOWN \
  --cap-add=DAC_READ_SEARCH \
  --cap-add=FOWNER \
  --cap-add=KILL \
  --cap-add=SETGID \
  --cap-add=SETUID \
  -e STARTUP_GRACE_SECONDS=300 \
  -e HEALTH_LOG_INTERVAL_SECONDS=1 \
  -p 127.0.0.1:8081:8081 \
  -v "$volume:/var/lib/tor" \
  -v "$workdir/site:/srv/site:ro" \
  "$image" >/dev/null

ready=0
for _ in $(seq 1 120); do
  if [ "$(docker inspect -f '{{.State.Running}}' "$service_container" 2>/dev/null || true)" != "true" ]; then
    fail "service container exited before becoming healthy"
  fi
  rm -f "$workdir/health-body"
  last_health_code="$(curl -sS --connect-timeout 2 --max-time 5 -o "$workdir/health-body" -w '%{http_code}' http://127.0.0.1:8081/health 2>/dev/null || true)"
  last_health_body="$(cat "$workdir/health-body" 2>/dev/null || true)"
  if [ "$last_health_code" = "200" ]; then ready=1; break; fi
  sleep 5
done
if [ "$ready" != "1" ]; then
  fail "health endpoint did not become 200"
fi
pass "supervisor /health returned 200 (Tor bootstrap/liveness and static-web-server /health are healthy)"
pass "service container healthy with read-only rootfs, dropped capabilities, and no-new-privileges"

# --- Step 3: static-web-server directly serves the test page -------------
echo "=== Step 3: static-web-server directly serves test/hello-world page on loopback ==="
direct_response="$(docker run --rm --network "container:${service_container}" "$probe_image" \
  -sS --connect-timeout 3 --max-time 10 -w '\n%{http_code}' \
  http://127.0.0.1:8080/ 2>"$workdir/direct-stderr")" || {
  cat "$workdir/direct-stderr" >&2 || true
  fail "direct loopback probe of static-web-server failed"
}
direct_code="${direct_response##*$'\n'}"
direct_body="${direct_response%$'\n'*}"
if [ "$direct_code" != "200" ]; then
  fail "direct loopback probe of static-web-server returned HTTP $direct_code"
fi
if ! grep -q 'shallot integration page' <<<"$direct_body"; then
  fail "direct loopback probe did not contain the integration page content"
fi
if ! grep -q 'hello-world' <<<"$direct_body"; then
  fail "direct loopback probe did not contain hello-world content"
fi
direct_headers="$(docker run --rm --network "container:${service_container}" "$probe_image" \
  -sS -I --connect-timeout 3 --max-time 10 \
  http://127.0.0.1:8080/ 2>"$workdir/headers-stderr")" || {
  cat "$workdir/headers-stderr" >&2 || true
  fail "direct loopback header probe of static-web-server failed"
}
for header in \
  'x-frame-options: DENY' \
  'x-content-type-options: nosniff' \
  "content-security-policy: frame-ancestors 'self'"; do
  if ! grep -qi "^${header}" <<<"$direct_headers"; then
    fail "static-web-server response missing security header: $header"
  fi
done
missing_code="$(docker run --rm --network "container:${service_container}" "$probe_image" \
  -sS --connect-timeout 3 --max-time 10 -o /dev/null -w '%{http_code}' \
  http://127.0.0.1:8080/missing 2>"$workdir/missing-stderr")" || {
  cat "$workdir/missing-stderr" >&2 || true
  fail "direct loopback probe of a missing static file failed"
}
if [ "$missing_code" != "404" ]; then
  fail "direct loopback probe of a missing static file returned HTTP $missing_code"
fi
pass "static-web-server served the test/hello-world page directly on loopback with security headers and returned 404 for a missing file"

# --- Step 4: Tor is actually up ------------------------------------------
echo "=== Step 4: Tor is actually up (cookie, onion hostname, bootstrap 100%) ==="
if ! docker exec "$service_container" sh -c 'test -s /var/lib/tor/control_auth_cookie'; then
  fail "Tor control auth cookie is missing or empty"
fi
perms="$(docker exec "$service_container" sh -c 'stat -c "%a %U %G" /var/lib/tor /var/lib/tor/onion /var/lib/tor/control_auth_cookie /var/lib/tor/onion/hs_ed25519_secret_key' 2>/dev/null || true)"
expected_perms=$'700 debian-tor debian-tor\n700 debian-tor debian-tor\n600 debian-tor debian-tor\n600 debian-tor debian-tor'
if [ "$perms" != "$expected_perms" ]; then
  printf 'actual permissions:\n%s\nexpected:\n%s\n' "${perms:-<none>}" "$expected_perms" >&2
  fail "Tor data directory, onion directory, cookie, or onion key permissions are not hardened"
fi
if docker exec "$service_container" sh -c 'setpriv --reuid=www-data --regid=www-data --clear-groups --no-new-privs -- test -r /var/lib/tor/onion/hs_ed25519_secret_key' >/dev/null 2>&1; then
  fail "www-data can read the onion service secret key"
fi
pass "Tor data directory, onion keys, and auth cookie are owned by debian-tor with 0700/0600 modes and unreadable by www-data"
hostname="$(docker exec "$service_container" sh -c 'cat /var/lib/tor/onion/hostname' 2>/dev/null | tr -d '\r\n' || true)"
if ! [[ "$hostname" =~ ^[a-z2-7]{56}\.onion$ ]]; then
  fail "onion hostname is not a valid 56-character v3 onion address: ${hostname:-<empty>}"
fi

# Confirm the supervisor logged Tor bootstrap completion and periodic health,
# static-web-server logged successful and failed reads, and the control-port
# polling notices stay out of the default logs. Poll briefly so a slow log
# driver does not make a healthy container look broken.
service_logs=""
health_ok_count=0
logs_ok=0
for _ in $(seq 1 15); do
  service_logs="$(docker logs "$service_container" 2>&1 || true)"
  health_ok_count="$(grep -Fc 'shallot: health ok ' <<<"$service_logs" || true)"
  if grep -Fq 'shallot: tor bootstrapped 100%' <<<"$service_logs" \
    && [ "$health_ok_count" -ge 2 ] \
    && grep -Eq 'incoming request: method=GET uri=/$' <<<"$service_logs" \
    && grep -Fq 'incoming request: method=GET uri=/missing' <<<"$service_logs" \
    && grep -Fq 'method=GET uri=/missing status=404' <<<"$service_logs"; then
    logs_ok=1
    break
  fi
  sleep 2
done
if [ "$logs_ok" != "1" ]; then
  if ! grep -Fq 'shallot: tor bootstrapped 100%' <<<"$service_logs"; then
    fail "supervisor logs do not contain Tor bootstrap completion"
  fi
  if [ "$health_ok_count" -lt 2 ]; then
    fail "supervisor logs do not contain periodic healthy summaries"
  fi
  if ! grep -Eq 'incoming request: method=GET uri=/$' <<<"$service_logs"; then
    fail "static-web-server logs do not contain a successful request"
  fi
  if ! grep -Fq 'incoming request: method=GET uri=/missing' <<<"$service_logs"; then
    fail "static-web-server logs do not contain a failed request"
  fi
  fail "static-web-server logs do not contain a 404 warning"
fi
if grep -Fq 'New control connection opened' <<<"$service_logs"; then
  fail "service logs contain control-port connection notices"
fi
pass "supervisor logged Tor bootstrap and periodic health, static-web-server logged successful and 404 requests, and control-port notices are suppressed; onion hostname: $hostname"

# --- Step 5: onion fetch through a separate Tor SOCKS client -------------
echo "=== Step 5: fetch test/hello-world content through the onion service ==="
docker run -d --name "$client_container" --network "$network" \
  --entrypoint /usr/local/bin/run-tor \
  --tmpfs /tmp:rw,mode=1777 \
  -p 127.0.0.1:19050:9050 \
  -v "$workdir/empty-torrc:/client-torrc:ro" \
  "$image" \
  -f /client-torrc \
  --SocksPort 0.0.0.0:9050 \
  --DataDirectory /tmp/tor-client \
  --RunAsDaemon 0 \
  --Log 'notice stdout' >/dev/null

fetched=0
deadline=$(( $(date +%s) + 600 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if [ "$(docker inspect -f '{{.State.Running}}' "$client_container" 2>/dev/null || true)" != "true" ]; then
    fail "Tor SOCKS client container exited while fetching the onion page"
  fi
  rm -f "$workdir/body"
  last_onion_status="$(curl -sS --socks5-hostname 127.0.0.1:19050 --connect-timeout 5 --max-time 30 \
    -o "$workdir/body" -w '%{http_code}' "http://${hostname}/" 2>"$workdir/onion-stderr")" || last_onion_status="curl-error"
  last_onion_body="$(cat "$workdir/body" 2>/dev/null || true)"
  if [ "$last_onion_status" = "200" ] \
    && grep -q 'shallot integration page' <<<"$last_onion_body" \
    && grep -q 'hello-world' <<<"$last_onion_body"; then
    fetched=1
    break
  fi
  sleep 10
done
if [ "$fetched" != "1" ]; then
  cat "$workdir/onion-stderr" >&2 || true
  fail "onion page did not serve the test/hello-world content"
fi
pass "onion service served the test/hello-world page through a separate Tor SOCKS client"

# Re-check health after serving the onion page.
last_health_code="$(curl -sS --connect-timeout 2 --max-time 5 -o "$workdir/health-body" -w '%{http_code}' http://127.0.0.1:8081/health 2>/dev/null || true)"
last_health_body="$(cat "$workdir/health-body" 2>/dev/null || true)"
if [ "$last_health_code" != "200" ]; then
  fail "health endpoint stopped returning 200 after onion fetch (got $last_health_code)"
fi
pass "supervisor /health remained 200 after onion fetch"

# --- Step 6: graceful SIGTERM --------------------------------------------
echo "=== Step 6: container exits 0 on SIGTERM ==="
if [ "$(docker inspect -f '{{.State.Running}}' "$service_container" 2>/dev/null || true)" != "true" ]; then
  fail "service container exited before SIGTERM check"
fi
docker stop --time 30 "$service_container" >/dev/null
exit_code="$(docker inspect -f '{{.State.ExitCode}}' "$service_container")"
if [ "$exit_code" != "0" ]; then
  fail "expected exit code 0 after SIGTERM, got $exit_code"
fi
pass "container exited 0 after SIGTERM"

echo "All integration test steps passed."
