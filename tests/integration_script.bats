#!/usr/bin/env bats
# Tests for scripts/integration-test.sh using fake docker and curl commands.

setup() {
  repo_root="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  script="$repo_root/scripts/integration-test.sh"
  fakebin="$BATS_TEST_TMPDIR/bin"
  state="$BATS_TEST_TMPDIR/state"
  mkdir -p "$fakebin" "$state"
  export FAKE_STATE="$state"
  unset FAKE_VERIFY_FAIL FAKE_DIRECT_STATUS FAKE_EXIT_CODE FAKE_TOR_BOOTSTRAPPED FAKE_HEALTH_FAIL FAKE_ONION_FAIL FAKE_MISSING_HEADER FAKE_KEY_READABLE
  unset FAKE_HEALTH_SUMMARIES FAKE_WEB_REQUEST_LOG FAKE_WEB_MISSING_LOG FAKE_WEB_404_WARN FAKE_CONTROL_LOG FAKE_MISSING_STATUS

  cat >"$fakebin/docker" <<'DOCKER'
#!/usr/bin/env bash
set -euo pipefail
state="$FAKE_STATE"
case "${1:-}" in
  rm)
    shift
    shift || true
    for c in "$@"; do
      echo "rm $c" >>"$state/rm-calls"
    done
    exit 0
    ;;
  volume)
    case "${2:-}" in
      create) : >"$state/volume-created"; exit 0 ;;
      rm) echo "volume rm" >>"$state/volume-rm-calls"; exit 0 ;;
    esac
    ;;
  network)
    case "${2:-}" in
      create) : >"$state/network-created"; exit 0 ;;
      rm) echo "network rm" >>"$state/network-rm-calls"; exit 0 ;;
    esac
    ;;
  run)
    args="$*"
    if [[ "$args" == *--verify-config* ]]; then
      if [[ "${FAKE_VERIFY_FAIL:-}" == "1" ]]; then
        echo "Unknown option: nope"
        exit 1
      fi
      echo "Configuration was valid"
      exit 0
    fi
    if [[ "$args" == *curlimages/curl* ]]; then
      if [[ "$args" == *" -I "* ]]; then
        printf 'HTTP/1.1 200 OK\r\n'
        if [[ "${FAKE_MISSING_HEADER:-}" != "1" ]]; then
          printf 'x-frame-options: DENY\r\nx-content-type-options: nosniff\r\ncontent-security-policy: frame-ancestors '\''self'\''\r\n'
        fi
        printf 'content-type: text/html; charset=utf-8\r\n'
        exit 0
      fi
      if [[ "$args" == *"http://127.0.0.1:8080/missing"* ]]; then
        printf '%s' "${FAKE_MISSING_STATUS:-404}"
        exit 0
      fi
      status="${FAKE_DIRECT_STATUS:-200}"
      if [[ "$status" == "200" ]]; then
        printf '<!doctype html><p>shallot integration page</p><p>hello-world</p>\n200'
      else
        printf 'probe error body\n%s' "$status"
      fi
      exit 0
    fi
    if [[ "$args" == *"name shallot-it "* ]]; then
      : >"$state/service-running"
      printf '%s\n' "$args" >>"$state/run-args"
      echo "service-id"
      exit 0
    fi
    if [[ "$args" == *"name shallot-client "* ]]; then
      : >"$state/client-running"
      echo "client-id"
      exit 0
    fi
    echo "unexpected docker run: $args" >&2
    exit 1
    ;;
  inspect)
    fmt="$3"
    container="${4:-}"
    if [[ "$fmt" == *State.Running* ]]; then
      if [[ "$container" == "shallot-it" ]]; then
        [[ -f "$state/service-running" ]] && echo true || echo false
      else
        [[ -f "$state/client-running" ]] && echo true || echo false
      fi
      exit 0
    fi
    if [[ "$fmt" == *State.ExitCode* ]]; then
      echo "${FAKE_EXIT_CODE:-0}"
      exit 0
    fi
    echo "status=exited running=false exit_code=1 oom_killed=false error="
    exit 0
    ;;
  logs)
    container="${@: -1}"
    if [[ "$container" == "shallot-it" ]]; then
      if [[ "${FAKE_TOR_BOOTSTRAPPED:-1}" == "1" ]]; then
        echo "shallot: tor bootstrapped 100% (network_liveness=up)"
      fi
      summaries="${FAKE_HEALTH_SUMMARIES:-2}"
      if [[ "$summaries" -ge 1 ]]; then
        echo "shallot: health ok tor_bootstrap=100% network_liveness=up web=200"
      fi
      if [[ "$summaries" -ge 2 ]]; then
        echo "shallot: health ok tor_bootstrap=100% network_liveness=up web=200"
      fi
      if [[ "${FAKE_WEB_REQUEST_LOG:-1}" == "1" ]]; then
        echo "2026-12-24T19:37:07Z INFO static_web_server::log_addr: incoming request: method=GET uri=/"
      fi
      if [[ "${FAKE_WEB_MISSING_LOG:-1}" == "1" ]]; then
        echo "2026-12-24T19:37:08Z INFO static_web_server::log_addr: incoming request: method=GET uri=/missing"
      fi
      if [[ "${FAKE_WEB_404_WARN:-1}" == "1" ]]; then
        echo "2026-12-24T19:37:08Z WARN static_web_server::error_page: method=GET uri=/missing status=404 error=\"Not Found\""
      fi
      if [[ "${FAKE_CONTROL_LOG:-0}" == "1" ]]; then
        echo "Dec 24 [notice] New control connection opened from 127.0.0.1."
      fi
    else
      echo "client tor log"
    fi
    exit 0
    ;;
  exec)
    container="$2"
    shift 2
    if [[ "$container" != "shallot-it" ]]; then
      echo "unexpected exec container: $container" >&2
      exit 1
    fi
    if [[ "${1:-}" == "sh" && "${2:-}" == "-c" && "${3:-}" == *"stat -c"* ]]; then
      printf '%s\n' '700 debian-tor debian-tor' '700 debian-tor debian-tor' '600 debian-tor debian-tor' '600 debian-tor debian-tor'
      exit 0
    fi
    if [[ "${1:-}" == "sh" && "${2:-}" == "-c" && "${3:-}" == *control_auth_cookie* ]]; then
      exit 0
    fi
    if [[ "${1:-}" == "sh" && "${2:-}" == "-c" && "${3:-}" == *"setpriv --reuid=www-data"* ]]; then
      if [[ "${FAKE_KEY_READABLE:-}" == "1" ]]; then
        exit 0
      fi
      exit 1
    fi
    if [[ "${1:-}" == "sh" && "${2:-}" == "-c" && "${3:-}" == *hostname* ]]; then
      echo "g77s6noacku6l53myxdtctyw5eeb6h6spnxw25lvhj37hfwrgndh7pyd.onion"
      exit 0
    fi
    echo "unexpected docker exec: $*" >&2
    exit 1
    ;;
  stop)
    : >"$state/service-stopped"
    exit 0
    ;;
  *)
    echo "unexpected docker command: $*" >&2
    exit 1
    ;;
esac
DOCKER

  cat >"$fakebin/curl" <<'CURL'
#!/usr/bin/env bash
set -euo pipefail
out=""
write_out=""
url=""
args=("$@")
i=0
while [ "$i" -lt "${#args[@]}" ]; do
  case "${args[$i]}" in
    -o) i=$((i + 1)); out="${args[$i]}" ;;
    -w) i=$((i + 1)); write_out="${args[$i]}" ;;
    http://*) url="${args[$i]}" ;;
  esac
  i=$((i + 1))
done
if [[ "$url" == "http://127.0.0.1:8081/health" ]]; then
  body="ok"
  code="200"
  if [[ "${FAKE_HEALTH_FAIL:-}" == "1" ]]; then
    body="unhealthy"
    code="503"
  fi
else
  body='<!doctype html><p>shallot integration page</p><p>hello-world</p>'
  code="200"
  if [[ "${FAKE_ONION_FAIL:-}" == "1" ]]; then
    body=""
    code="503"
  fi
fi
if [ -n "$out" ]; then printf '%s' "$body" >"$out"; fi
if [ -n "$write_out" ]; then printf '%s' "${write_out//\%\{http_code\}/$code}"; fi
exit 0
CURL
  chmod +x "$fakebin/docker" "$fakebin/curl"
}

run_integration_script() {
  PATH="$fakebin:$PATH" bash "$script" shallot:test
}

@test "happy path proves each component and cleans up" {
  run run_integration_script
  [ "$status" -eq 0 ]
  [[ "$output" == *"PASS: default torrc validated with tor --verify-config"* ]]
  [[ "$output" == *"PASS: supervisor /health returned 200"* ]]
  [[ "$output" == *"PASS: service container healthy with read-only rootfs, dropped capabilities, and no-new-privileges"* ]]
  [[ "$output" == *"PASS: static-web-server served the test/hello-world page directly on loopback with security headers and returned 404 for a missing file"* ]]
  [[ "$output" == *"PASS: Tor data directory, onion keys, and auth cookie are owned by debian-tor with 0700/0600 modes and unreadable by www-data"* ]]
  [[ "$output" == *"PASS: supervisor logged Tor bootstrap and periodic health, static-web-server logged successful and 404 requests, and control-port notices are suppressed; onion hostname:"* ]]
  [[ "$output" == *"PASS: onion service served the test/hello-world page through a separate Tor SOCKS client"* ]]
  [[ "$output" == *"PASS: container exited 0 after SIGTERM"* ]]
  [[ "$output" == *"All integration test steps passed."* ]]
  # Both the stale-resource precleanup and the EXIT trap removed resources.
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
  [ "$(grep -c '^rm shallot-client$' "$state/rm-calls")" -ge 2 ]
  [ "$(wc -l <"$state/volume-rm-calls")" -ge 2 ]
  [ "$(wc -l <"$state/network-rm-calls")" -ge 2 ]
  run_args="$(cat "$state/run-args")"
  [[ "$run_args" == *"--read-only"* ]]
  [[ "$run_args" == *"--security-opt no-new-privileges:true"* ]]
  [[ "$run_args" == *"--cap-drop=ALL"* ]]
  for cap in CHOWN DAC_READ_SEARCH FOWNER KILL SETGID SETUID; do
    [[ "$run_args" == *"--cap-add=$cap"* ]]
  done
}

@test "missing security headers fail the direct web proof" {
  export FAKE_MISSING_HEADER=1
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: static-web-server response missing security header: x-frame-options: DENY"* ]]
}

@test "readable onion secret key fails the permission proof" {
  export FAKE_KEY_READABLE=1
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: www-data can read the onion service secret key"* ]]
}

@test "direct static-web-server probe failure dumps diagnostics" {
  export FAKE_DIRECT_STATUS=503
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: direct loopback probe of static-web-server returned HTTP 503"* ]]
  [[ "$output" == *"diagnostics: last probe results"* ]]
  [[ "$output" == *"direct web probe status: 503"* ]]
  [[ "$output" == *"direct web probe body: probe error body"* ]]
  [[ "$output" == *"diagnostics: service container logs"* ]]
  [[ "$output" == *"shallot: tor bootstrapped 100% (network_liveness=up)"* ]]
  [[ "$output" == *"diagnostics: client container logs"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "torrc verification failure is reported with tor output" {
  export FAKE_VERIFY_FAIL=1
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"Unknown option: nope"* ]]
  [[ "$output" == *"FAIL: default torrc failed tor --verify-config"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "missing tor bootstrap proof fails explicitly" {
  export FAKE_TOR_BOOTSTRAPPED=0
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: supervisor logs do not contain Tor bootstrap completion"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "missing periodic healthy summaries fail explicitly" {
  export FAKE_HEALTH_SUMMARIES=1
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: supervisor logs do not contain periodic healthy summaries"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "missing successful request log fails explicitly" {
  export FAKE_WEB_REQUEST_LOG=0
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: static-web-server logs do not contain a successful request"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "missing failed request log fails explicitly" {
  export FAKE_WEB_MISSING_LOG=0
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: static-web-server logs do not contain a failed request"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "missing 404 warning fails explicitly" {
  export FAKE_WEB_404_WARN=0
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: static-web-server logs do not contain a 404 warning"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "control-port notices fail the default log proof" {
  export FAKE_CONTROL_LOG=1
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: service logs contain control-port connection notices"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}

@test "missing-file probe status is checked explicitly" {
  export FAKE_MISSING_STATUS=503
  run run_integration_script
  [ "$status" -ne 0 ]
  [[ "$output" == *"FAIL: direct loopback probe of a missing static file returned HTTP 503"* ]]
  [ "$(grep -c '^rm shallot-it$' "$state/rm-calls")" -ge 2 ]
}
