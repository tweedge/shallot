# shallot

A small container that serves a static site as a Tor onion service.

Shallot combines the C Tor daemon, [static-web-server](https://github.com/static-web-server/static-web-server), and a Rust supervisor and healthchecker in a single image. It is designed to run as a standalone container or on Fly.io without exposing a public web port.

## Design goals

- Secure defaults. The default torrc is a minimally modified Tor configuration and is not a single onion service. Single onion mode is an explicit override supplied by a dependent repository.
- Loopback only. Tor forwards onion traffic to static-web-server on localhost. The supervisor exposes a private health endpoint for orchestration.
- No hidden HTTPS server. Optional onion HTTPS is left to a downstream image if needed.
- Restart on unhealthy components. Fly does not restart Machines because a health check failed, so the Rust supervisor exits nonzero when Tor or the web server remains unhealthy and the platform restart policy brings the container back.
- Reusable base image. Site content, onion keys, Fly configuration, and deployment belong in the consuming repository.

## Repository layout

- `src/`: Rust supervisor and healthchecker.
  - `config.rs`: environment parsing and defaults.
  - `tor.rs`: Tor control protocol checks with COOKIE authentication.
  - `http.rs`: minimal HTTP health client for static-web-server.
  - `health.rs`: orchestration health server (`/health` and `/livez`).
  - `supervisor.rs`: child process lifecycle, health state machine, signals.
- `tests/`: integration tests using local fake Tor control and web servers; no Tor or static-web-server installation is required.
- `torrc/`: default secure torrc and documentation for overrides (planned with the container image).
- `Dockerfile`: runtime image containing Tor, static-web-server, and the supervisor (planned for the next change).
- `.github/workflows/`: format, lint, build, test, security, and goodbar checks.

## Supervisor

The `shallot` binary runs as PID 1 / the container entrypoint. It starts Tor and static-web-server with inherited stdout/stderr and supervises both:

- Tor defaults to `tor -f /etc/tor/torrc`.
- static-web-server defaults to `static-web-server --host 127.0.0.1 --port 8080 --root /srv/site --health`.

Health is checked every `CHECK_INTERVAL_SECONDS`. Tor is healthy when the control port reports bootstrap progress `100` and network liveness `up`. The web server is healthy when `GET http://WEB_HOST:WEB_PORT/health` returns `200`. If `ONION_HOSTNAME` is set, the supervisor also verifies that the onion hostname file matches it.

The supervisor exposes an HTTP health server on `HEALTH_HOST:HEALTH_PORT`:

- `GET /health` returns `200` only when Tor and the web server are both healthy, otherwise `503`.
- `GET /livez` returns the same status.
- Other paths return `404`.

This endpoint is intended for orchestration checks only. Do not route a public service to it.

Exit behavior:

- If either child exits unexpectedly, the supervisor logs it, stops the other child with `SIGTERM` (then `SIGKILL` after `SHUTDOWN_TIMEOUT_SECONDS`), and exits `1`.
- If health checks fail past `STARTUP_GRACE_SECONDS` and `FAILURE_THRESHOLD` consecutive failures, the supervisor logs the reason, stops both children, and exits `1` so the platform restart policy can restart the container.
- On `SIGTERM` or `SIGINT`, the supervisor forwards termination to both children, waits up to `SHUTDOWN_TIMEOUT_SECONDS`, kills any remaining processes, and exits `0`.
- Setup failures (invalid configuration, failure to bind the health server, or failure to start a child) exit `2`.

### Tor control requirements

The default torrc must enable a control port with cookie authentication and point Tor at the same cookie and hostname paths the supervisor checks. For example:

```
ControlPort 9051
CookieAuthentication 1
CookieAuthFile /var/lib/tor/control_auth_cookie
HiddenServiceDir /var/lib/tor/onion
```

The supervisor authenticates with `AUTHENTICATE <hex cookie>` from `TOR_CONTROL_COOKIE_FILE` over the loopback control connection. `COOKIE` authentication is used instead of `SAFECOOKIE` because the control port is loopback-only and it keeps the implementation small; the cookie is never logged. `ONION_HOSTNAME` is optional so standalone deployments can generate a fresh onion key and skip the hostname assertion.

## Configuration

Every setting comes from the environment. Empty values are treated as unset.

- `TOR_BIN` (default `tor`): Tor executable.
- `TORRC` (default `/etc/tor/torrc`): Tor configuration file used when `TOR_ARGS` is unset.
- `TOR_ARGS` (default unset, which becomes `-f $TORRC`): whitespace-separated Tor arguments; overrides `TORRC`. Supports double quotes.
- `WEB_BIN` (default `static-web-server`): static-web-server executable.
- `WEB_ROOT` (default `/srv/site`): static site root passed as `--root`.
- `WEB_HOST` (default `127.0.0.1`): web bind address passed as `--host` and probed by the supervisor.
- `WEB_PORT` (default `8080`): web bind port passed as `--port` and probed by the supervisor.
- `TOR_CONTROL_HOST` (default `127.0.0.1`): Tor control port host.
- `TOR_CONTROL_PORT` (default `9051`): Tor control port port.
- `TOR_CONTROL_COOKIE_FILE` (default `/var/lib/tor/control_auth_cookie`): Tor control auth cookie file.
- `HEALTH_HOST` (default `0.0.0.0`): health server bind address.
- `HEALTH_PORT` (default `8081`): health server bind port.
- `CHECK_INTERVAL_SECONDS` (default `5`): time between health checks.
- `STARTUP_GRACE_SECONDS` (default `60`): grace period before repeated failures can cause a nonzero exit.
- `FAILURE_THRESHOLD` (default `3`): consecutive failed checks required to become fatal after the grace period.
- `SHUTDOWN_TIMEOUT_SECONDS` (default `10`): time to wait after `SIGTERM` before sending `SIGKILL` to children.
- `ONION_HOSTNAME` (default unset): expected onion hostname. When unset, hostname verification is disabled.
- `ONION_HOSTNAME_FILE` (default `/var/lib/tor/onion/hostname`): file containing Tor's generated onion hostname.

## Development

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --all-targets
cargo test --locked --all-targets
goodbar audit . --online
cargo audit --deny warnings
cargo deny check
```

The repository is gated by goodbar and GitHub branch protection. See `AGENTS.md` for agent conventions.
