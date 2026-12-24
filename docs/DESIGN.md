# Design

Shallot is a small container image that serves a static site as a Tor onion service. It combines the C Tor daemon, [static-web-server](https://github.com/static-web-server/static-web-server), and a Rust supervisor and healthchecker in one image. It is designed to run as a standalone container or on Fly.io without exposing a public web port.

## Design goals

- Secure defaults. The default torrc is a minimally modified Tor configuration and is not a single onion service. Single onion mode is an explicit override supplied by a dependent repository.
- Loopback only. Tor forwards onion traffic to static-web-server on localhost. The supervisor exposes a private health endpoint for orchestration.
- No hidden HTTPS server. Optional onion HTTPS is left to a downstream image if needed.
- Restart on unhealthy components. Fly does not restart Machines because a health check failed, so the Rust supervisor exits nonzero when Tor or the web server remains unhealthy and the platform restart policy brings the container back.
- Reusable base image. Site content, onion keys, Fly configuration, and deployment belong in the consuming repository.

## Supervisor

The `shallot` binary runs as PID 1 and the container entrypoint. It starts Tor and static-web-server with inherited stdout/stderr and supervises both:

- Tor defaults to `tor -f /etc/tor/torrc`.
- static-web-server defaults to `static-web-server --host 127.0.0.1 --port 8080 --root /srv/site --health --log-level info` plus the hardening flags described in [SECURITY.md](SECURITY.md). The `--log-level` value follows `LOG_LEVEL`.

Health is checked every `CHECK_INTERVAL_SECONDS`. Tor is healthy when the control port reports bootstrap progress `100` and network liveness `up`. The web server is healthy when `GET http://WEB_HOST:WEB_PORT/health` returns `200`. If `ONION_HOSTNAME` is set, the supervisor also verifies that the onion hostname file matches it.

## Logging

Logging is controlled by `LOG_LEVEL` (default `info`). The supervisor logs at the same threshold, and the threshold is also passed to static-web-server as `--log-level`, so successful and failed reads appear in the default log stream and can be made quieter (`warn`, `error`) or more verbose (`debug`, `trace`) from one setting.

- Tor's default torrc uses `Log warn stdout`. Tor warnings and errors appear, while the notice-level control connection messages caused by health polling stay quiet.
- The supervisor logs `shallot: tor bootstrapped 100%` when Tor reaches full bootstrap, `shallot: health ok ...` when health becomes healthy and every `HEALTH_LOG_INTERVAL_SECONDS` afterward, and warnings on transitions to unhealthy. Per-check debug lines appear at `debug`; `HEALTH_LOG_INTERVAL_SECONDS=0` disables the periodic summary.
- static-web-server logs `incoming request` and error-page warnings at `info`, including successful and failed reads. Its `/health` probes are only logged at `debug`.

The supervisor exposes an HTTP health server on `HEALTH_HOST:HEALTH_PORT`:

- `GET /health` returns `200` only when Tor and the web server are both healthy, otherwise `503`.
- `GET /livez` returns the same status.
- Other paths return `404`.

This endpoint is intended for orchestration checks only. Do not route a public service to it.

## Exit behavior

- If either child exits unexpectedly, the supervisor logs it, stops the other child with `SIGTERM` (then `SIGKILL` after `SHUTDOWN_TIMEOUT_SECONDS`), and exits `1`.
- If health checks fail past `STARTUP_GRACE_SECONDS` and `FAILURE_THRESHOLD` consecutive failures, the supervisor logs the reason, stops both children, and exits `1` so the platform restart policy can restart the container.
- On `SIGTERM` or `SIGINT`, the supervisor forwards termination to both children, waits up to `SHUTDOWN_TIMEOUT_SECONDS`, kills any remaining processes, and exits `0`.
- Setup failures (invalid configuration, failure to bind the health server, or failure to start a child) exit `2`.

## Container image

The image defaults are the supervisor defaults: Tor runs `-f /etc/tor/torrc`, and static-web-server serves `/srv/site` on `127.0.0.1:8080`. The image sets `TOR_BIN=/usr/local/bin/run-tor` and `WEB_BIN=/usr/local/bin/run-web`; these wrappers drop privileges as described in [SECURITY.md](SECURITY.md).

The runtime contains C Tor from Debian 13 (`trixie`) and static-web-server 2.44.4, downloaded from its GitHub release and verified with a pinned SHA-256 checksum before extraction. Base images are pinned by digest, the apt install uses `--no-install-recommends` and removes package lists, and the image carries OCI labels including `org.opencontainers.image.source`. The image contains no site content beyond a placeholder `/srv/site/index.html`, no onion keys, and no Fly configuration. No public HTTP or HTTPS listener is included; only the private orchestration health port `8081` is exposed. `ONION_HOSTNAME` is unset by default so a standalone container generates a fresh onion key and skips hostname verification.

## Integration with platform checks

On Fly, top-level `[checks]` do not route traffic and do not restart a Machine themselves. The supervisor exits nonzero when Tor or the web server stays unhealthy, and the `[[restart]] policy = "always"` setting restarts the Machine. The platform configuration belongs in the consuming repository; see [DEPLOYMENT.md](DEPLOYMENT.md).
