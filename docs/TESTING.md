# Testing

This page covers what CI verifies, what each test suite owns, and how to run the container integration test locally. For the full set of local checks, see [DEVELOPMENT.md](DEVELOPMENT.md).

## Test suites

- `src/*.rs` unit tests: configuration parsing, log levels, HTTP health client parsing, health server endpoints, Tor control protocol parsing and SAFECOOKIE helpers, health tracker rules, and health/log transition logging.
- `tests/supervisor.rs`: integration tests with local fake Tor control and web servers; no Tor or static-web-server installation is required. Covers healthy startup and `/health` 200, `SIGTERM` exit 0, unhealthy grace/threshold exits, child crash exit, missing cookie, and onion hostname match/mismatch.
- `tests/image_config.rs`: static checks for the default torrc contract, Dockerfile runtime contract and digest-pinned bases, the single exposed health port, and the container workflow and integration script log proofs.
- `tests/integration_script.bats`: tests `scripts/integration-test.sh` with fake `docker` and `curl` binaries, including the failure diagnostics.

## Container integration test

`.github/workflows/container.yml` builds the image and runs `scripts/integration-test.sh` on every pull request and on pushes to `main`. Each step prints a `PASS:` line and the script fails with diagnostics if any check fails. The test proves:

- The default torrc validates with `tor --verify-config`.
- The container starts and the supervisor `/health` endpoint returns `200`, which covers Tor bootstrap `100`, Tor network liveness `up`, and static-web-server `/health` returning `200`.
- static-web-server itself serves the mounted test page (`test/hello-world` content) on loopback `127.0.0.1:8080`, verified by a pinned `curlimages/curl` probe container sharing the service container's network namespace. This checks the web server directly without adding curl to the runtime image.
- The service container runs with a read-only root filesystem, a noexec `/tmp` tmpfs, `no-new-privileges`, and the minimal capability set.
- static-web-server responses include the security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: frame-ancestors 'self'`).
- Tor data directory, onion directory, cookie, and onion secret key have `0700`/`0600` modes owned by `debian-tor`, and `www-data` cannot read the onion secret key.
- Tor is up: the control auth cookie exists, the onion hostname is a valid 56-character v3 `.onion` address, the supervisor logs Tor bootstrap completion and periodic healthy summaries, and static-web-server logs successful and failed reads.
- A separate Tor SOCKS client fetches the same test/hello-world page through the onion service end to end.
- The supervisor `/health` endpoint remains `200` after the onion fetch, and the container exits `0` on `SIGTERM`.

On failure the script dumps container state, service and client container logs, and the last health, direct web probe, and onion fetch results before removing its temporary containers, volume, network, and work directory.

Run it locally with Docker and curl installed (no Tor or static-web-server installation is needed on the host):

```bash
docker build --tag shallot:test .
scripts/integration-test.sh shallot:test
```

The shell tests for the script's happy path and failure diagnostics use fake `docker` and `curl` binaries and run in CI:

```bash
bats tests/integration_script.bats
shellcheck docker/run-tor.sh docker/run-web.sh scripts/integration-test.sh
```
