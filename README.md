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
  - `tor.rs`: Tor control protocol checks with SAFECOOKIE authentication.
  - `http.rs`: minimal HTTP health client for static-web-server.
  - `health.rs`: orchestration health server (`/health` and `/livez`).
  - `supervisor.rs`: child process lifecycle, health state machine, signals.
- `tests/`: integration tests using local fake Tor control and web servers; no Tor or static-web-server installation is required; `image_config.rs` checks the torrc, Dockerfile, and container workflow contract; `integration_script.bats` tests the container integration script itself with fake `docker` and `curl` binaries.
- `scripts/integration-test.sh`: end-to-end standalone container integration test invoked by CI on every pull request.
- `torrc/torrc`: default secure torrc copied to `/etc/tor/torrc` in the image.
- `docker/`: small privilege-dropping wrappers for Tor and static-web-server plus the placeholder index page.
- `Dockerfile`: multi-stage image containing Debian Tor, checksum-verified static-web-server, and the supervisor.
- `.github/workflows/`: format, lint, build, test, container integration, release publishing, security, and goodbar checks.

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
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /var/lib/tor/control_auth_cookie
HiddenServiceDir /var/lib/tor/onion
```

The supervisor authenticates with Tor's `SAFECOOKIE` method over the loopback control connection. It sends `PROTOCOLINFO 1`, requires `SAFECOOKIE` in `METHODS`, and requires the reported `COOKIEFILE` to match `TOR_CONTROL_COOKIE_FILE`. It then sends `AUTHCHALLENGE SAFECOOKIE <ClientNonce>` with a fresh random 32-byte nonce, verifies Tor's `SERVERHASH` with HMAC-SHA256 (key: Tor's fixed server-to-controller constant; message: `Cookie || ClientNonce || ServerNonce`), and sends `AUTHENTICATE <ClientHash>` using the matching controller-to-server HMAC. The cookie is never sent over the socket, never logged, and does not appear in error text; server-supplied authentication error text is redacted. `CookieAuthentication 1` is still required because Tor creates the cookie file for both `COOKIE` and `SAFECOOKIE`; Tor has no torrc option to disable the legacy `COOKIE` method server-side, but the supervisor never uses it and will not fall back to it. `ONION_HOSTNAME` is optional so standalone deployments can generate a fresh onion key and skip the hostname assertion.

## Container image

The image defaults are the supervisor defaults: Tor runs `-f /etc/tor/torrc`, and static-web-server serves `/srv/site` on `127.0.0.1:8080`. The image sets `TOR_BIN=/usr/local/bin/run-tor` and `WEB_BIN=/usr/local/bin/run-web`; these wrappers use `setpriv` so Tor runs as `debian-tor` and static-web-server runs as `www-data`. The supervisor stays root so it can read Tor's control cookie and signal children that have dropped privileges; `/var/lib/tor` is mode `0700` owned by `debian-tor`, onion files are mode `0600`, and the cookie file is mode `0600`, so the web server cannot read onion keys or the cookie. On startup the Tor wrapper fixes ownership and modes on `/var/lib/tor` (without following symlinks), which covers root-owned Fly volumes and bind mounts, then drops privileges with no-new-privs before executing Tor.

The supervisor passes explicit static-web-server hardening flags: `--security-headers` (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: frame-ancestors 'self'`), `--directory-listing=false`, `--ignore-hidden-files=true`, and `--disable-symlinks=true`.

The runtime contains C Tor from Debian 13 (`trixie`) and static-web-server 2.44.4, downloaded from its GitHub release and verified with a pinned SHA-256 checksum before extraction. Base images are pinned by digest, the apt install uses `--no-install-recommends` and removes package lists, and the image carries OCI labels including `org.opencontainers.image.source`. The image contains no site content beyond a placeholder `/srv/site/index.html`, no onion keys, and no Fly configuration. No public HTTP or HTTPS listener is included; only the private orchestration health port `8081` is exposed. The health server defaults to `HEALTH_HOST=0.0.0.0` because Fly needs the port reachable from the orchestrator; for a plain `docker run`, publish it on loopback (`-p 127.0.0.1:8081:8081`) or set `HEALTH_HOST=127.0.0.1` to keep it off other interfaces. `ONION_HOSTNAME` is unset by default so a standalone container generates a fresh onion key and skips hostname verification.

### Releases and container images

Tagged releases are published to GitHub Container Registry as `ghcr.io/tweedge/shallot`. Pushing a semver tag such as `v1.2.3` runs `.github/workflows/release.yml`, which builds a multi-architecture image for `linux/amd64` and `linux/arm64` and pushes it with these tags:

- `1.2.3` (full version)
- `1.2` and `1` (moving minor and major aliases)
- `latest` (stable releases only)
- `sha-<short-sha>` (the tagged commit)

Pre-release tags such as `v2.0.0-rc.1` publish the full version tag (`2.0.0-rc.1`) and the `sha-<short-sha>` tag, but do not move `latest` or the major/minor aliases; the GitHub release is marked as a pre-release. The workflow creates a GitHub release for the tag and attaches per-architecture SPDX SBOMs named `shallot-<git-tag>-amd64.spdx.json` and `shallot-<git-tag>-arm64.spdx.json` (for example `shallot-v1.2.3-amd64.spdx.json`). BuildKit also attaches SBOM and provenance attestations to the published image index.

The package is linked to this repository through the `org.opencontainers.image.source` label, and is expected to be public. GHCR creates new packages private by default; if `ghcr.io/tweedge/shallot` is not anonymously pullable after the first release, open the package settings page, find the Danger Zone, and change visibility to Public. The release workflow's `GITHUB_TOKEN` cannot change package visibility, so this is a one-time manual step. Pulling a public package needs no login; for a private package, authenticate with `docker login ghcr.io` and a token that has `read:packages`.

The maintainer-facing aliases (`1.2`, `1`, `latest`) and even full version tags are mutable registry tags. For reproducible consumers, pin an immutable digest. Resolve the multi-architecture index digest for a release tag with:

```bash
docker buildx imagetools inspect ghcr.io/tweedge/shallot:1.2.3
```

The `Digest:` line is the multi-architecture index digest, which is the value to pin for downstream images so Docker can select the right `linux/amd64` or `linux/arm64` image for the platform building or running the container. `docker buildx imagetools inspect ghcr.io/tweedge/shallot:1.2.3 --format '{{.Manifest.Digest}}'` prints just the index digest. This registry query is the preferred way to resolve a release digest. If you already pulled the image, `docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/tweedge/shallot:1.2.3` normally shows the same multi-architecture index digest that the daemon recorded for the tag, though `RepoDigests` reflects what the daemon fetched and can contain multiple entries (or a platform manifest digest if you pulled by platform or digest), so prefer `imagetools inspect` when accuracy matters. GitHub also lists image digests on the package's version page and in the `ghcr.io/tweedge/shallot@sha256:...` reference printed by `docker pull`.

A downstream image can use the published image as its base, add site content and overrides, and pin both the version tag and the digest:

```dockerfile
FROM ghcr.io/tweedge/shallot:1.2.3@sha256:<index-digest>

COPY site/ /srv/site/
COPY torrc/torrc /etc/tor/torrc
```

The pinned digest is what makes the build reproducible; keep the tag alongside it for readability and for tools that reason about versions. Dependabot's `docker` ecosystem can track `FROM` lines and open pull requests when the digest changes, and the same digest can be used directly with `docker run` or `docker pull`:

```bash
docker pull ghcr.io/tweedge/shallot:1.2.3
docker volume create shallot-tor
docker run --rm \
  -p 127.0.0.1:8081:8081 \
  -v shallot-tor:/var/lib/tor \
  -v ./site:/srv/site:ro \
  ghcr.io/tweedge/shallot:1.2.3
```

`COPY` preserves read permissions from the build context, so make sure added site files are readable by `www-data` (`0644` files and `0755` directories, the usual defaults). Any replacement torrc must keep the contract paths checked by the supervisor and tests; see the next section.

### torrc overrides

`/etc/tor/torrc` is the minimal default in `torrc/torrc`: foreground, notice logs to stdout, `SafeLogging 1`, `ClientOnly 1` (never relay even if an ORPort is accidentally configured), `NoExec 1` (never launch helper executables), `DataDirectory /var/lib/tor`, `HiddenServiceDir /var/lib/tor/onion`, `HiddenServicePort 80 127.0.0.1:8080`, loopback-only control port `127.0.0.1:9051` with cookie authentication at `/var/lib/tor/control_auth_cookie`, and `SocksPort 0`. It is deliberately not a single onion service; `HiddenServiceSingleHopMode` and `HiddenServiceNonAnonymousMode` are not enabled. Tor's `Sandbox 1` syscall sandbox is not enabled: it requires Tor built with seccomp support and has not been verified in CI containers on both supported architectures, so it remains a candidate follow-up.

A consuming repository can replace `/etc/tor/torrc` in its own image (`COPY my-torrc /etc/tor/torrc`) or mount one, for example to enable single onion mode or tune performance. Any replacement must keep the control and hidden service contract paths the supervisor checks: `ControlPort 127.0.0.1:9051`, `CookieAuthentication 1`, `CookieAuthFile /var/lib/tor/control_auth_cookie`, `HiddenServiceDir /var/lib/tor/onion`, and a forward from onion port 80 to the web server on `127.0.0.1:8080`. Keep control and SOCKS listeners on loopback or disabled. Keep the supervisor's `SAFECOOKIE` authentication working: do not disable `CookieAuthentication` or move the cookie file without updating `TOR_CONTROL_COOKIE_FILE`.

### Security model and runtime hardening

The image follows Tor and container least-privilege practices:

- Onion keys and the control cookie live under `/var/lib/tor`, mode `0700`, owned by `debian-tor`. Onion files are mode `0600`; the web server runs as `www-data` and cannot read them. Tor logs use `SafeLogging 1`.
- The root supervisor is needed to read the `0600` Tor cookie and to signal children that dropped to `debian-tor` and `www-data`. The only inbound listener in the image is the private orchestration health endpoint on port `8081`; there is no public HTTP/HTTPS listener. Tor and static-web-server children run with `no-new-privs` and cleared supplementary groups through `setpriv`.
- The container works with a read-only root filesystem and `/tmp` as tmpfs. The CI integration test runs the service with `--read-only`, a `noexec,nosuid,nodev` `/tmp` tmpfs, `--security-opt no-new-privileges:true`, and all capabilities dropped except `CHOWN`, `DAC_READ_SEARCH`, `FOWNER`, `KILL`, `SETGID`, and `SETUID`. Those are the capabilities needed by the startup chown/chmod, cookie read, `setpriv` drop, and child signalling. A plain `docker run` works without those flags.
- Recommended standalone runtime flags:

```bash
docker run --rm \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --security-opt no-new-privileges:true \
  --cap-drop=ALL \
  --cap-add=CHOWN --cap-add=DAC_READ_SEARCH --cap-add=FOWNER \
  --cap-add=KILL --cap-add=SETGID --cap-add=SETUID \
  -p 127.0.0.1:8081:8081 \
  -v shallot-tor:/var/lib/tor \
  -v ./site:/srv/site:ro \
  ghcr.io/tweedge/shallot:1.2.3
```

- Onion service keys are the service identity. Back up `/var/lib/tor/onion` (especially `hs_ed25519_secret_key`) securely; losing them changes the `.onion` address, and leaking them lets others impersonate the service. Do not bake keys into images or commit them to a repository. No public listener is opened for the onion service: Tor makes outbound connections only. This image does not provide onion HTTPS by default; if TLS is needed, terminate it in a downstream image or proxy on loopback.
- Residual risks: the supervisor remains root inside the container; Tor is the Debian package and receives security updates when the image is rebuilt; `Sandbox 1` is not enabled; the health endpoint is unauthenticated HTTP on its bind address and must only be published to loopback or a private orchestration network.

### Standalone container

```bash
docker build -t shallot .
docker volume create shallot-tor
docker run --rm \
  -p 127.0.0.1:8081:8081 \
  -v shallot-tor:/var/lib/tor \
  -v ./site:/srv/site:ro \
  shallot
```

No public port is needed: the onion service is outbound to the Tor network, and the container does not accept inbound connections for it. Publish `8081` on loopback only if you want a local health probe: `curl http://127.0.0.1:8081/health`. Read the generated onion hostname from the volume (`/var/lib/tor/onion/hostname`) or mount provisioned keys there. The mounted site must be readable by `www-data` (mode `0755` directories and `0644` files on the host is enough).

### Fly.io

The image works as a Fly Machine without any Fly-specific files in this repository. A consuming app can use a configuration like this:

```toml
app = "my-onion-site"

[[mounts]]
  source = "tor_data"
  destination = "/var/lib/tor"

[[restart]]
  policy = "always"

[checks]
  [checks.health]
    type = "http"
    port = 8081
    path = "/health"
    method = "get"
    grace_period = "3m"
    interval = "30s"
    timeout = "10s"
```

- Do not add `[http_service]` or `[[services]]` sections; there is no public service to route. The onion service connects outbound to Tor.
- The top-level check above targets the private health endpoint on port `8081`. It does not route public traffic.
- `[[restart]] policy = "always"` is important because Fly does not restart Machines just because a health check fails, and the supervisor exits nonzero when Tor or the web server stays unhealthy.
- Mount a volume at `/var/lib/tor` so generated or provisioned onion keys persist across releases. Provisioned keys belong in `/var/lib/tor/onion` (`hostname`, `hs_ed25519_public_key`, `hs_ed25519_secret_key`) and can come from a downstream image, Fly `[[files]]` entries, or a pre-populated volume; the Tor wrapper fixes their ownership and modes on startup. Do not bake onion keys into this base image.
- The supervisor's default `STARTUP_GRACE_SECONDS` is 60. If a slow network or host takes longer than that to bootstrap Tor, set `STARTUP_GRACE_SECONDS` in `[env]` so the supervisor does not exit before bootstrap completes. With `[[restart]] policy = "always"` a restart will retry.
- A consuming repository supplies its own Dockerfile and torrc when it needs single onion mode or performance tuning, and can set `ONION_HOSTNAME` if it wants the supervisor to assert the onion hostname.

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
- `HEALTH_HOST` (default `0.0.0.0`): health server bind address. The default is needed for Fly orchestration; for plain `docker run`, publish the port on loopback or set `HEALTH_HOST=127.0.0.1`.
- `HEALTH_PORT` (default `8081`): health server bind port.
- `CHECK_INTERVAL_SECONDS` (default `5`): time between health checks.
- `STARTUP_GRACE_SECONDS` (default `60`): grace period before repeated failures can cause a nonzero exit.
- `FAILURE_THRESHOLD` (default `3`): consecutive failed checks required to become fatal after the grace period.
- `SHUTDOWN_TIMEOUT_SECONDS` (default `10`): time to wait after `SIGTERM` before sending `SIGKILL` to children.
- `ONION_HOSTNAME` (default unset): expected onion hostname. When unset, hostname verification is disabled.
- `ONION_HOSTNAME_FILE` (default `/var/lib/tor/onion/hostname`): file containing Tor's generated onion hostname.

## Integration testing

`.github/workflows/container.yml` builds the image and runs `scripts/integration-test.sh` on every pull request and on pushes to `main`. Each step prints a `PASS:` line and the script fails with diagnostics if any check fails. The test proves:

- The default torrc validates with `tor --verify-config`.
- The container starts and the supervisor `/health` endpoint returns `200`, which covers Tor bootstrap `100`, Tor network liveness `up`, and static-web-server `/health` returning `200`.
- static-web-server itself serves the mounted test page (`test/hello-world` content) on loopback `127.0.0.1:8080`, verified by a pinned `curlimages/curl` probe container sharing the service container's network namespace. This checks the web server directly without adding curl to the runtime image.
- The service container runs with a read-only root filesystem, a noexec `/tmp` tmpfs, `no-new-privileges`, and the minimal capability set.
- static-web-server responses include the security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: frame-ancestors 'self'`).
- Tor data directory, onion directory, cookie, and onion secret key have `0700`/`0600` modes owned by `debian-tor`, and `www-data` cannot read the onion secret key.
- Tor is up: the control auth cookie exists, the onion hostname is a valid 56-character v3 `.onion` address, Tor logs contain `Bootstrapped 100%`, and the supervisor logs health checks passing.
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

## Development

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --all-targets
cargo test --locked --all-targets
bats tests/integration_script.bats
goodbar audit . --online
cargo audit --deny warnings
cargo deny check
```

The repository is gated by goodbar and GitHub branch protection. See `AGENTS.md` for agent conventions.
