# Development

This page covers the repository layout, building from source, and the local checks. For detailed test coverage and how to run the integration test, see [TESTING.md](TESTING.md). Agent conventions live in [AGENTS.md](../AGENTS.md).

## Repository layout

- `src/`: Rust supervisor and healthchecker.
  - `config.rs`: environment parsing and defaults.
  - `tor.rs`: Tor control protocol checks with SAFECOOKIE authentication.
  - `http.rs`: minimal HTTP health client for static-web-server.
  - `health.rs`: orchestration health server (`/health` and `/livez`).
  - `supervisor.rs`: child process lifecycle, health state machine, signals.
- `tests/`: local integration tests with fake Tor control and web servers; no Tor or static-web-server installation is required. `image_config.rs` checks the torrc, Dockerfile, and container workflow contract; `integration_script.bats` tests the container integration script itself with fake `docker` and `curl` binaries.
- `scripts/integration-test.sh`: end-to-end standalone container integration test invoked by CI on every pull request.
- `torrc/torrc`: default secure torrc copied to `/etc/tor/torrc` in the image.
- `docker/`: small privilege-dropping wrappers for Tor and static-web-server plus the placeholder index page.
- `Dockerfile`: multi-stage image containing Debian Tor, checksum-verified static-web-server, and the supervisor.
- `.github/workflows/`: format, lint, build, test, container integration, release publishing, security, and goodbar checks.
- `docs/`: configuration, security, performance, design, deployment, testing, and release notes.

## Building from source

Build the Rust supervisor and image locally with Docker:

```bash
cargo build --locked --release
docker build -t shallot .
```

The container build downloads Tor from Debian and static-web-server from its GitHub release with a pinned checksum; no Tor or static-web-server installation is needed on the host.

## Local checks

These are the checks the repository expects; the CI workflows run the same commands:

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --all-targets
cargo test --locked --all-targets
bats tests/integration_script.bats
shellcheck docker/run-tor.sh docker/run-web.sh scripts/integration-test.sh
bash -n docker/run-tor.sh docker/run-web.sh scripts/integration-test.sh
goodbar audit . --online
cargo audit --deny warnings
cargo deny check
```

After changing gates, update the committed audit with `goodbar audit . --write` and confirm `goodbar verify .` has no drift.

The repository is gated by goodbar and GitHub branch protection. Update this file, the README, and the relevant docs when layout, build, test, or deployment behavior changes.
