# shallot

A small container that serves a static site as a Tor onion service.

Shallot combines the C Tor daemon, [static-web-server](https://github.com/static-web-server/static-web-server), and a Rust supervisor and healthchecker in a single image. It is designed to run as a standalone container or as a Fly.io app without exposing a public web port.

## Design goals

- Secure defaults. The default torrc is a minimally modified Tor configuration and is not a single onion service. Single onion mode is an explicit override supplied by a dependent repository.
- Loopback only. Tor forwards onion traffic to static-web-server on localhost. The supervisor exposes a private health endpoint for orchestration.
- No hidden HTTPS server. Optional onion HTTPS is left to a downstream image if needed.
- Restart on unhealthy components. Fly does not restart Machines because a health check failed, so the Rust supervisor exits nonzero when Tor or the web server remains unhealthy and the platform restart policy brings the container back.
- Reusable base image. Site content, onion keys, Fly configuration, and deployment belong in the consuming repository.

## Planned repository layout

- `src/`: Rust supervisor and healthchecker.
- `torrc/`: default secure torrc and documentation for overrides.
- `Dockerfile`: runtime image containing Tor, static-web-server, and the supervisor.
- `.github/workflows/`: format, lint, build, test, security, integration, and image publication jobs.
- `tests/`: integration and container tests.

## Development

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --all-targets
cargo test --locked --all-targets
goodbar audit . --online
```

The repository is gated by goodbar and GitHub branch protection. See `AGENTS.md` for agent conventions.
