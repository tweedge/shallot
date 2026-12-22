# Agent conventions

## What this repository is

Shallot is a reusable container image for serving a static site as a Tor onion service. It contains C Tor, static-web-server, and a Rust supervisor and healthchecker. It does not contain site content, onion private keys, or Fly deployment configuration for a particular site.

The supervisor is a standalone Rust binary (`src/`). Configuration comes from environment variables, and the full contract (defaults, health checks, exit codes, Tor control requirements) is documented in `README.md`. Integration tests in `tests/` use local fake Tor control and web servers and must not require Tor or static-web-server to be installed. `tests/image_config.rs` statically checks the default torrc and Dockerfile contract.

Container files: `torrc/torrc` (default torrc copied to `/etc/tor/torrc`), `docker/run-tor.sh` and `docker/run-web.sh` (privilege-dropping wrappers invoked via `TOR_BIN`/`WEB_BIN`), `docker/index.html` (placeholder site page), and `Dockerfile` (multi-stage build with digest-pinned bases and checksum-verified static-web-server). `.github/workflows/container.yml` builds the image and runs a standalone Tor end-to-end integration test, including SIGTERM shutdown. `.github/workflows/release.yml` runs on pushed `vX.Y.Z` tags (including hyphenated pre-release tags), builds and pushes the multi-architecture image to `ghcr.io/tweedge/shallot`, generates per-architecture SPDX SBOMs with Syft, and creates a GitHub release with the SBOMs attached.

## Rules

- **Keep it simple.** Prefer small explicit modules and boring code over abstraction. The Rust supervisor should have minimal dependencies and no unsafe code.
- **Secure defaults.** The default torrc must remain a minimally modified Tor configuration and must not enable single onion mode. Single onion overrides belong in the consuming repository.
- **Loopback only.** Tor control, static-web-server, and any internal health probes should bind to loopback unless a deliberately documented orchestration port is required. Do not expose a public HTTP service from this image. The default torrc contract paths and control settings are checked by `tests/image_config.rs`; keep downstream torrc overrides preserving them.
- **No secrets in the image.** Onion keys and credentials are mounted at runtime by the consuming deployment.
- **Standalone and Fly compatible.** Changes must work as a plain container and under Fly.io.
- **Integration tests in CI.** Container behavior, Tor configuration validation, and supervisor restart behavior need automated coverage in CI.
- **Formatting and lints.** `cargo fmt --all --check` and `cargo clippy --locked --all-targets -- -D warnings` run in `.github/workflows/ci.yml`.
- **Tests.** `cargo test --locked --all-targets` runs in CI. Every behavior change needs a test.
- **Dependencies.** `cargo audit --deny warnings` and `cargo deny check` run in CI, and Dependabot tracks Cargo, Actions, and container updates where applicable.
- **Workflow security.** zizmor, actionlint, dependency review, gitleaks, and Semgrep run in `.github/workflows/security.yml`. Actions are pinned to commit SHAs and workflows declare least-privilege permissions. The release workflow is tag-only: it never runs on pull requests, grants `packages: write` and `contents: write` only to its single publish job, and pushes with the built-in `GITHUB_TOKEN`. Do not add `pull_request` triggers or write permissions to it. Release image tags and SBOM naming are documented in `README.md`; GHCR package visibility is a one-time manual repository setting, not something the workflow can change.
- **Releases.** Tags matching `vX.Y.Z` or `vX.Y.Z-<pre-release>` publish a multi-architecture (`linux/amd64`, `linux/arm64`) image with semver, major/minor aliases, `latest` for stable tags only, and a `sha-<short-sha>` tag, plus per-architecture SPDX SBOMs on a generated GitHub release. Do not create tags or releases from agent work unless explicitly asked.
- **Gates and tests are reviewed.** `.github/CODEOWNERS` covers `.github/`, `src/`, `tests/`, container configuration, and quality gate files.
- **goodbar audits itself.** `.github/workflows/goodbar.yml` runs the audit on every pull request and fails below grade A. Run `goodbar audit . --write` after gate changes so `goodbar.audit.json` stays current, and run `goodbar audit . --online` locally before pushing.
- **Pull requests are watched until green.** After opening a pull request, check `gh pr checks <number>` and review failures rather than leaving checks pending. Do not describe work as complete while required checks are failing.
- **Keep documentation current.** Update this file and the README in the same change when layout, build, test, or deployment behavior changes.
