# shallot
[![License](https://img.shields.io/github/license/tweedge/shallot)](https://github.com/tweedge/shallot)
[![Image](https://img.shields.io/github/v/release/tweedge/shallot?label=ghcr.io)](https://github.com/tweedge/shallot/pkgs/container/shallot)
[![CI](https://github.com/tweedge/shallot/actions/workflows/ci.yml/badge.svg)](https://github.com/tweedge/shallot/actions/workflows/ci.yml)
[![Container](https://github.com/tweedge/shallot/actions/workflows/container.yml/badge.svg)](https://github.com/tweedge/shallot/actions/workflows/container.yml)
[![hey i'm tweedge](https://chris.partridge.tech/images/badges/blog.svg)](https://chris.partridge.tech)
[![i do nerd stuff](https://chris.partridge.tech/images/badges/mastodon.svg)](https://cybersecurity.theater/@tweedge)
[![come say hi](https://chris.partridge.tech/images/badges/bluesky.svg)](https://bsky.app/profile/tweedge.net)

Serving a static site as a Tor onion service usually means stitching together C Tor, a web server, a health check, and a restart policy, then hoping the defaults do not expose a public port or leave onion keys readable. shallot is a small container image that packages [C Tor](https://www.torproject.org/), [static-web-server](https://github.com/static-web-server/static-web-server), and a Rust supervisor into one image with secure defaults. It runs as a standalone container or on Fly.io without opening a public web port. Site content, onion keys, and deployment configuration stay in the consuming repository.

I deploy shallot on [Fly.io](https://fly.io), which builds and runs the image as microVMs. shallot fits comfortably in 256 MB of RAM, which Fly offers cheaply, and it needs no static public IP address or port forwarding. Running multiple Machines gives a simple, if imperfect, form of failover, though this setup does not use all of Fly's network features. It is a cheap, easy, and secure fit for a static onion site.

## Quick start

Run the published image with Docker, mounting a site directory and a volume for Tor's state and onion keys:

```bash
docker volume create shallot-tor
docker run -d --name shallot --restart unless-stopped \
  -p 127.0.0.1:8081:8081 \
  -v shallot-tor:/var/lib/tor \
  -v ./site:/srv/site:ro \
  ghcr.io/tweedge/shallot:latest
docker exec shallot cat /var/lib/tor/onion/hostname
```

The mounted site must be readable by `www-data` (`0755` directories and `0644` files). Tor connects outbound to the Tor network, so there is no public port to publish; port `8081` is the private health endpoint and is published on loopback here. The health endpoint returns `503` until Tor bootstraps and static-web-server is ready, then `200`:

```bash
curl http://127.0.0.1:8081/health
```

To build the image from source instead, see [Development](docs/DEVELOPMENT.md). For Fly.io, digest pinning, and downstream images, see [Deployment](docs/DEPLOYMENT.md).

## Common uses and options

- Replace site content: mount or `COPY` files into `/srv/site`. The image ships only a placeholder page.
- Persist onion keys: mount a volume at `/var/lib/tor`. Back up `/var/lib/tor/onion` (especially `hs_ed25519_secret_key`) securely; losing it changes the `.onion` address.
- Assert the onion hostname: set `ONION_HOSTNAME=yourhostname.onion` and the supervisor verifies `/var/lib/tor/onion/hostname` matches on every health check.
- Delay restart on slow networks: set `STARTUP_GRACE_SECONDS` (default `60`) so the supervisor does not exit before Tor bootstrap completes.
- Tune log verbosity: `LOG_LEVEL` (default `info`) controls both supervisor and static-web-server logs, including request activity; use `warn` or `error` for quieter logs and `debug` or `trace` for more detail. `HEALTH_LOG_INTERVAL_SECONDS` (default `300`) controls periodic healthy summaries.
- Keep the health endpoint private: the default `HEALTH_HOST=0.0.0.0` exists for Fly orchestration. For plain `docker run`, publish on loopback or set `HEALTH_HOST=127.0.0.1`.
- Override Tor settings: mount or `COPY` your own torrc to `/etc/tor/torrc`. Keep the control and hidden service contract paths documented in [Configuration](docs/CONFIG.md), and see [Security](docs/SECURITY.md) and [Performance](docs/PERFORMANCE.md) before changing Tor options such as single onion mode.

Every environment variable, default, and torrc contract requirement is in [docs/CONFIG.md](docs/CONFIG.md).

## Additional documentation

- [Configuration](docs/CONFIG.md): every environment variable, default, and the torrc contract.
- [Security](docs/SECURITY.md): default torrc hardening, SAFECOOKIE control auth, container least privilege, and residual risks.
- [Performance](docs/PERFORMANCE.md): onion service latency, single onion mode tradeoffs, and health check overhead.
- [Design](docs/DESIGN.md): supervisor behavior, health state machine, exit codes, and image contents.
- [Deployment](docs/DEPLOYMENT.md): published image, standalone container, digest pinning, downstream images, and Fly.io.
- [Testing](docs/TESTING.md): test suites, what CI proves in the container integration test, and how to run it locally.
- [Development](docs/DEVELOPMENT.md): repository layout, building from source, and local checks.
- [Releasing](docs/RELEASING.md): tag rules, multi-architecture image tags, and SBOMs.
- [AGENTS.md](AGENTS.md): conventions for coding agents working on shallot.

## License

MIT - see [LICENSE](LICENSE).
