# Deployment

This page covers running the published image, building a downstream image from it, pinning a digest, and deploying on Fly.io.

## Published image

Tagged releases are published to GitHub Container Registry as `ghcr.io/tweedge/shallot` for `linux/amd64` and `linux/arm64`. The package is linked to this repository through the `org.opencontainers.image.source` label and is expected to be public. GHCR creates new packages private by default; if `ghcr.io/tweedge/shallot` is not anonymously pullable after the first release, open the package settings page, find the Danger Zone, and change visibility to Public. The release workflow's `GITHUB_TOKEN` cannot change package visibility, so this is a one-time manual step. Pulling a public package needs no login; for a private package, authenticate with `docker login ghcr.io` and a token that has `read:packages`.

See [RELEASING.md](RELEASING.md) for the tag rules, release workflow, and SBOMs.

## Standalone container

No public port is needed: the onion service connects outbound to the Tor network, and the container does not accept inbound connections for it. Publish `8081` on loopback only if you want a local health probe.

A longer-lived version of the quick start:

```bash
docker volume create shallot-tor
docker run -d --name shallot --restart unless-stopped \
  -p 127.0.0.1:8081:8081 \
  -v shallot-tor:/var/lib/tor \
  -v ./site:/srv/site:ro \
  ghcr.io/tweedge/shallot:latest
```

The mounted site must be readable by `www-data` (mode `0755` directories and `0644` files on the host is enough). Read the generated onion hostname from the volume with `docker exec shallot cat /var/lib/tor/onion/hostname`, or mount provisioned keys at `/var/lib/tor/onion`. Check health with `curl http://127.0.0.1:8081/health`; it returns `503` until Tor has bootstrapped and static-web-server is healthy.

For the read-only root filesystem and reduced-capability runtime flags used by CI, see [SECURITY.md](SECURITY.md).

## Digest pinning and downstream images

The maintainer-facing aliases (`1.2`, `1`, `latest`) and even full version tags are mutable registry tags. For reproducible consumers, pin an immutable digest. Resolve the multi-architecture index digest for a release tag with:

```bash
docker buildx imagetools inspect ghcr.io/tweedge/shallot:0.1.0
```

The `Digest:` line is the multi-architecture index digest, which is the value to pin for downstream images so Docker can select the right `linux/amd64` or `linux/arm64` image for the platform building or running the container. `docker buildx imagetools inspect ghcr.io/tweedge/shallot:0.1.0 --format '{{.Manifest.Digest}}'` prints just the index digest. This registry query is the preferred way to resolve a release digest. If you already pulled the image, `docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/tweedge/shallot:0.1.0` normally shows the same multi-architecture index digest that the daemon recorded for the tag, though `RepoDigests` reflects what the daemon fetched and can contain multiple entries (or a platform manifest digest if you pulled by platform or digest), so prefer `imagetools inspect` when accuracy matters. GitHub also lists image digests on the package's version page and in the `ghcr.io/tweedge/shallot@sha256:...` reference printed by `docker pull`.

A downstream image can use the published image as its base, add site content and overrides, and pin both the version tag and the digest:

```dockerfile
FROM ghcr.io/tweedge/shallot:0.1.0@sha256:<index-digest>

COPY site/ /srv/site/
COPY torrc/torrc /etc/tor/torrc
```

The pinned digest is what makes the build reproducible; keep the tag alongside it for readability and for tools that reason about versions. Dependabot's `docker` ecosystem can track `FROM` lines and open pull requests when the digest changes, and the same digest can be used directly with `docker run` or `docker pull`.

`COPY` preserves read permissions from the build context, so make sure added site files are readable by `www-data` (`0644` files and `0755` directories, the usual defaults). Any replacement torrc must keep the contract paths checked by the supervisor and tests; see [CONFIG.md](CONFIG.md).

## Fly.io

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
