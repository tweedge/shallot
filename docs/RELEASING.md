# Releasing

Tagged releases are published to GitHub Container Registry as `ghcr.io/tweedge/shallot`. Pushing a semver tag such as `v1.2.3` runs `.github/workflows/release.yml`, which builds a multi-architecture image for `linux/amd64` and `linux/arm64` and pushes it with these tags:

- `1.2.3` (full version)
- `1.2` and `1` (moving minor and major aliases; `0.x` releases also publish a `0` alias)
- `latest` (stable releases only)
- `sha-<short-sha>` (the tagged commit)

Pre-release tags such as `v2.0.0-rc.1` publish the full version tag (`2.0.0-rc.1`) and the `sha-<short-sha>` tag, but do not move `latest` or the major/minor aliases; the GitHub release is marked as a pre-release.

The workflow creates a GitHub release for the tag and attaches per-architecture SPDX SBOMs named `shallot-<git-tag>-amd64.spdx.json` and `shallot-<git-tag>-arm64.spdx.json` (for example `shallot-v1.2.3-amd64.spdx.json`). BuildKit also attaches SBOM and provenance attestations to the published image index. The release workflow and repository agent conventions are the source of truth for tag rules and SBOM naming.

The release workflow is tag-only. It never runs on pull requests and grants `packages: write` and `contents: write` only to its single publish job, pushing with the built-in `GITHUB_TOKEN`. Package visibility is a one-time manual repository setting; see [DEPLOYMENT.md](DEPLOYMENT.md).
