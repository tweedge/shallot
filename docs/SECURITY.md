# Security model

This page covers what shallot hardens by default, how Tor control authentication works, and what remains the operator's responsibility. It is for people deploying the image or building a downstream image from it.

## Defaults

The default torrc in `torrc/torrc` is a minimally modified Tor configuration for one onion service. It runs in the foreground with warning-and-error logs to stdout and sets `SafeLogging 1`, `ClientOnly 1` (never relay even if an ORPort is accidentally configured), `NoExec 1` (never launch helper executables), `DataDirectory /var/lib/tor`, `HiddenServiceDir /var/lib/tor/onion`, `HiddenServicePort 80 127.0.0.1:8080`, a loopback-only control port `127.0.0.1:9051` with cookie authentication at `/var/lib/tor/control_auth_cookie`, and `SocksPort 0`.

The default is not a single onion service. `HiddenServiceSingleHopMode` and `HiddenServiceNonAnonymousMode` are not enabled, because single onion mode trades away service-side location anonymity. See [PERFORMANCE.md](PERFORMANCE.md) for the latency tradeoff and how to opt in as a downstream image.

Tor's `Sandbox 1` syscall sandbox is not enabled: it requires Tor built with seccomp support and has not been verified in CI containers on both supported architectures. It remains a candidate follow-up.

The supervisor passes explicit static-web-server hardening flags: `--security-headers` (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: frame-ancestors 'self'`), `--directory-listing=false`, `--ignore-hidden-files=true`, `--disable-symlinks=true`, and `--log-level` from `LOG_LEVEL`.

## Tor control authentication

The supervisor authenticates with Tor's `SAFECOOKIE` method over the loopback control connection. It sends `PROTOCOLINFO 1`, requires `SAFECOOKIE` in `METHODS`, and requires the reported `COOKIEFILE` to match `TOR_CONTROL_COOKIE_FILE`. It then sends `AUTHCHALLENGE SAFECOOKIE <ClientNonce>` with a fresh random 32-byte nonce, verifies Tor's `SERVERHASH` with HMAC-SHA256 (key: Tor's fixed server-to-controller constant; message: `Cookie || ClientNonce || ServerNonce`), and sends `AUTHENTICATE <ClientHash>` using the matching controller-to-server HMAC.

The cookie is never sent over the socket, never logged, and does not appear in error text; server-supplied authentication error text is redacted. `CookieAuthentication 1` is still required because Tor creates the cookie file for both `COOKIE` and `SAFECOOKIE`. The supervisor never uses legacy `COOKIE`, will not fall back to it, and does not support Tor builds without `SAFECOOKIE`. `ONION_HOSTNAME` is optional so standalone deployments can generate a fresh onion key and skip the hostname assertion.

## Runtime hardening

- Onion keys and the control cookie live under `/var/lib/tor`, mode `0700`, owned by `debian-tor`. Onion files are mode `0600`; the web server runs as `www-data` and cannot read them. The Tor wrapper refuses symlinked data, onion, and cookie paths, uses `chown -hR` and `find -P` so ownership/mode fixes do not follow symlinks, and drops privileges with `setpriv --no-new-privs` before executing Tor.
- The image sets `TOR_BIN=/usr/local/bin/run-tor` and `WEB_BIN=/usr/local/bin/run-web`. The wrappers use `setpriv` so Tor runs as `debian-tor` and static-web-server runs as `www-data`, with `no-new-privs` and cleared supplementary groups.
- The supervisor stays root so it can read Tor's `0600` control cookie and signal children that have dropped privileges.
- The only inbound listener in the image is the private orchestration health endpoint on port `8081`; there is no public HTTP or HTTPS listener. Tor connects outbound to the Tor network for the onion service.
- Onion service keys are the service identity. Back up `/var/lib/tor/onion` (especially `hs_ed25519_secret_key`) securely; losing them changes the `.onion` address, and leaking them lets others impersonate the service. Do not bake keys into images or commit them to a repository.
- The health endpoint is unauthenticated HTTP on its bind address. It is intended for orchestration checks only; do not route a public service to it. Publish it on loopback or a private orchestration network. The default `HEALTH_HOST=0.0.0.0` exists for Fly; for a plain `docker run`, publish the port as `-p 127.0.0.1:8081:8081` or set `HEALTH_HOST=127.0.0.1`.

The image works with a read-only root filesystem and `/tmp` as tmpfs. The CI integration test runs the service with `--read-only`, a `noexec,nosuid,nodev` `/tmp` tmpfs, `--security-opt no-new-privileges:true`, and all capabilities dropped except `CHOWN`, `DAC_READ_SEARCH`, `FOWNER`, `KILL`, `SETGID`, and `SETUID`. Those are the capabilities needed by the startup chown/chmod, cookie read, `setpriv` drop, and child signalling.

Recommended standalone runtime flags:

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
  ghcr.io/tweedge/shallot:latest
```

A plain `docker run` works without those flags.

## Torrc overrides

A consuming repository can replace `/etc/tor/torrc` in its own image or mount one, for example to enable single onion mode or tune performance. Any replacement must keep the control and hidden service contract paths the supervisor checks and must not expose control or SOCKS ports publicly. [CONFIG.md](CONFIG.md) lists the exact directives and the environment variables to update if paths change.

## Onion HTTPS

No hidden HTTPS server is included. If TLS is needed, terminate it in a downstream image or proxy on loopback. This base image deliberately leaves TLS out of the default stack.

## Residual risks

- The supervisor remains root inside the container.
- Tor comes from the Debian package and receives security updates when the image is rebuilt.
- `Sandbox 1` is not enabled in the default torrc.
- The health endpoint is unauthenticated HTTP on its bind address and must only be published to loopback or a private orchestration network.
- Onion keys are the operator's responsibility to back up and protect.
