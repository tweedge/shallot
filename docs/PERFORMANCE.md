# Performance

Shallot is a thin supervisor around C Tor and static-web-server, so most performance characteristics come from Tor's circuit building and the web server. This page covers the knobs that change latency or resource use and the tradeoffs behind them. We have not benchmarked throughput or memory use in this repository; the notes below describe protocol behavior, configuration defaults, and things to measure on your own host.

## Onion service latency

By default the onion service uses Tor's standard onion-service circuits: three hops on the client side to the rendezvous point and three hops from the service to the rendezvous point, six hops total. The default torrc leaves single onion mode off on purpose. See [SECURITY.md](SECURITY.md) for the security rationale.

A consuming repository can enable single onion mode for latency by replacing `/etc/tor/torrc` with a torrc that keeps the contract directives in [CONFIG.md](CONFIG.md) and adds:

```
HiddenServiceSingleHopMode 1
HiddenServiceNonAnonymousMode 1
```

That changes the service side to a one-hop circuit to the introduction and rendezvous points, so a client-to-service connection is four hops instead of six. Tor still posts onion service descriptors over three-hop paths. The tradeoff is significant: per the Tor manual, one-hop circuits make single onion servers easily locatable, and the fact that a client is accessing a single onion service may be statistically distinguishable. Clients remain location-anonymous.

Single onion mode also cannot be undone on an existing key. The Tor manual warns that once a hidden service directory has been used by a Tor instance in `HiddenServiceSingleHopMode`, it can never be used again as a regular hidden service. Use a fresh `/var/lib/tor/onion` directory and key for a single onion service, and do not run single onion services and regular hidden services from the same Tor instance. Back up the new keys according to [SECURITY.md](SECURITY.md).

Other performance notes:

- The default `ClientOnly 1` and `SocksPort 0` keep this Tor instance from relaying or serving a local proxy; enabling either changes what the host is doing on the network and is outside the supported configuration.
- Tor bootstrap time is dominated by the network path to the Tor network, not by the supervisor. On slow links or cold starts, raise `STARTUP_GRACE_SECONDS` from its 60 second default so the supervisor does not exit before bootstrap reaches 100 percent.

## Health check overhead

The supervisor checks health every `CHECK_INTERVAL_SECONDS` (default 5 seconds). Each check does two local operations:

- Tor control over loopback: read the 32-byte cookie, send `PROTOCOLINFO 1`, `AUTHCHALLENGE SAFECOOKIE`, `AUTHENTICATE`, then `GETINFO status/bootstrap-phase` and `GETINFO network-liveness`. Each control command has a 2 second read/write timeout.
- HTTP `GET http://WEB_HOST:WEB_PORT/health` against static-web-server over loopback, also with a 2 second timeout.

All of that stays on loopback and is small compared with serving traffic, but it is not free. Raising `CHECK_INTERVAL_SECONDS` reduces the check rate and delays detection of failures; lowering it has the opposite effect. `STARTUP_GRACE_SECONDS` does not change the check rate; it only controls how long after startup failures are non-fatal. `FAILURE_THRESHOLD` is the number of consecutive failures after the grace period before the supervisor exits nonzero.

The implementation bounds reply and connection sizes as well: Tor control replies are limited to 64 lines of at most 8 KiB each, HTTP health responses are read up to 16 KiB of headers, and the health server allows at most 32 concurrent connections with a 2 second client timeout.

## Relevant tunables

- `CHECK_INTERVAL_SECONDS` (default `5`): health check frequency.
- `STARTUP_GRACE_SECONDS` (default `60`): how long startup may stay unhealthy.
- `FAILURE_THRESHOLD` (default `3`): consecutive failures after grace before exiting nonzero.
- `SHUTDOWN_TIMEOUT_SECONDS` (default `10`): how long graceful shutdown waits before killing children.
- `ONION_HOSTNAME` (default unset): setting it adds a hostname file check to each health check; unset skips it.

See [CONFIG.md](CONFIG.md) for all environment variables and [DESIGN.md](DESIGN.md) for the health state machine.
