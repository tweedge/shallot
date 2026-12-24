# Configuration

Every shallot setting comes from the environment. Empty values are treated as unset. For the supervisor's health check semantics and exit codes, see [DESIGN.md](DESIGN.md).

## Environment variables

- `TOR_BIN` (default `tor`): Tor executable.
- `TORRC` (default `/etc/tor/torrc`): Tor configuration file used when `TOR_ARGS` is unset.
- `TOR_ARGS` (default unset, which becomes `-f $TORRC`): whitespace-separated Tor arguments; overrides `TORRC`. Double quotes group tokens, and `\"` produces a literal quote inside quotes.
- `WEB_BIN` (default `static-web-server`): static-web-server executable.
- `WEB_ROOT` (default `/srv/site`): static site root passed as `--root`.
- `WEB_HOST` (default `127.0.0.1`): web bind address passed as `--host` and probed by the supervisor.
- `WEB_PORT` (default `8080`): web bind port passed as `--port` and probed by the supervisor.
- `TOR_CONTROL_HOST` (default `127.0.0.1`): Tor control port host.
- `TOR_CONTROL_PORT` (default `9051`): Tor control port port.
- `TOR_CONTROL_COOKIE_FILE` (default `/var/lib/tor/control_auth_cookie`): Tor control auth cookie file.
- `HEALTH_HOST` (default `0.0.0.0`): health server bind address. The default is needed for Fly orchestration; for plain `docker run`, publish the port on loopback or set `HEALTH_HOST=127.0.0.1` to keep it off other interfaces.
- `HEALTH_PORT` (default `8081`): health server bind port.
- `CHECK_INTERVAL_SECONDS` (default `5`): time between health checks.
- `HEALTH_LOG_INTERVAL_SECONDS` (default `300`): how often to emit a healthy summary while healthy. `0` disables periodic summaries; bootstrap and state changes are still logged.
- `LOG_LEVEL` (default `info`): logging threshold shared by the supervisor and static-web-server. Values are `error`, `warn`, `info`, `debug`, and `trace`. `info` shows static-web-server request activity and health summaries; `warn` and `error` are quieter, and `debug` and `trace` are more verbose. Tor and static-web-server continue to run regardless of this setting.
- `STARTUP_GRACE_SECONDS` (default `60`): grace period before repeated failures can cause a nonzero exit. May be `0`.
- `FAILURE_THRESHOLD` (default `3`): consecutive failed checks required to become fatal after the grace period.
- `SHUTDOWN_TIMEOUT_SECONDS` (default `10`): time to wait after `SIGTERM` before sending `SIGKILL` to children.
- `ONION_HOSTNAME` (default unset): expected onion hostname. The supervisor normalizes case, whitespace, and a single trailing dot. When unset, hostname verification is disabled.
- `ONION_HOSTNAME_FILE` (default `/var/lib/tor/onion/hostname`): file containing Tor's generated onion hostname.

Port values must be between 1 and 65535. Durations must be within 30 days. Invalid configuration exits with status `2` before any child starts.

## Tor configuration contract

The default torrc is `/etc/tor/torrc` in the image, copied from `torrc/torrc`. A replacement torrc, whether baked into a downstream image or mounted, must keep the paths and listeners the supervisor checks:

- `ControlPort 127.0.0.1:9051`
- `CookieAuthentication 1`
- `CookieAuthFile /var/lib/tor/control_auth_cookie`
- `HiddenServiceDir /var/lib/tor/onion`
- `HiddenServicePort 80 127.0.0.1:8080`

If you move the cookie file, update `TOR_CONTROL_COOKIE_FILE` to match. If you move the hidden service directory and use `ONION_HOSTNAME`, update `ONION_HOSTNAME_FILE`. Keep control and SOCKS listeners on loopback or disabled. Keep `CookieAuthentication 1` enabled: the supervisor authenticates with `SAFECOOKIE`, and Tor has no torrc option that disables the legacy `COOKIE` method server-side. The supervisor never uses legacy `COOKIE` and will not fall back to it.

The shipped torrc also sets `RunAsDaemon 0`, `Log warn stdout`, `SafeLogging 1`, `ClientOnly 1`, `NoExec 1`, `DataDirectory /var/lib/tor`, and `SocksPort 0`. Tor logs warnings and errors while the supervisor reports bootstrap state and periodic health, so the control-port connection notices from health polling stay out of the default log stream. The torrc deliberately leaves `HiddenServiceSingleHopMode` and `HiddenServiceNonAnonymousMode` off, and does not enable `Sandbox 1`. See [SECURITY.md](SECURITY.md) for why, and [PERFORMANCE.md](PERFORMANCE.md) before enabling single onion mode.

To override the torrc in a consuming image:

```dockerfile
COPY my-torrc /etc/tor/torrc
```

You can also mount it at runtime or point `TORRC`/`TOR_ARGS` at a different path. `tests/image_config.rs` checks that the default torrc keeps this contract.
