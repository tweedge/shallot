//! Environment-driven configuration for the supervisor.

use std::env;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// Default Tor control cookie path written by Tor when CookieAuthentication is
/// enabled. The supervisor uses it only for SAFECOOKIE authentication.
pub const DEFAULT_TOR_CONTROL_COOKIE_FILE: &str = "/var/lib/tor/control_auth_cookie";
/// Default expected onion hostname file written by Tor when serving a hidden service.
pub const DEFAULT_ONION_HOSTNAME_FILE: &str = "/var/lib/tor/onion/hostname";
/// Default Tor configuration file.
pub const DEFAULT_TORRC: &str = "/etc/tor/torrc";
/// Default static site root.
pub const DEFAULT_WEB_ROOT: &str = "/srv/site";
/// Upper bound for configurable durations to keep Instant arithmetic safe.
pub const MAX_DURATION_SECONDS: u64 = 86_400 * 30;

/// Log severity threshold shared by the supervisor and static-web-server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// Parse a case-insensitive log level name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    /// Lowercase name accepted by static-web-server and logged in diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// True when a message at `message_level` should be emitted at this threshold.
    pub fn allows(self, message_level: Self) -> bool {
        message_level <= self
    }
}

/// Error returned when an environment variable cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub name: &'static str,
    pub value: String,
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid value for {}: {:?} ({})",
            self.name, self.value, self.reason
        )
    }
}

impl std::error::Error for ConfigError {}

/// Fully resolved supervisor configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub tor_bin: String,
    pub tor_args: Vec<String>,
    pub web_bin: String,
    pub web_root: PathBuf,
    pub web_host: String,
    pub web_port: u16,
    pub tor_control_host: String,
    pub tor_control_port: u16,
    pub tor_control_cookie_file: PathBuf,
    pub health_host: String,
    pub health_port: u16,
    pub check_interval: Duration,
    pub health_log_interval: Duration,
    pub startup_grace: Duration,
    pub failure_threshold: u32,
    pub shutdown_timeout: Duration,
    pub log_level: LogLevel,
    pub onion_hostname: Option<String>,
    pub onion_hostname_file: PathBuf,
}

impl Config {
    /// Parse configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| env::var(name).ok())
    }

    /// Parse configuration from an arbitrary lookup function, for tests.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |name: &str| lookup(name).filter(|v| !v.is_empty());

        let tor_bin = get("TOR_BIN").unwrap_or_else(|| "tor".to_string());
        let torrc = get("TORRC").unwrap_or_else(|| DEFAULT_TORRC.to_string());
        let tor_args = match get("TOR_ARGS") {
            Some(raw) => split_args(&raw),
            None => vec!["-f".to_string(), torrc],
        };

        let web_bin = get("WEB_BIN").unwrap_or_else(|| "static-web-server".to_string());
        let web_root = get("WEB_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_WEB_ROOT));
        let web_host = get("WEB_HOST").unwrap_or_else(|| "127.0.0.1".to_string());
        let web_port = parse_u16("WEB_PORT", get("WEB_PORT").as_deref(), 8080)?;

        let tor_control_host = get("TOR_CONTROL_HOST").unwrap_or_else(|| "127.0.0.1".to_string());
        let tor_control_port =
            parse_u16("TOR_CONTROL_PORT", get("TOR_CONTROL_PORT").as_deref(), 9051)?;
        let tor_control_cookie_file = get("TOR_CONTROL_COOKIE_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_TOR_CONTROL_COOKIE_FILE));

        let health_host = get("HEALTH_HOST").unwrap_or_else(|| "0.0.0.0".to_string());
        let health_port = parse_u16("HEALTH_PORT", get("HEALTH_PORT").as_deref(), 8081)?;

        let check_interval_seconds = parse_positive_u64(
            "CHECK_INTERVAL_SECONDS",
            get("CHECK_INTERVAL_SECONDS").as_deref(),
            5,
        )?;
        let health_log_interval_seconds = parse_nonnegative_u64(
            "HEALTH_LOG_INTERVAL_SECONDS",
            get("HEALTH_LOG_INTERVAL_SECONDS").as_deref(),
            300,
        )?;
        let log_level = match get("LOG_LEVEL") {
            None => LogLevel::Info,
            Some(raw) => LogLevel::parse(&raw).ok_or(ConfigError {
                name: "LOG_LEVEL",
                value: raw,
                reason: "expected error, warn, info, debug, or trace",
            })?,
        };
        let startup_grace_seconds = parse_nonnegative_u64(
            "STARTUP_GRACE_SECONDS",
            get("STARTUP_GRACE_SECONDS").as_deref(),
            60,
        )?;
        let failure_threshold =
            parse_positive_u32("FAILURE_THRESHOLD", get("FAILURE_THRESHOLD").as_deref(), 3)?;
        let shutdown_timeout_seconds = parse_positive_u64(
            "SHUTDOWN_TIMEOUT_SECONDS",
            get("SHUTDOWN_TIMEOUT_SECONDS").as_deref(),
            10,
        )?;

        let onion_hostname = match get("ONION_HOSTNAME") {
            None => None,
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => {
                let normalized = normalize_hostname(&raw);
                if normalized.is_empty() || normalized.chars().all(|c| c == '.') {
                    return Err(ConfigError {
                        name: "ONION_HOSTNAME",
                        value: raw,
                        reason: "expected a valid onion hostname",
                    });
                }
                Some(normalized)
            }
        };
        let onion_hostname_file = get("ONION_HOSTNAME_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ONION_HOSTNAME_FILE));

        Ok(Self {
            tor_bin,
            tor_args,
            web_bin,
            web_root,
            web_host,
            web_port,
            tor_control_host,
            tor_control_port,
            tor_control_cookie_file,
            health_host,
            health_port,
            check_interval: Duration::from_secs(check_interval_seconds),
            health_log_interval: Duration::from_secs(health_log_interval_seconds),
            startup_grace: Duration::from_secs(startup_grace_seconds),
            failure_threshold,
            shutdown_timeout: Duration::from_secs(shutdown_timeout_seconds),
            log_level,
            onion_hostname,
            onion_hostname_file,
        })
    }
}

/// Split a simple whitespace-separated argument string. Double quotes group
/// tokens and `\\"` escapes a quote inside one, which is enough for overrides.
pub fn split_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                has_token = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if escaped {
        current.push('\\');
        has_token = true;
    }
    if has_token {
        args.push(current);
    }
    args
}

/// Normalize an expected onion hostname: trim whitespace, lowercase, and strip
/// a single trailing dot. Returns an empty string if nothing remains.
pub fn normalize_hostname(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn parse_u16(name: &'static str, value: Option<&str>, default: u16) -> Result<u16, ConfigError> {
    match value {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| ConfigError {
                name,
                value: raw.to_string(),
                reason: "expected an unsigned 16-bit integer",
            })
            .and_then(|port| {
                if port == 0 {
                    Err(ConfigError {
                        name,
                        value: raw.to_string(),
                        reason: "port must be between 1 and 65535",
                    })
                } else {
                    Ok(port)
                }
            }),
    }
}

fn parse_positive_u64(
    name: &'static str,
    value: Option<&str>,
    default: u64,
) -> Result<u64, ConfigError> {
    match value {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0 && *v <= MAX_DURATION_SECONDS)
            .ok_or_else(|| ConfigError {
                name,
                value: raw.to_string(),
                reason: "expected a positive integer within 30 days",
            }),
    }
}

fn parse_nonnegative_u64(
    name: &'static str,
    value: Option<&str>,
    default: u64,
) -> Result<u64, ConfigError> {
    match value {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|v| *v <= MAX_DURATION_SECONDS)
            .ok_or_else(|| ConfigError {
                name,
                value: raw.to_string(),
                reason: "expected a non-negative integer within 30 days",
            }),
    }
}

fn parse_positive_u32(
    name: &'static str,
    value: Option<&str>,
    default: u32,
) -> Result<u32, ConfigError> {
    match value {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u32>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| ConfigError {
                name,
                value: raw.to_string(),
                reason: "expected a positive integer",
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config_from(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|key| map.get(key).cloned())
    }

    #[test]
    fn defaults_are_container_suitable() {
        let cfg = config_from(&[]).expect("defaults parse");
        assert_eq!(cfg.tor_bin, "tor");
        assert_eq!(cfg.tor_args, vec!["-f", "/etc/tor/torrc"]);
        assert_eq!(cfg.web_bin, "static-web-server");
        assert_eq!(cfg.web_root, PathBuf::from("/srv/site"));
        assert_eq!(cfg.web_host, "127.0.0.1");
        assert_eq!(cfg.web_port, 8080);
        assert_eq!(cfg.tor_control_host, "127.0.0.1");
        assert_eq!(cfg.tor_control_port, 9051);
        assert_eq!(
            cfg.tor_control_cookie_file,
            PathBuf::from("/var/lib/tor/control_auth_cookie")
        );
        assert_eq!(cfg.health_host, "0.0.0.0");
        assert_eq!(cfg.health_port, 8081);
        assert_eq!(cfg.check_interval, Duration::from_secs(5));
        assert_eq!(cfg.health_log_interval, Duration::from_secs(300));
        assert_eq!(cfg.startup_grace, Duration::from_secs(60));
        assert_eq!(cfg.failure_threshold, 3);
        assert_eq!(cfg.shutdown_timeout, Duration::from_secs(10));
        assert_eq!(cfg.log_level, LogLevel::Info);
        assert_eq!(cfg.onion_hostname, None);
        assert_eq!(
            cfg.onion_hostname_file,
            PathBuf::from("/var/lib/tor/onion/hostname")
        );
    }

    #[test]
    fn env_overrides_are_applied() {
        let cfg = config_from(&[
            ("TOR_BIN", "/usr/local/bin/tor"),
            ("TORRC", "/etc/custom-torrc"),
            ("WEB_BIN", "/usr/local/bin/static-web-server"),
            ("WEB_ROOT", "/tmp/site"),
            ("WEB_HOST", "127.0.0.2"),
            ("WEB_PORT", "18080"),
            ("TOR_CONTROL_HOST", "127.0.0.3"),
            ("TOR_CONTROL_PORT", "19051"),
            ("TOR_CONTROL_COOKIE_FILE", "/tmp/cookie"),
            ("HEALTH_HOST", "127.0.0.1"),
            ("HEALTH_PORT", "18081"),
            ("CHECK_INTERVAL_SECONDS", "1"),
            ("HEALTH_LOG_INTERVAL_SECONDS", "30"),
            ("STARTUP_GRACE_SECONDS", "2"),
            ("FAILURE_THRESHOLD", "4"),
            ("SHUTDOWN_TIMEOUT_SECONDS", "3"),
            ("LOG_LEVEL", "WARN"),
            ("ONION_HOSTNAME", "  ABCDEF.ONION. "),
            ("ONION_HOSTNAME_FILE", "/tmp/hostname"),
        ])
        .expect("overrides parse");
        assert_eq!(cfg.tor_bin, "/usr/local/bin/tor");
        assert_eq!(cfg.tor_args, vec!["-f", "/etc/custom-torrc"]);
        assert_eq!(cfg.web_bin, "/usr/local/bin/static-web-server");
        assert_eq!(cfg.web_root, PathBuf::from("/tmp/site"));
        assert_eq!(cfg.web_host, "127.0.0.2");
        assert_eq!(cfg.web_port, 18080);
        assert_eq!(cfg.tor_control_host, "127.0.0.3");
        assert_eq!(cfg.tor_control_port, 19051);
        assert_eq!(cfg.tor_control_cookie_file, PathBuf::from("/tmp/cookie"));
        assert_eq!(cfg.health_host, "127.0.0.1");
        assert_eq!(cfg.health_port, 18081);
        assert_eq!(cfg.check_interval, Duration::from_secs(1));
        assert_eq!(cfg.health_log_interval, Duration::from_secs(30));
        assert_eq!(cfg.startup_grace, Duration::from_secs(2));
        assert_eq!(cfg.failure_threshold, 4);
        assert_eq!(cfg.shutdown_timeout, Duration::from_secs(3));
        assert_eq!(cfg.log_level, LogLevel::Warn);
        assert_eq!(cfg.onion_hostname.as_deref(), Some("abcdef.onion"));
        assert_eq!(cfg.onion_hostname_file, PathBuf::from("/tmp/hostname"));
    }

    #[test]
    fn tor_args_override_torrc() {
        let cfg = config_from(&[("TOR_ARGS", "--foo \"bar baz\" -q")]).expect("args parse");
        assert_eq!(cfg.tor_args, vec!["--foo", "bar baz", "-q"]);
    }

    #[test]
    fn empty_env_values_fall_back_to_defaults() {
        let cfg = config_from(&[("TOR_BIN", ""), ("ONION_HOSTNAME", "")]).expect("parse");
        assert_eq!(cfg.tor_bin, "tor");
        assert_eq!(cfg.onion_hostname, None);

        let cfg = config_from(&[("ONION_HOSTNAME", "   ")]).expect("parse");
        assert_eq!(cfg.onion_hostname, None);

        let cfg = config_from(&[("ONION_HOSTNAME", "  ABC.ONION. ")]).expect("parse");
        assert_eq!(cfg.onion_hostname.as_deref(), Some("abc.onion"));
    }

    #[test]
    fn dots_only_onion_hostname_is_rejected() {
        for raw in [".", "..", "..."] {
            let err = config_from(&[("ONION_HOSTNAME", raw)]).expect_err("dots-only rejected");
            assert_eq!(err.name, "ONION_HOSTNAME");
        }
    }

    #[test]
    fn invalid_numbers_are_rejected() {
        for (name, value) in [
            ("WEB_PORT", "0"),
            ("WEB_PORT", "not-a-port"),
            ("TOR_CONTROL_PORT", "70000"),
            ("HEALTH_PORT", "65536"),
            ("CHECK_INTERVAL_SECONDS", "0"),
            ("HEALTH_LOG_INTERVAL_SECONDS", "-1"),
            ("STARTUP_GRACE_SECONDS", "-1"),
            ("FAILURE_THRESHOLD", "0"),
            ("SHUTDOWN_TIMEOUT_SECONDS", "0"),
            ("LOG_LEVEL", "verbose"),
            ("CHECK_INTERVAL_SECONDS", "999999999999"),
            ("HEALTH_LOG_INTERVAL_SECONDS", "999999999999"),
            ("STARTUP_GRACE_SECONDS", "999999999999"),
        ] {
            let err = config_from(&[(name, value)]).expect_err("should reject");
            assert_eq!(err.name, name);
        }
    }

    #[test]
    fn log_levels_parse_case_insensitively_and_order_correctly() {
        for (raw, expected) in [
            ("error", LogLevel::Error),
            ("WARN", LogLevel::Warn),
            ("Info", LogLevel::Info),
            ("debug", LogLevel::Debug),
            (" trace ", LogLevel::Trace),
        ] {
            assert_eq!(LogLevel::parse(raw), Some(expected));
        }
        assert!(LogLevel::Error.allows(LogLevel::Error));
        assert!(!LogLevel::Error.allows(LogLevel::Warn));
        assert!(LogLevel::Info.allows(LogLevel::Info));
        assert!(!LogLevel::Info.allows(LogLevel::Debug));
        assert!(LogLevel::Trace.allows(LogLevel::Debug));
    }

    #[test]
    fn split_args_handles_quotes_and_escapes() {
        assert_eq!(split_args(""), Vec::<String>::new());
        assert_eq!(split_args("  a   b  "), vec!["a", "b"]);
        assert_eq!(split_args("a \"b c\" d"), vec!["a", "b c", "d"]);
        assert_eq!(split_args("a \"b\\\"c\""), vec!["a", "b\"c"]);
    }

    #[test]
    fn normalize_hostname_trims_and_lowercases() {
        assert_eq!(normalize_hostname("  ABC.Def.ONION. "), "abc.def.onion");
        assert_eq!(normalize_hostname("abc.."), "abc.");
        assert_eq!(normalize_hostname(""), "");
    }
}
