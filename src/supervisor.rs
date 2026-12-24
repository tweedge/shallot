//! Process supervision, health polling, and shutdown handling.

use crate::config::{Config, LogLevel};
use crate::health::{HealthServer, HealthState};
use crate::http;
use crate::tor::{TorChecker, TorStatus};
use signal_hook::consts::{SIGINT, SIGTERM};
use std::io;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const POLL_SLICE: Duration = Duration::from_millis(100);
const WEB_HEALTH_PATH: &str = "/health";

struct Logger {
    level: LogLevel,
    sink: Box<dyn Fn(&str)>,
}

impl Logger {
    fn new(level: LogLevel) -> Self {
        Self::with_sink(level, Box::new(|line| eprintln!("{line}")))
    }

    fn with_sink(level: LogLevel, sink: Box<dyn Fn(&str)>) -> Self {
        Self { level, sink }
    }

    fn log(&self, level: LogLevel, message: impl AsRef<str>) {
        if self.level.allows(level) {
            (self.sink)(&format!("shallot: {}", message.as_ref()));
        }
    }

    fn error(&self, message: impl AsRef<str>) {
        self.log(LogLevel::Error, message);
    }

    fn warn(&self, message: impl AsRef<str>) {
        self.log(LogLevel::Warn, message);
    }

    fn info(&self, message: impl AsRef<str>) {
        self.log(LogLevel::Info, message);
    }

    fn debug(&self, message: impl AsRef<str>) {
        self.log(LogLevel::Debug, message);
    }
}

fn liveness(tor: &TorStatus) -> &'static str {
    if tor.network_liveness_up {
        "up"
    } else {
        "down"
    }
}

fn healthy_summary(tor: &TorStatus) -> String {
    format!(
        "health ok tor_bootstrap={}% network_liveness={} web=200",
        tor.bootstrap_progress,
        liveness(tor)
    )
}

/// Snapshot of one health check attempt.
#[derive(Debug, Clone)]
enum HealthReport {
    Healthy { tor: TorStatus },
    TorError { error: String },
    TorUnhealthy { tor: TorStatus },
    WebError { tor: TorStatus, error: String },
    WebUnhealthy { tor: TorStatus, status: u16 },
}

impl HealthReport {
    fn healthy(tor: TorStatus) -> Self {
        Self::Healthy { tor }
    }

    fn tor_status(&self) -> Option<&TorStatus> {
        match self {
            Self::Healthy { tor }
            | Self::TorUnhealthy { tor }
            | Self::WebError { tor, .. }
            | Self::WebUnhealthy { tor, .. } => Some(tor),
            Self::TorError { .. } => None,
        }
    }

    fn failure_reason(&self) -> Option<String> {
        match self {
            Self::Healthy { .. } => None,
            Self::TorError { error } => Some(error.clone()),
            Self::TorUnhealthy { tor } => Some(format!(
                "tor not ready: bootstrap={}% network_liveness={}",
                tor.bootstrap_progress,
                liveness(tor)
            )),
            Self::WebError { error, .. } => Some(format!("web health check failed: {error}")),
            Self::WebUnhealthy { status, .. } => Some(format!(
                "web health check returned HTTP {status} at {WEB_HEALTH_PATH}"
            )),
        }
    }

    fn healthy_summary(&self) -> Option<String> {
        match self {
            Self::Healthy { tor } => Some(healthy_summary(tor)),
            _ => None,
        }
    }

    fn failure_key(&self) -> Option<String> {
        match self {
            Self::Healthy { .. } => None,
            Self::TorError { error } => Some(format!("tor error: {error}")),
            Self::TorUnhealthy { .. } => Some("tor not ready".to_string()),
            Self::WebError { error, .. } => Some(format!("web error: {error}")),
            Self::WebUnhealthy { status, .. } => Some(format!("web status {status}")),
        }
    }
}

/// Tracks log transitions so bootstrap and health state changes are emitted
/// once while periodic summaries keep operators informed.
struct HealthLogger {
    last_tor: Option<(u8, bool)>,
    last_healthy: Option<bool>,
    last_summary: Instant,
    last_failure_key: Option<String>,
}

impl HealthLogger {
    fn new(now: Instant) -> Self {
        Self {
            last_tor: None,
            last_healthy: None,
            last_summary: now,
            last_failure_key: None,
        }
    }

    fn observe(
        &mut self,
        report: &HealthReport,
        now: Instant,
        log: &Logger,
        health_log_interval: Duration,
    ) {
        if let Some(tor) = report.tor_status() {
            let tor_state = (tor.bootstrap_progress, tor.network_liveness_up);
            if self.last_tor != Some(tor_state) {
                if tor.bootstrap_progress == 100 && tor.network_liveness_up {
                    log.info("tor bootstrapped 100% (network_liveness=up)");
                } else {
                    log.debug(format!(
                        "tor bootstrap progress {}% (network_liveness={})",
                        tor.bootstrap_progress,
                        liveness(tor)
                    ));
                }
                self.last_tor = Some(tor_state);
            }
        }

        let summary_due = health_log_interval > Duration::ZERO
            && now.saturating_duration_since(self.last_summary) >= health_log_interval;
        if let Some(summary) = report.healthy_summary() {
            if self.last_healthy != Some(true) || summary_due {
                log.info(summary);
                self.last_summary = now;
            }
            self.last_healthy = Some(true);
            self.last_failure_key = None;
        } else if let Some(reason) = report.failure_reason() {
            let key = report.failure_key().unwrap_or_default();
            let changed = self.last_failure_key.as_deref() != Some(key.as_str());
            let was_healthy = self.last_healthy == Some(true);
            if (was_healthy && changed) || summary_due {
                log.warn(format!("health check failed: {reason}"));
            }
            if summary_due {
                self.last_summary = now;
            }
            self.last_healthy = Some(false);
            self.last_failure_key = Some(key);
        }
    }
}

/// Exit code used for clean shutdown (including SIGTERM/SIGINT).
pub const EXIT_OK: u8 = 0;
/// Exit code used when a child exits or health remains failing.
pub const EXIT_UNHEALTHY: u8 = 1;
/// Exit code used when setup fails before health monitoring starts.
pub const EXIT_SETUP: u8 = 2;

/// Tracks consecutive health failures and applies startup grace and failure
/// threshold rules.
#[derive(Debug, Clone)]
pub struct HealthTracker {
    started_at: Instant,
    grace: Duration,
    threshold: u32,
    consecutive_failures: u32,
}

/// Result of recording one health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerOutcome {
    Healthy,
    Unhealthy { fatal: bool },
}

impl HealthTracker {
    pub fn new(started_at: Instant, grace: Duration, threshold: u32) -> Self {
        Self {
            started_at,
            grace,
            threshold,
            consecutive_failures: 0,
        }
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn record(&mut self, healthy: bool, now: Instant) -> TrackerOutcome {
        if healthy {
            self.consecutive_failures = 0;
            return TrackerOutcome::Healthy;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let past_grace = now.saturating_duration_since(self.started_at) >= self.grace;
        let fatal = past_grace && self.consecutive_failures >= self.threshold;
        TrackerOutcome::Unhealthy { fatal }
    }
}

struct ManagedChild {
    name: &'static str,
    child: Option<Child>,
    pid: u32,
}

impl ManagedChild {
    fn spawn(name: &'static str, program: &str, args: &[String]) -> io::Result<Self> {
        let mut command = Command::new(program);
        command.args(args);
        command.stdin(Stdio::null());
        command.stdout(Stdio::inherit());
        command.stderr(Stdio::inherit());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command.spawn()?;
        let pid = child.id();
        Ok(Self {
            name,
            child: Some(child),
            pid,
        })
    }

    /// Check for unexpected exit. Returns the exit description if the child
    /// has exited; the child is reaped and dropped in that case.
    fn poll_exit(&mut self) -> Option<String> {
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.child = None;
                Some(format!("{} exited with {status}", self.name))
            }
            Ok(None) => None,
            Err(err) => {
                self.child = None;
                Some(format!("{} wait failed: {err}", self.name))
            }
        }
    }
}

fn signal_group(pid: u32, signal: rustix::process::Signal) {
    if let Some(pid) = rustix::process::Pid::from_raw(pid as i32) {
        let _ = rustix::process::kill_process_group(pid, signal);
    }
}

/// Terminate children with SIGTERM, wait up to `timeout`, then SIGKILL and
/// reap any remaining children. Signals are sent to each child's process group
/// so descendants are cleaned up even if the direct child already exited.
fn terminate_children(children: &mut [ManagedChild], timeout: Duration) {
    for child in children.iter() {
        signal_group(child.pid, rustix::process::Signal::TERM);
    }

    let deadline = Instant::now() + timeout;
    loop {
        let mut all_done = true;
        for child in children.iter_mut() {
            if let Some(proc) = child.child.as_mut() {
                match proc.try_wait() {
                    Ok(Some(_)) => {
                        child.child = None;
                    }
                    Ok(None) => all_done = false,
                    Err(_) => all_done = false,
                }
            }
        }
        if all_done || Instant::now() >= deadline {
            break;
        }
        thread::sleep(POLL_SLICE);
    }

    for child in children.iter_mut() {
        signal_group(child.pid, rustix::process::Signal::KILL);
        if let Some(mut proc) = child.child.take() {
            let _ = proc.kill();
            let _ = proc.wait();
        }
    }
}

/// Build static-web-server arguments with the security hardening flags made
/// explicit rather than relying only on upstream defaults. The pinned
/// static-web-server 2.44.4 defines these as optional-value boolean flags
/// (`--flag [<FLAG>]`) and accepts both bare flags and `--flag=true/false`;
/// explicit values are used so the intended security posture is unambiguous.
fn build_web_args(cfg: &Config) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.web_host.clone(),
        "--port".to_string(),
        cfg.web_port.to_string(),
        "--root".to_string(),
        cfg.web_root.display().to_string(),
        "--health".to_string(),
        "--security-headers".to_string(),
        "--directory-listing=false".to_string(),
        "--ignore-hidden-files=true".to_string(),
        "--disable-symlinks=true".to_string(),
        "--log-level".to_string(),
        cfg.log_level.as_str().to_string(),
    ]
}

/// Check Tor control and web server health, preserving the Tor snapshot for
/// health logging even when the web server or Tor liveness is unhealthy.
fn check_health(cfg: &Config, tor: &TorChecker) -> HealthReport {
    let tor_status = match tor.check() {
        Ok(status) => status,
        Err(error) => return HealthReport::TorError { error },
    };
    if !tor_status.is_healthy() {
        return HealthReport::TorUnhealthy { tor: tor_status };
    }

    match http::get_status(
        &cfg.web_host,
        cfg.web_port,
        WEB_HEALTH_PATH,
        Duration::from_secs(2),
    ) {
        Ok(status) if http::is_ok_status(status) => HealthReport::healthy(tor_status),
        Ok(status) => HealthReport::WebUnhealthy {
            tor: tor_status,
            status,
        },
        Err(error) => HealthReport::WebError {
            tor: tor_status,
            error: error.to_string(),
        },
    }
}

/// Run the supervisor. Returns the process exit code.
pub fn run(cfg: &Config) -> u8 {
    let log = Logger::new(cfg.log_level);
    log.info(format!("log level: {}", cfg.log_level.as_str()));
    let shutdown = Arc::new(AtomicBool::new(false));
    if let Err(err) = signal_hook::flag::register(SIGTERM, Arc::clone(&shutdown)) {
        log.error(format!("failed to register SIGTERM handler: {err}"));
        return EXIT_SETUP;
    }
    if let Err(err) = signal_hook::flag::register(SIGINT, Arc::clone(&shutdown)) {
        log.error(format!("failed to register SIGINT handler: {err}"));
        return EXIT_SETUP;
    }

    let state = HealthState::new(false);
    let server = match HealthServer::bind(&cfg.health_host, cfg.health_port, state.clone()) {
        Ok(server) => server,
        Err(err) => {
            log.error(format!(
                "failed to bind health server {}:{}: {err}",
                cfg.health_host, cfg.health_port
            ));
            return EXIT_SETUP;
        }
    };
    log.info(format!(
        "health server listening on {}:{}",
        cfg.health_host, cfg.health_port
    ));
    let _health_thread = server.spawn();

    let mut children = Vec::new();
    match ManagedChild::spawn("tor", &cfg.tor_bin, &cfg.tor_args) {
        Ok(child) => {
            log.info(format!("started tor pid {}", child.pid));
            children.push(child);
        }
        Err(err) => {
            log.error(format!("failed to start tor ({}): {err}", cfg.tor_bin));
            return EXIT_SETUP;
        }
    }

    let web_args = build_web_args(cfg);
    match ManagedChild::spawn("web", &cfg.web_bin, &web_args) {
        Ok(child) => {
            log.info(format!("started web pid {}", child.pid));
            children.push(child);
        }
        Err(err) => {
            log.error(format!("failed to start web ({}): {err}", cfg.web_bin));
            terminate_children(&mut children, cfg.shutdown_timeout);
            return EXIT_SETUP;
        }
    }

    let tor = TorChecker::from_config(cfg);
    let started = Instant::now();
    let mut tracker = HealthTracker::new(started, cfg.startup_grace, cfg.failure_threshold);
    let mut health_logger = HealthLogger::new(started);
    let mut next_check = Instant::now();

    loop {
        if shutdown.load(Ordering::SeqCst) {
            log.info("received shutdown signal, stopping children");
            state.set(false);
            terminate_children(&mut children, cfg.shutdown_timeout);
            log.info("shutdown complete");
            return EXIT_OK;
        }

        for child in children.iter_mut() {
            if let Some(reason) = child.poll_exit() {
                log.warn(format!("{reason}; stopping remaining children"));
                state.set(false);
                terminate_children(&mut children, cfg.shutdown_timeout);
                return EXIT_UNHEALTHY;
            }
        }

        let now = Instant::now();
        if now >= next_check {
            let report = check_health(cfg, &tor);
            if let Some(summary) = report.healthy_summary() {
                log.debug(format!("health check: {summary}"));
            } else if let Some(reason) = report.failure_reason() {
                log.debug(format!("health check failed: {reason}"));
            }
            health_logger.observe(&report, now, &log, cfg.health_log_interval);
            match report.failure_reason() {
                None => {
                    let _ = tracker.record(true, now);
                    state.set(true);
                }
                Some(reason) => {
                    state.set(false);
                    if let TrackerOutcome::Unhealthy { fatal } = tracker.record(false, now) {
                        if fatal {
                            log.error(format!(
                                "health check failed ({}/{} consecutive failures): {reason}",
                                tracker.consecutive_failures(),
                                cfg.failure_threshold
                            ));
                            log.error(
                                "health remained unhealthy past grace and failure threshold, exiting nonzero",
                            );
                            terminate_children(&mut children, cfg.shutdown_timeout);
                            return EXIT_UNHEALTHY;
                        }
                    }
                }
            }
            next_check = Instant::now() + cfg.check_interval;
        }

        let sleep_for = next_check
            .saturating_duration_since(Instant::now())
            .min(POLL_SLICE);
        thread::sleep(sleep_for);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn test_config() -> Config {
        Config::from_lookup(|_| None).expect("default config")
    }

    fn captured_logger(level: LogLevel) -> (Logger, Rc<RefCell<Vec<String>>>) {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let sink_lines = Rc::clone(&lines);
        let logger = Logger::with_sink(
            level,
            Box::new(move |line| sink_lines.borrow_mut().push(line.to_string())),
        );
        (logger, lines)
    }

    fn tor_status(progress: u8, liveness_up: bool) -> TorStatus {
        TorStatus {
            bootstrap_progress: progress,
            network_liveness_up: liveness_up,
        }
    }

    #[test]
    fn web_args_enforce_security_flags_and_log_level() {
        let args = build_web_args(&test_config());
        for flag in [
            "--host",
            "--port",
            "--root",
            "--health",
            "--security-headers",
            "--directory-listing=false",
            "--ignore-hidden-files=true",
            "--disable-symlinks=true",
        ] {
            assert!(args.iter().any(|arg| arg == flag), "missing {flag}");
        }
        let log_index = args
            .iter()
            .position(|arg| arg == "--log-level")
            .expect("missing --log-level");
        assert_eq!(args.get(log_index + 1).map(String::as_str), Some("info"));
    }

    #[test]
    fn web_args_pass_configured_log_level() {
        let cfg = Config::from_lookup(|key| (key == "LOG_LEVEL").then(|| "warn".to_string()))
            .expect("warn config");
        let args = build_web_args(&cfg);
        let log_index = args
            .iter()
            .position(|arg| arg == "--log-level")
            .expect("missing --log-level");
        assert_eq!(args.get(log_index + 1).map(String::as_str), Some("warn"));
    }

    #[test]
    fn health_logger_emits_bootstrap_and_periodic_summary() {
        let (log, lines) = captured_logger(LogLevel::Info);
        let start = Instant::now();
        let mut health_logger = HealthLogger::new(start);

        health_logger.observe(
            &HealthReport::TorUnhealthy {
                tor: tor_status(50, false),
            },
            start + Duration::from_secs(1),
            &log,
            Duration::from_secs(5),
        );
        health_logger.observe(
            &HealthReport::healthy(tor_status(100, true)),
            start + Duration::from_secs(2),
            &log,
            Duration::from_secs(5),
        );
        health_logger.observe(
            &HealthReport::healthy(tor_status(100, true)),
            start + Duration::from_secs(7),
            &log,
            Duration::from_secs(5),
        );

        let lines = lines.borrow();
        assert_eq!(
            lines.as_slice(),
            [
                "shallot: tor bootstrapped 100% (network_liveness=up)",
                "shallot: health ok tor_bootstrap=100% network_liveness=up web=200",
                "shallot: health ok tor_bootstrap=100% network_liveness=up web=200",
            ]
        );
    }

    #[test]
    fn health_logger_respects_quiet_level_and_disabled_interval() {
        let (log, lines) = captured_logger(LogLevel::Warn);
        let start = Instant::now();
        let mut health_logger = HealthLogger::new(start);
        health_logger.observe(
            &HealthReport::healthy(tor_status(100, true)),
            start + Duration::from_secs(1),
            &log,
            Duration::from_secs(5),
        );
        assert!(lines.borrow().is_empty());

        let (log, lines) = captured_logger(LogLevel::Info);
        let mut health_logger = HealthLogger::new(start);
        health_logger.observe(
            &HealthReport::healthy(tor_status(100, true)),
            start + Duration::from_secs(1),
            &log,
            Duration::ZERO,
        );
        health_logger.observe(
            &HealthReport::healthy(tor_status(100, true)),
            start + Duration::from_secs(60),
            &log,
            Duration::ZERO,
        );
        assert_eq!(
            lines
                .borrow()
                .iter()
                .filter(|line| line.contains("health ok"))
                .count(),
            1
        );
    }

    #[test]
    fn health_logger_logs_failure_transition_once() {
        let (log, lines) = captured_logger(LogLevel::Info);
        let start = Instant::now();
        let mut health_logger = HealthLogger::new(start);
        let healthy = HealthReport::healthy(tor_status(100, true));
        let failed = HealthReport::WebUnhealthy {
            tor: tor_status(100, true),
            status: 503,
        };
        health_logger.observe(
            &healthy,
            start + Duration::from_secs(1),
            &log,
            Duration::ZERO,
        );
        health_logger.observe(
            &failed,
            start + Duration::from_secs(2),
            &log,
            Duration::ZERO,
        );
        health_logger.observe(
            &failed,
            start + Duration::from_secs(3),
            &log,
            Duration::ZERO,
        );
        let lines = lines.borrow();
        assert_eq!(
            lines.as_slice(),
            [
                "shallot: tor bootstrapped 100% (network_liveness=up)",
                "shallot: health ok tor_bootstrap=100% network_liveness=up web=200",
                "shallot: health check failed: web health check returned HTTP 503 at /health",
            ]
        );
    }

    #[test]
    fn logger_filters_by_threshold() {
        let (log, lines) = captured_logger(LogLevel::Error);
        log.debug("debug");
        log.info("info");
        log.warn("warn");
        log.error("error");
        assert_eq!(lines.borrow().as_slice(), ["shallot: error"]);

        let (log, lines) = captured_logger(LogLevel::Info);
        log.debug("debug");
        log.info("info");
        log.warn("warn");
        log.error("error");
        assert_eq!(
            lines.borrow().as_slice(),
            ["shallot: info", "shallot: warn", "shallot: error"]
        );
    }

    #[test]
    fn grace_defers_fatal_failures() {
        let start = Instant::now();
        let mut tracker = HealthTracker::new(start, Duration::from_secs(60), 2);
        assert_eq!(
            tracker.record(false, start + Duration::from_secs(1)),
            TrackerOutcome::Unhealthy { fatal: false }
        );
        assert_eq!(
            tracker.record(false, start + Duration::from_secs(2)),
            TrackerOutcome::Unhealthy { fatal: false }
        );
        assert!(!matches!(
            tracker.record(false, start + Duration::from_secs(59)),
            TrackerOutcome::Unhealthy { fatal: true }
        ));
    }

    #[test]
    fn fatal_after_grace_and_threshold() {
        let start = Instant::now();
        let mut tracker = HealthTracker::new(start, Duration::from_secs(5), 3);
        let past_grace = start + Duration::from_secs(6);
        assert_eq!(
            tracker.record(false, past_grace),
            TrackerOutcome::Unhealthy { fatal: false }
        );
        assert_eq!(
            tracker.record(false, past_grace),
            TrackerOutcome::Unhealthy { fatal: false }
        );
        assert_eq!(
            tracker.record(false, past_grace),
            TrackerOutcome::Unhealthy { fatal: true }
        );
    }

    #[test]
    fn healthy_resets_consecutive_failures() {
        let start = Instant::now();
        let mut tracker = HealthTracker::new(start, Duration::ZERO, 2);
        let now = start + Duration::from_secs(1);
        assert_eq!(
            tracker.record(false, now),
            TrackerOutcome::Unhealthy { fatal: false }
        );
        assert_eq!(tracker.record(true, now), TrackerOutcome::Healthy);
        assert_eq!(tracker.consecutive_failures(), 0);
        assert_eq!(
            tracker.record(false, now),
            TrackerOutcome::Unhealthy { fatal: false }
        );
        assert_eq!(
            tracker.record(false, now),
            TrackerOutcome::Unhealthy { fatal: true }
        );
    }

    #[test]
    fn zero_grace_can_fail_immediately_at_threshold_one() {
        let start = Instant::now();
        let mut tracker = HealthTracker::new(start, Duration::ZERO, 1);
        assert_eq!(
            tracker.record(false, start),
            TrackerOutcome::Unhealthy { fatal: true }
        );
    }
}
