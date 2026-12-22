//! Process supervision, health polling, and shutdown handling.

use crate::config::Config;
use crate::health::{HealthServer, HealthState};
use crate::http;
use crate::tor::TorChecker;
use signal_hook::consts::{SIGINT, SIGTERM};
use std::io;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const POLL_SLICE: Duration = Duration::from_millis(100);
const WEB_HEALTH_PATH: &str = "/health";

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
    ]
}

/// Check Tor control and web server health. Returns `Ok(())` when both are
/// healthy, otherwise a reason describing the first failure.
fn check_health(cfg: &Config, tor: &TorChecker) -> Result<(), String> {
    let tor_status = tor.check()?;
    if !tor_status.is_healthy() {
        return Err(format!(
            "tor not ready: bootstrap={}% network_liveness={}",
            tor_status.bootstrap_progress,
            if tor_status.network_liveness_up {
                "up"
            } else {
                "down"
            }
        ));
    }

    let status = http::get_status(
        &cfg.web_host,
        cfg.web_port,
        WEB_HEALTH_PATH,
        Duration::from_secs(2),
    )
    .map_err(|err| format!("web health check failed: {err}"))?;
    if !http::is_ok_status(status) {
        return Err(format!(
            "web health check returned HTTP {status} at {WEB_HEALTH_PATH}"
        ));
    }
    Ok(())
}

/// Run the supervisor. Returns the process exit code.
pub fn run(cfg: &Config) -> u8 {
    let shutdown = Arc::new(AtomicBool::new(false));
    if let Err(err) = signal_hook::flag::register(SIGTERM, Arc::clone(&shutdown)) {
        eprintln!("shallot: failed to register SIGTERM handler: {err}");
        return EXIT_SETUP;
    }
    if let Err(err) = signal_hook::flag::register(SIGINT, Arc::clone(&shutdown)) {
        eprintln!("shallot: failed to register SIGINT handler: {err}");
        return EXIT_SETUP;
    }

    let state = HealthState::new(false);
    let server = match HealthServer::bind(&cfg.health_host, cfg.health_port, state.clone()) {
        Ok(server) => server,
        Err(err) => {
            eprintln!(
                "shallot: failed to bind health server {}:{}: {err}",
                cfg.health_host, cfg.health_port
            );
            return EXIT_SETUP;
        }
    };
    eprintln!(
        "shallot: health server listening on {}:{}",
        cfg.health_host, cfg.health_port
    );
    let _health_thread = server.spawn();

    let mut children = Vec::new();
    match ManagedChild::spawn("tor", &cfg.tor_bin, &cfg.tor_args) {
        Ok(child) => {
            eprintln!("shallot: started tor pid {}", child.pid);
            children.push(child);
        }
        Err(err) => {
            eprintln!("shallot: failed to start tor ({}): {err}", cfg.tor_bin);
            return EXIT_SETUP;
        }
    }

    let web_args = build_web_args(cfg);
    match ManagedChild::spawn("web", &cfg.web_bin, &web_args) {
        Ok(child) => {
            eprintln!("shallot: started web pid {}", child.pid);
            children.push(child);
        }
        Err(err) => {
            eprintln!("shallot: failed to start web ({}): {err}", cfg.web_bin);
            terminate_children(&mut children, cfg.shutdown_timeout);
            return EXIT_SETUP;
        }
    }

    let tor = TorChecker::from_config(cfg);
    let mut tracker = HealthTracker::new(Instant::now(), cfg.startup_grace, cfg.failure_threshold);
    let mut next_check = Instant::now();
    let mut last_healthy = false;

    loop {
        if shutdown.load(Ordering::SeqCst) {
            eprintln!("shallot: received shutdown signal, stopping children");
            state.set(false);
            terminate_children(&mut children, cfg.shutdown_timeout);
            eprintln!("shallot: shutdown complete");
            return EXIT_OK;
        }

        for child in children.iter_mut() {
            if let Some(reason) = child.poll_exit() {
                eprintln!("shallot: {reason}; stopping remaining children");
                state.set(false);
                terminate_children(&mut children, cfg.shutdown_timeout);
                return EXIT_UNHEALTHY;
            }
        }

        let now = Instant::now();
        if now >= next_check {
            match check_health(cfg, &tor) {
                Ok(()) => {
                    let _ = tracker.record(true, now);
                    if !last_healthy {
                        eprintln!("shallot: health checks passing");
                    }
                    last_healthy = true;
                    state.set(true);
                }
                Err(reason) => {
                    state.set(false);
                    last_healthy = false;
                    if let TrackerOutcome::Unhealthy { fatal } = tracker.record(false, now) {
                        eprintln!(
                            "shallot: health check failed ({}/{} consecutive failures): {reason}",
                            tracker.consecutive_failures(),
                            cfg.failure_threshold
                        );
                        if fatal {
                            eprintln!(
                                "shallot: health remained unhealthy past grace and failure threshold, exiting nonzero"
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

    fn test_config() -> Config {
        Config::from_lookup(|_| None).expect("default config")
    }

    #[test]
    fn web_args_enforce_security_flags() {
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
