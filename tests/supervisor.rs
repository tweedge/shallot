//! Integration tests for the supervisor using only local fake services.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use shallot::http::get_status;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_shallot");

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("shallot-it-{prefix}-{}-{n}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Constant and cookie used by the fake Tor control server and the test
/// supervisor. The supervisor reads this file through TOR_CONTROL_COOKIE_FILE.
const FAKE_TOR_COOKIE: [u8; 32] = [0x11; 32];
const SAFECOOKIE_SERVER_HASH_CONSTANT: &[u8] =
    b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_HASH_CONSTANT: &[u8] =
    b"Tor safe cookie authentication controller-to-server hash";

/// A fake Tor control port that speaks the SAFECOOKIE authentication flow and
/// enough of the protocol for the supervisor to query status.
struct FakeTor {
    port: u16,
    bootstrap: Arc<AtomicU8>,
    liveness_up: Arc<AtomicBool>,
}

impl FakeTor {
    fn start(port: u16, cookie_file: PathBuf, bootstrap: u8, liveness_up: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind fake tor");
        let port = listener.local_addr().unwrap().port();
        let bootstrap = Arc::new(AtomicU8::new(bootstrap));
        let liveness_up = Arc::new(AtomicBool::new(liveness_up));
        let bootstrap_thread = Arc::clone(&bootstrap);
        let liveness_thread = Arc::clone(&liveness_up);
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else { break };
                let bootstrap = Arc::clone(&bootstrap_thread);
                let liveness_up = Arc::clone(&liveness_thread);
                let cookie_file = cookie_file.clone();
                thread::spawn(move || {
                    handle_fake_tor(stream, &cookie_file, &bootstrap, &liveness_up)
                });
            }
        });
        Self {
            port,
            bootstrap,
            liveness_up,
        }
    }
}

fn hex_decode_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    for (index, pair) in pairs.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[index] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

fn safe_cookie_hmac(constant: &[u8], client_nonce: &[u8; 32], server_nonce: &[u8; 32]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(constant).expect("HMAC key");
    mac.update(&FAKE_TOR_COOKIE);
    mac.update(client_nonce);
    mac.update(server_nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn handle_fake_tor(
    stream: TcpStream,
    cookie_file: &Path,
    bootstrap: &AtomicU8,
    liveness_up: &AtomicBool,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut authenticated = false;
    let mut challenge_nonce: Option<[u8; 32]> = None;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let command = line.trim();
        if command == "PROTOCOLINFO 1" {
            let reply = format!(
                "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250-VERSION Tor=\"0.4.9.15\"\r\n250 OK\r\n",
                cookie_file.display()
            );
            let _ = writer.write_all(reply.as_bytes());
        } else if command.starts_with("AUTHCHALLENGE SAFECOOKIE ") {
            let Some(client_nonce) = command
                .strip_prefix("AUTHCHALLENGE SAFECOOKIE ")
                .and_then(hex_decode_32)
            else {
                let _ = writer.write_all(b"512 Bad client nonce\r\n");
                continue;
            };
            challenge_nonce = Some(client_nonce);
            let server_nonce = [0x22u8; 32];
            let server_hash = safe_cookie_hmac(
                SAFECOOKIE_SERVER_HASH_CONSTANT,
                &client_nonce,
                &server_nonce,
            );
            let reply = format!(
                "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                hex_encode(&server_hash).to_uppercase(),
                hex_encode(&server_nonce).to_uppercase()
            );
            let _ = writer.write_all(reply.as_bytes());
        } else if let Some(hash) = command.strip_prefix("AUTHENTICATE ") {
            let Some(client_nonce) = challenge_nonce else {
                let _ = writer.write_all(b"515 Authentication failed: no challenge\r\n");
                continue;
            };
            let server_nonce = [0x22u8; 32];
            let expected = hex_encode(&safe_cookie_hmac(
                SAFECOOKIE_CLIENT_HASH_CONSTANT,
                &client_nonce,
                &server_nonce,
            ));
            if hash == expected {
                authenticated = true;
                let _ = writer.write_all(b"250 OK\r\n");
            } else {
                let _ = writer.write_all(b"515 Authentication failed\r\n");
                break;
            }
        } else if !authenticated {
            let _ = writer.write_all(b"514 Authentication required\r\n");
        } else if command == "GETINFO status/bootstrap-phase" {
            let reply = format!(
                "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={} TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n",
                bootstrap.load(Ordering::SeqCst)
            );
            let _ = writer.write_all(reply.as_bytes());
        } else if command == "GETINFO network-liveness" {
            let state = if liveness_up.load(Ordering::SeqCst) {
                "up"
            } else {
                "down"
            };
            let reply = format!("250 network-liveness={state}\r\n");
            let _ = writer.write_all(reply.as_bytes());
        } else {
            let _ = writer.write_all(b"510 Unrecognized command\r\n");
        }
    }
}

/// A fake static-web-server health endpoint.
struct FakeWeb {
    port: u16,
}

impl FakeWeb {
    fn start(port: u16, healthy: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind fake web");
        let port = listener.local_addr().unwrap().port();
        let healthy = Arc::new(AtomicBool::new(healthy));
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                let healthy = Arc::clone(&healthy);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let (code, reason, body) = if healthy.load(Ordering::SeqCst) {
                        ("200", "OK", "ok")
                    } else {
                        ("503", "Service Unavailable", "down")
                    };
                    let response = format!(
                        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        Self { port }
    }
}

/// Write an executable shell script that records its PID and sleeps until
/// killed, standing in for a long-running child process. The shell stays as the
/// process instead of execing sleep so /proc/<pid>/cmdline keeps the script's
/// unique temp path for safe test cleanup.
fn write_sleeper_script(dir: &Path, name: &str, pid_file: &Path) -> PathBuf {
    let path = dir.join(name);
    let script = format!(
        "#!/bin/sh\necho $$ > \"{}\"\nsleep 300\n",
        pid_file.display()
    );
    fs::write(&path, script).expect("write sleeper script");
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod sleeper script");
    path
}

fn write_exit_script(dir: &Path, name: &str, code: i32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nexit {code}\n")).expect("write exit script");
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod exit script");
    path
}

fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

struct RunningSupervisor {
    child: Child,
    health_port: u16,
    dir: PathBuf,
    log_path: PathBuf,
}

impl RunningSupervisor {
    fn start(
        dir: &Path,
        tor_bin: &Path,
        web_bin: &Path,
        tor_control_port: u16,
        web_port: u16,
        extra_env: &[(&str, String)],
    ) -> Self {
        let cookie_file = dir.join("control_auth_cookie");
        fs::write(&cookie_file, FAKE_TOR_COOKIE).expect("write cookie");
        let log_path = dir.join("supervisor.log");
        let log_file = fs::File::create(&log_path).expect("create supervisor log");
        let mut health_port = free_port();
        let mut command = Command::new(BINARY);
        command
            .env("TOR_BIN", tor_bin)
            .env("WEB_BIN", web_bin)
            .env("WEB_ROOT", dir.join("site"))
            .env("WEB_HOST", "127.0.0.1")
            .env("WEB_PORT", web_port.to_string())
            .env("TOR_CONTROL_HOST", "127.0.0.1")
            .env("TOR_CONTROL_PORT", tor_control_port.to_string())
            .env("TOR_CONTROL_COOKIE_FILE", &cookie_file)
            .env("HEALTH_HOST", "127.0.0.1")
            .env("HEALTH_PORT", health_port.to_string())
            .env("CHECK_INTERVAL_SECONDS", "1")
            .env("STARTUP_GRACE_SECONDS", "1")
            .env("FAILURE_THRESHOLD", "1")
            .env("SHUTDOWN_TIMEOUT_SECONDS", "2")
            .env("ONION_HOSTNAME", "")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file));
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("spawn shallot supervisor");
        // The health port is chosen by binding an ephemeral port and releasing
        // it; under parallel tests another process could take it between the
        // two steps. EXIT_SETUP means binding or startup failed before any
        // child was supervised, so retry with a fresh port.
        for _ in 0..5 {
            thread::sleep(Duration::from_millis(25));
            match child.try_wait().expect("wait newly spawned supervisor") {
                None => break,
                Some(status) if status.code() == Some(2) => {
                    let new_port = free_port();
                    command.env("HEALTH_PORT", new_port.to_string());
                    child = command.spawn().expect("respawn shallot supervisor");
                    health_port = new_port;
                }
                Some(_) => break,
            }
        }
        Self {
            child,
            health_port,
            dir: dir.to_path_buf(),
            log_path,
        }
    }

    fn logs(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait supervisor") {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("supervisor did not exit within {timeout:?}");
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn send_signal(&self, signal: rustix::process::Signal) {
        let pid =
            rustix::process::Pid::from_raw(self.child.id() as i32).expect("nonzero supervisor pid");
        rustix::process::kill_process(pid, signal).expect("signal supervisor");
    }
}

impl Drop for RunningSupervisor {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            if let Some(pid) = rustix::process::Pid::from_raw(self.child.id() as i32) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // Always attempt to reap fake children: a forced timeout or panic may
        // have killed the supervisor before it could stop them. The scripts
        // run from this test's unique temp directory, so checking /proc
        // command lines avoids signalling a recycled PID.
        for name in ["tor.pid", "web.pid"] {
            if let Ok(contents) = fs::read_to_string(self.dir.join(name)) {
                if let Ok(pid) = contents.trim().parse::<i32>() {
                    if let Some(pid) = rustix::process::Pid::from_raw(pid) {
                        if cmdline_references_dir(pid.as_raw_nonzero().get(), &self.dir) {
                            let _ = rustix::process::kill_process_group(
                                pid,
                                rustix::process::Signal::KILL,
                            );
                        }
                    }
                }
            }
        }
    }
}

fn cmdline_references_dir(pid: i32, dir: &Path) -> bool {
    let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let needle = dir.to_string_lossy();
    String::from_utf8_lossy(&cmdline).contains(needle.as_ref())
}

fn wait_for_status(port: u16, path: &str, expected: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(status) = get_status("127.0.0.1", port, path, Duration::from_millis(500)) {
            if status == expected {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_pid_exit(pid_file: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(contents) = fs::read_to_string(pid_file) {
            if let Ok(pid) = contents.trim().parse::<u32>() {
                if !process_exists(pid) {
                    return true;
                }
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// A killed child may briefly exist as a zombie while its parent reaps it, and
/// `/proc/<pid>` still exists for zombies. Treat only non-zombie processes as
/// alive so tests are not flaky under load.
fn process_exists(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => {
            // Format: "pid (comm) state ..."; comm may contain spaces/parens, so
            // read the state after the final ')'.
            match stat.rsplit_once(')') {
                Some((_, rest)) => !rest.trim_start().starts_with('Z'),
                None => true,
            }
        }
        Err(_) => false,
    }
}

fn setup_fakes(
    dir: &Path,
    tor_bootstrap: u8,
    tor_liveness: bool,
    web_healthy: bool,
) -> (FakeTor, u16, u16, PathBuf, PathBuf) {
    let tor = FakeTor::start(
        0,
        dir.join("control_auth_cookie"),
        tor_bootstrap,
        tor_liveness,
    );
    let web = FakeWeb::start(0, web_healthy);
    let tor_pid = dir.join("tor.pid");
    let web_pid = dir.join("web.pid");
    let tor_port = tor.port;
    (tor, web.port, tor_port, tor_pid, web_pid)
}

#[test]
fn healthy_supervisor_serves_200_and_exits_zero_on_sigterm() {
    let dir = TempDir::new("healthy");
    let (tor, web_port, tor_port, tor_pid, web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &tor_pid);
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &web_pid);

    let mut supervisor =
        RunningSupervisor::start(dir.path(), &tor_bin, &web_bin, tor_port, web_port, &[]);

    assert!(
        wait_for_status(
            supervisor.health_port,
            "/health",
            200,
            Duration::from_secs(15)
        ),
        "health endpoint never reported 200"
    );
    assert!(
        wait_for_status(
            supervisor.health_port,
            "/livez",
            200,
            Duration::from_secs(5)
        ),
        "livez endpoint never reported 200"
    );
    assert_eq!(tor.port, tor_port);
    assert_eq!(tor.bootstrap.load(Ordering::SeqCst), 100);
    assert!(tor.liveness_up.load(Ordering::SeqCst));

    supervisor.send_signal(rustix::process::Signal::TERM);
    let status = supervisor.wait_with_timeout(Duration::from_secs(10));
    assert!(
        status.success(),
        "expected clean exit after SIGTERM, got {status}"
    );
    assert!(
        wait_for_pid_exit(&tor_pid, Duration::from_secs(5)),
        "tor child was not stopped"
    );
    assert!(
        wait_for_pid_exit(&web_pid, Duration::from_secs(5)),
        "web child was not stopped"
    );
}

#[test]
fn healthy_supervisor_logs_bootstrap_and_periodic_health() {
    let dir = TempDir::new("health-logs");
    let (_tor, web_port, tor_port, tor_pid, web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &tor_pid);
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &web_pid);

    let mut supervisor = RunningSupervisor::start(
        dir.path(),
        &tor_bin,
        &web_bin,
        tor_port,
        web_port,
        &[
            ("CHECK_INTERVAL_SECONDS", "1".to_string()),
            ("HEALTH_LOG_INTERVAL_SECONDS", "1".to_string()),
        ],
    );

    assert!(
        wait_for_status(
            supervisor.health_port,
            "/health",
            200,
            Duration::from_secs(15)
        ),
        "health endpoint never reported 200"
    );
    thread::sleep(Duration::from_millis(2300));
    supervisor.send_signal(rustix::process::Signal::TERM);
    let status = supervisor.wait_with_timeout(Duration::from_secs(10));
    assert!(
        status.success(),
        "expected clean exit after SIGTERM, got {status}"
    );

    let logs = supervisor.logs();
    assert!(
        logs.contains("shallot: tor bootstrapped 100% (network_liveness=up)"),
        "missing bootstrap log: {logs}"
    );
    let summaries = logs
        .matches("shallot: health ok tor_bootstrap=100% network_liveness=up web=200")
        .count();
    assert!(summaries >= 2, "missing periodic health logs: {logs}");
    assert!(
        !logs.contains("New control connection opened"),
        "unexpected control-port log: {logs}"
    );
}

#[test]
fn warn_log_level_suppresses_info_logs() {
    let dir = TempDir::new("warn-logs");
    let (_tor, web_port, tor_port, tor_pid, web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &tor_pid);
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &web_pid);

    let mut supervisor = RunningSupervisor::start(
        dir.path(),
        &tor_bin,
        &web_bin,
        tor_port,
        web_port,
        &[
            ("LOG_LEVEL", "warn".to_string()),
            ("HEALTH_LOG_INTERVAL_SECONDS", "1".to_string()),
        ],
    );

    assert!(
        wait_for_status(
            supervisor.health_port,
            "/health",
            200,
            Duration::from_secs(15)
        ),
        "health endpoint never reported 200"
    );
    thread::sleep(Duration::from_millis(1200));
    supervisor.send_signal(rustix::process::Signal::TERM);
    let status = supervisor.wait_with_timeout(Duration::from_secs(10));
    assert!(
        status.success(),
        "expected clean exit after SIGTERM, got {status}"
    );

    let logs = supervisor.logs();
    assert!(
        !logs.contains("shallot: health ok"),
        "info health summary logged at warn level: {logs}"
    );
    assert!(
        !logs.contains("shallot: tor bootstrapped"),
        "info bootstrap log logged at warn level: {logs}"
    );
}

#[test]
fn failing_web_check_eventually_exits_nonzero() {
    let dir = TempDir::new("failing-web");
    let (tor, web_port, tor_port, tor_pid, _web_pid) = setup_fakes(dir.path(), 100, true, false);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &tor_pid);
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &dir.path().join("web.pid"));

    let mut supervisor =
        RunningSupervisor::start(dir.path(), &tor_bin, &web_bin, tor_port, web_port, &[]);

    let status = supervisor.wait_with_timeout(Duration::from_secs(15));
    assert!(
        !status.success(),
        "expected nonzero exit when web is unhealthy, got {status}"
    );
    assert_eq!(status.code(), Some(1));
    assert!(
        wait_for_pid_exit(&tor_pid, Duration::from_secs(5)),
        "tor child should be terminated when web stays unhealthy"
    );
    assert_eq!(tor.port, tor_port);
}

#[test]
fn failing_tor_check_eventually_exits_nonzero() {
    let dir = TempDir::new("failing-tor");
    let (tor, web_port, tor_port, _tor_pid, web_pid) = setup_fakes(dir.path(), 25, false, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &dir.path().join("tor.pid"));
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &web_pid);

    let mut supervisor =
        RunningSupervisor::start(dir.path(), &tor_bin, &web_bin, tor_port, web_port, &[]);

    let status = supervisor.wait_with_timeout(Duration::from_secs(15));
    assert!(
        !status.success(),
        "expected nonzero exit when tor is unhealthy, got {status}"
    );
    assert_eq!(status.code(), Some(1));
    assert!(
        wait_for_pid_exit(&web_pid, Duration::from_secs(5)),
        "web child should be terminated when tor stays unhealthy"
    );
    assert_eq!(tor.port, tor_port);
}

#[test]
fn unhealthy_during_grace_reports_503_then_sigterm_exits_zero() {
    let dir = TempDir::new("grace-503");
    let (tor, web_port, tor_port, _tor_pid, _web_pid) = setup_fakes(dir.path(), 100, true, false);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &dir.path().join("tor.pid"));
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &dir.path().join("web.pid"));

    let mut supervisor = RunningSupervisor::start(
        dir.path(),
        &tor_bin,
        &web_bin,
        tor_port,
        web_port,
        &[
            ("STARTUP_GRACE_SECONDS", "3600".to_string()),
            ("FAILURE_THRESHOLD", "1".to_string()),
        ],
    );

    assert!(
        wait_for_status(
            supervisor.health_port,
            "/health",
            503,
            Duration::from_secs(15)
        ),
        "health endpoint never reported 503 while unhealthy"
    );

    // With threshold 1 and a 1s interval, failure would be fatal without
    // startup grace; wait past a few intervals and confirm it is still alive.
    thread::sleep(Duration::from_millis(2500));
    assert!(
        supervisor.child.try_wait().unwrap().is_none(),
        "supervisor exited despite being inside startup grace"
    );

    supervisor.send_signal(rustix::process::Signal::TERM);
    let status = supervisor.wait_with_timeout(Duration::from_secs(10));
    assert!(
        status.success(),
        "expected clean exit after SIGTERM, got {status}"
    );
    assert_eq!(tor.port, tor_port);
}

#[test]
fn child_crash_triggers_nonzero_exit() {
    let dir = TempDir::new("child-crash");
    let (tor, web_port, tor_port, tor_pid, _web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &tor_pid);
    let web_bin = write_exit_script(dir.path(), "fake-web-crash", 7);

    let mut supervisor = RunningSupervisor::start(
        dir.path(),
        &tor_bin,
        &web_bin,
        tor_port,
        web_port,
        &[("STARTUP_GRACE_SECONDS", "3600".to_string())],
    );

    let status = supervisor.wait_with_timeout(Duration::from_secs(10));
    assert!(
        !status.success(),
        "expected nonzero exit when a child crashes, got {status}"
    );
    assert_eq!(status.code(), Some(1));
    assert!(
        wait_for_pid_exit(&tor_pid, Duration::from_secs(5)),
        "tor child should be terminated after web crash"
    );
    assert_eq!(tor.port, tor_port);
}

#[test]
fn missing_tor_cookie_is_unhealthy_and_exits_nonzero() {
    let dir = TempDir::new("missing-cookie");
    let (tor, web_port, tor_port, _tor_pid, _web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &dir.path().join("tor.pid"));
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &dir.path().join("web.pid"));

    let mut supervisor =
        RunningSupervisor::start(dir.path(), &tor_bin, &web_bin, tor_port, web_port, &[]);
    // Remove the cookie file while the supervisor is running.
    let cookie = dir.path().join("control_auth_cookie");
    let _ = fs::remove_file(cookie);

    let status = supervisor.wait_with_timeout(Duration::from_secs(15));
    assert!(
        !status.success(),
        "expected nonzero exit when tor cookie is missing, got {status}"
    );
    assert_eq!(tor.port, tor_port);
}

#[test]
fn expected_onion_hostname_mismatch_exits_nonzero() {
    let dir = TempDir::new("hostname-mismatch");
    let (tor, web_port, tor_port, _tor_pid, _web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &dir.path().join("tor.pid"));
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &dir.path().join("web.pid"));
    let hostname_file = dir.path().join("hostname");
    fs::write(&hostname_file, "aaaaaaaaaaaaaaaa.onion\n").expect("write hostname");

    let mut supervisor = RunningSupervisor::start(
        dir.path(),
        &tor_bin,
        &web_bin,
        tor_port,
        web_port,
        &[
            ("ONION_HOSTNAME", "bbbbbbbbbbbbbbbb.onion".to_string()),
            ("ONION_HOSTNAME_FILE", hostname_file.display().to_string()),
        ],
    );

    let status = supervisor.wait_with_timeout(Duration::from_secs(15));
    assert!(
        !status.success(),
        "expected nonzero exit on hostname mismatch, got {status}"
    );
    assert_eq!(tor.port, tor_port);
}

#[test]
fn expected_onion_hostname_match_is_healthy() {
    let dir = TempDir::new("hostname-match");
    let (tor, web_port, tor_port, _tor_pid, _web_pid) = setup_fakes(dir.path(), 100, true, true);
    let tor_bin = write_sleeper_script(dir.path(), "fake-tor", &dir.path().join("tor.pid"));
    let web_bin = write_sleeper_script(dir.path(), "fake-web", &dir.path().join("web.pid"));
    let hostname_file = dir.path().join("hostname");
    fs::write(&hostname_file, "ABCDEFGHIJKLMNOP.onion\n").expect("write hostname");

    let mut supervisor = RunningSupervisor::start(
        dir.path(),
        &tor_bin,
        &web_bin,
        tor_port,
        web_port,
        &[
            ("ONION_HOSTNAME", "abcdefghijklmnop.onion".to_string()),
            ("ONION_HOSTNAME_FILE", hostname_file.display().to_string()),
        ],
    );

    assert!(
        wait_for_status(
            supervisor.health_port,
            "/health",
            200,
            Duration::from_secs(15)
        ),
        "health endpoint never reported 200 with matching onion hostname"
    );

    supervisor.send_signal(rustix::process::Signal::INT);
    let status = supervisor.wait_with_timeout(Duration::from_secs(10));
    assert!(
        status.success(),
        "expected clean exit after SIGINT, got {status}"
    );
    assert_eq!(tor.port, tor_port);
}
