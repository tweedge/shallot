//! Tor control protocol health checks over TCP with COOKIE authentication.

use crate::config::{normalize_hostname, Config};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

/// Cookie files are small fixed-size values; refuse to read anything huge.
const MAX_COOKIE_BYTES: u64 = 1024;
/// Maximum number of lines in a single control reply.
const MAX_REPLY_LINES: usize = 64;
/// Maximum length of one control reply line.
const MAX_REPLY_LINE_BYTES: usize = 8 * 1024;

/// Parsed Tor health information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorStatus {
    /// Bootstrap progress percentage, 0 to 100.
    pub bootstrap_progress: u8,
    /// Whether Tor reports network liveness as up.
    pub network_liveness_up: bool,
}

impl TorStatus {
    /// Tor is healthy only when bootstrap reached 100 and liveness is up.
    pub fn is_healthy(&self) -> bool {
        self.bootstrap_progress == 100 && self.network_liveness_up
    }
}

/// Configuration for a Tor health check.
#[derive(Debug, Clone)]
pub struct TorChecker {
    pub control_host: String,
    pub control_port: u16,
    pub cookie_file: std::path::PathBuf,
    pub onion_hostname: Option<String>,
    pub onion_hostname_file: std::path::PathBuf,
    pub timeout: Duration,
}

impl TorChecker {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            control_host: cfg.tor_control_host.clone(),
            control_port: cfg.tor_control_port,
            cookie_file: cfg.tor_control_cookie_file.clone(),
            onion_hostname: cfg.onion_hostname.clone(),
            onion_hostname_file: cfg.onion_hostname_file.clone(),
            timeout: Duration::from_secs(2),
        }
    }

    /// Check Tor control health and optional onion hostname verification.
    /// Returns a human-readable failure reason on the first problem found.
    pub fn check(&self) -> Result<TorStatus, String> {
        let cookie = read_cookie(&self.cookie_file)?;
        let addr = resolve_first(&self.control_host, self.control_port).map_err(|err| {
            format!(
                "resolve tor control {}:{}: {err}",
                self.control_host, self.control_port
            )
        })?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|err| {
            format!(
                "connect tor control {}:{}: {err}",
                self.control_host, self.control_port
            )
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|err| format!("set tor control read timeout: {err}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|err| format!("set tor control write timeout: {err}"))?;
        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|err| format!("clone tor control stream: {err}"))?,
        );

        authenticate_cookie(&mut stream, &mut reader, &cookie)?;
        let bootstrap_reply =
            send_command(&mut stream, &mut reader, "GETINFO status/bootstrap-phase")?;
        let liveness_reply = send_command(&mut stream, &mut reader, "GETINFO network-liveness")?;

        let bootstrap_raw = extract_value(&bootstrap_reply, "status/bootstrap-phase")
            .ok_or_else(|| "tor reply missing status/bootstrap-phase".to_string())?;
        let bootstrap_progress = parse_bootstrap_progress(bootstrap_raw)
            .ok_or_else(|| format!("could not parse bootstrap progress from {bootstrap_raw:?}"))?;
        let liveness_raw = extract_value(&liveness_reply, "network-liveness")
            .ok_or_else(|| "tor reply missing network-liveness".to_string())?;
        let network_liveness_up = parse_network_liveness(liveness_raw)
            .ok_or_else(|| format!("could not parse network liveness from {liveness_raw:?}"))?;

        let status = TorStatus {
            bootstrap_progress,
            network_liveness_up,
        };

        if let Some(expected) = &self.onion_hostname {
            verify_hostname(expected, &self.onion_hostname_file)?;
        }

        Ok(status)
    }
}

fn resolve_first(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    let mut addrs = (host, port).to_socket_addrs()?;
    addrs.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("could not resolve {host}:{port}"),
        )
    })
}

fn read_cookie(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path)
        .map_err(|err| format!("read tor cookie metadata {}: {err}", path.display()))?;
    if metadata.len() == 0 {
        return Err(format!("tor cookie file {} is empty", path.display()));
    }
    if metadata.len() > MAX_COOKIE_BYTES {
        return Err(format!(
            "tor cookie file {} is unexpectedly large ({} bytes)",
            path.display(),
            metadata.len()
        ));
    }
    let cookie =
        fs::read(path).map_err(|err| format!("read tor cookie file {}: {err}", path.display()))?;
    if cookie.is_empty() {
        return Err(format!("tor cookie file {} is empty", path.display()));
    }
    Ok(cookie)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Authenticate using a cookie file. Tor accepts the raw cookie as hex for
/// both COOKIE and SAFECOOKIE authentication; plain COOKIE is sufficient over
/// a loopback-only control connection and avoids implementing the SAFECOOKIE
/// challenge exchange. The cookie itself is never logged.
fn authenticate_cookie(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    cookie: &[u8],
) -> Result<(), String> {
    let command = format!("AUTHENTICATE {}", hex_encode(cookie));
    send_command(stream, reader, &command).map(|_| ())
}

fn send_command(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    command: &str,
) -> Result<Vec<String>, String> {
    stream
        .write_all(format!("{command}\r\n").as_bytes())
        .map_err(|err| format!("write tor control command: {err}"))?;
    stream
        .flush()
        .map_err(|err| format!("flush tor control command: {err}"))?;

    let mut lines = Vec::new();
    loop {
        if lines.len() >= MAX_REPLY_LINES {
            return Err("tor control reply has too many lines".to_string());
        }
        let line = read_reply_line(reader)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 4 {
            return Err(format!("malformed tor control reply: {trimmed:?}"));
        }
        let (code, rest) = trimmed.split_at(3);
        if !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("malformed tor control reply code: {trimmed:?}"));
        }
        let separator = rest.as_bytes()[0] as char;
        if separator == '+' {
            return Err("tor control multiline data replies are not supported".to_string());
        }
        if separator != ' ' && separator != '-' {
            return Err(format!(
                "malformed tor control reply separator: {trimmed:?}"
            ));
        }
        lines.push(rest[1..].to_string());
        if separator == ' ' {
            if code != "250" {
                return Err(format!("tor control command failed: {trimmed}"));
            }
            return Ok(lines);
        }
    }
}

/// Read one control reply line without allowing unbounded memory use.
fn read_reply_line(reader: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut line = String::new();
    let limit = MAX_REPLY_LINE_BYTES as u64 + 2;
    let read = reader
        .take(limit)
        .read_line(&mut line)
        .map_err(|err| format!("read tor control reply: {err}"))?;
    if read == 0 {
        return Err("tor control connection closed".to_string());
    }
    if line.len() > MAX_REPLY_LINE_BYTES {
        return Err("tor control reply line is too long".to_string());
    }
    Ok(line)
}

fn extract_value<'a>(lines: &'a [String], key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    lines.iter().find_map(|line| line.strip_prefix(&prefix))
}

/// Parse `PROGRESS=<n>` out of a Tor bootstrap-phase value.
pub fn parse_bootstrap_progress(value: &str) -> Option<u8> {
    for token in value.split_whitespace() {
        if let Some(progress) = token.strip_prefix("PROGRESS=") {
            let progress = progress.trim_matches('"');
            let parsed = progress.parse::<u8>().ok()?;
            if parsed <= 100 {
                return Some(parsed);
            }
            return None;
        }
    }
    None
}

/// Parse a Tor `network-liveness` value: `up` or `down`.
pub fn parse_network_liveness(value: &str) -> Option<bool> {
    let value = value.trim().trim_matches('"');
    if value.eq_ignore_ascii_case("up") {
        Some(true)
    } else if value.eq_ignore_ascii_case("down") {
        Some(false)
    } else {
        None
    }
}

/// Verify that the onion hostname file matches the expected hostname.
pub fn verify_hostname(expected: &str, hostname_file: &Path) -> Result<(), String> {
    let expected = normalize_hostname(expected);
    if expected.is_empty() {
        return Err("expected onion hostname is empty".to_string());
    }
    let contents = fs::read_to_string(hostname_file).map_err(|err| {
        format!(
            "read onion hostname file {}: {err}",
            hostname_file.display()
        )
    })?;
    let actual = normalize_hostname(&contents);
    if actual.is_empty() {
        return Err(format!(
            "onion hostname file {} is empty",
            hostname_file.display()
        ));
    }
    if actual != expected {
        return Err(format!(
            "onion hostname mismatch: expected {expected}, file has {actual}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_bootstrap_progress() {
        assert_eq!(
            parse_bootstrap_progress(r#"NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done""#),
            Some(100)
        );
        assert_eq!(
            parse_bootstrap_progress("NOTICE BOOTSTRAP PROGRESS=45 TAG=conn_done"),
            Some(45)
        );
        assert_eq!(parse_bootstrap_progress("NOTICE BOOTSTRAP TAG=done"), None);
        assert_eq!(parse_bootstrap_progress("PROGRESS=101"), None);
        assert_eq!(parse_bootstrap_progress("PROGRESS=abc"), None);
    }

    #[test]
    fn parses_network_liveness() {
        assert_eq!(parse_network_liveness("up"), Some(true));
        assert_eq!(parse_network_liveness("UP"), Some(true));
        assert_eq!(parse_network_liveness("down"), Some(false));
        assert_eq!(parse_network_liveness("unknown"), None);
    }

    #[test]
    fn status_requires_full_bootstrap_and_liveness() {
        let healthy = TorStatus {
            bootstrap_progress: 100,
            network_liveness_up: true,
        };
        assert!(healthy.is_healthy());
        assert!(!TorStatus {
            bootstrap_progress: 99,
            network_liveness_up: true
        }
        .is_healthy());
        assert!(!TorStatus {
            bootstrap_progress: 100,
            network_liveness_up: false
        }
        .is_healthy());
    }

    #[test]
    fn verify_hostname_matches_normalized_value() {
        let path = unique_temp_file("hostname-ok");
        fs::write(&path, "abcdef.ONION.\n").unwrap();
        assert!(verify_hostname("  ABCDEF.onion ", &path).is_ok());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn verify_hostname_rejects_mismatch_and_missing_file() {
        let path = unique_temp_file("hostname-mismatch");
        fs::write(&path, "aaaaaaaa.onion\n").unwrap();
        let err = verify_hostname("bbbbbbbb.onion", &path).unwrap_err();
        assert!(err.contains("mismatch"), "{err}");
        let _ = fs::remove_file(&path);

        let missing = unique_temp_file("hostname-missing");
        fs::remove_file(&missing).expect("remove missing-file fixture");
        assert!(verify_hostname("bbbbbbbb.onion", &missing).is_err());
    }

    #[test]
    fn tor_checker_authenticates_and_reads_status_from_fake_control() {
        let cookie_path = unique_temp_file("cookie");
        let cookie = [0xde, 0xad, 0xbe, 0xef];
        fs::write(&cookie_path, cookie).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "AUTHENTICATE deadbeef");
            stream.write_all(b"250 OK\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "GETINFO status/bootstrap-phase");
            stream
                .write_all(
                    b"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n",
                )
                .unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "GETINFO network-liveness");
            stream.write_all(b"250 network-liveness=up\r\n").unwrap();
            let mut drain = [0u8; 1];
            let _ = stream.read(&mut drain);
        });

        let checker = TorChecker {
            control_host: "127.0.0.1".to_string(),
            control_port: port,
            cookie_file: cookie_path.clone(),
            onion_hostname: None,
            onion_hostname_file: unique_temp_file("unused-hostname"),
            timeout: Duration::from_secs(2),
        };
        let status = checker.check().expect("fake tor is healthy");
        assert!(status.is_healthy());
        assert_eq!(status.bootstrap_progress, 100);
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    #[test]
    fn tor_checker_reports_auth_failure_without_leaking_cookie() {
        let cookie_path = unique_temp_file("cookie-authfail");
        fs::write(&cookie_path, [0xaa, 0xbb]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            stream
                .write_all(b"515 Authentication failed: Wrong length\r\n")
                .unwrap();
        });

        let checker = TorChecker {
            control_host: "127.0.0.1".to_string(),
            control_port: port,
            cookie_file: cookie_path.clone(),
            onion_hostname: None,
            onion_hostname_file: unique_temp_file("unused-hostname"),
            timeout: Duration::from_secs(2),
        };
        let err = checker.check().unwrap_err();
        assert!(err.contains("Authentication failed"), "{err}");
        assert!(!err.contains("aabb"), "{err}");
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    fn unique_temp_file(prefix: &str) -> std::path::PathBuf {
        tempfile::Builder::new()
            .prefix(&format!("shallot-test-{prefix}-"))
            .tempfile()
            .expect("create temp file")
            .into_temp_path()
            .keep()
            .expect("keep temp file path")
    }
}
