//! Tor control protocol health checks over TCP with SAFECOOKIE authentication.

use crate::config::{normalize_hostname, Config};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Tor authentication cookies are always exactly 32 bytes (control-spec).
const COOKIE_LEN: usize = 32;
/// Maximum number of lines in a single control reply.
const MAX_REPLY_LINES: usize = 64;
/// Maximum length of one control reply line.
const MAX_REPLY_LINE_BYTES: usize = 8 * 1024;
/// Tor's SAFECOOKIE HMAC uses these fixed strings as the HMAC key, with
/// `Cookie || ClientNonce || ServerNonce` as the message (control-spec 3.21).
const SAFECOOKIE_SERVER_HASH_CONSTANT: &[u8] =
    b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_HASH_CONSTANT: &[u8] =
    b"Tor safe cookie authentication controller-to-server hash";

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

        authenticate_safecookie(&mut stream, &mut reader, &cookie, &self.cookie_file)?;
        let bootstrap_reply =
            send_command(&mut stream, &mut reader, "GETINFO status/bootstrap-phase")
                .map_err(|err| err.message())?;
        let liveness_reply = send_command(&mut stream, &mut reader, "GETINFO network-liveness")
            .map_err(|err| err.message())?;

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

/// Read Tor's control authentication cookie. The file must be a regular file
/// containing exactly 32 bytes, and reads are bounded so a growing or hostile
/// file cannot be read into memory. The contents are never included in errors.
fn read_cookie(path: &Path) -> Result<[u8; COOKIE_LEN], String> {
    // O_NOFOLLOW keeps a symlink at the cookie path from redirecting the read
    // outside /var/lib/tor. O_NONBLOCK keeps a FIFO at the cookie path from
    // blocking the open until a writer appears; the file type check below
    // rejects it. The file is opened first, then bounded and checked using the
    // opened file descriptor to avoid a path race.
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|err| format!("read tor cookie file {}: {err}", path.display()))?;
    let file = fs::File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|err| format!("read tor cookie metadata {}: {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "tor cookie path {} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() != COOKIE_LEN as u64 {
        return Err(format!(
            "tor cookie file {} must be {COOKIE_LEN} bytes, found {} bytes",
            path.display(),
            metadata.len()
        ));
    }

    // Bound the read even if the file grows after the metadata check.
    let mut bytes = Vec::with_capacity(COOKIE_LEN + 1);
    file.take((COOKIE_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read tor cookie file {}: {err}", path.display()))?;
    if bytes.len() != COOKIE_LEN {
        return Err(format!(
            "tor cookie file {} must be {COOKIE_LEN} bytes, read {} bytes",
            path.display(),
            bytes.len()
        ));
    }

    let mut cookie = [0u8; COOKIE_LEN];
    cookie.copy_from_slice(&bytes);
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

fn hex_decode_32(value: &str) -> Result<[u8; 32], String> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return Err("tor control reply hex value must be 64 hex digits".to_string());
    }
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (index, pair) in pairs.iter().enumerate() {
        let hi =
            nibble(pair[0]).ok_or_else(|| "invalid hex digit in tor control reply".to_string())?;
        let lo =
            nibble(pair[1]).ok_or_else(|| "invalid hex digit in tor control reply".to_string())?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Compute HMAC-SHA256(key=constant, msg=cookie || client_nonce || server_nonce)
/// as defined for Tor SAFECOOKIE authentication.
fn safe_cookie_hmac(
    constant: &[u8],
    cookie: &[u8; COOKIE_LEN],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(constant).expect("HMAC accepts any key length");
    mac.update(cookie);
    mac.update(client_nonce);
    mac.update(server_nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Verify a SAFECOOKIE MAC using `Mac::verify_slice` for constant-time
/// comparison.
fn verify_safe_cookie_hmac(
    constant: &[u8],
    cookie: &[u8; COOKIE_LEN],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    expected: &[u8; 32],
) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(constant).expect("HMAC accepts any key length");
    mac.update(cookie);
    mac.update(client_nonce);
    mac.update(server_nonce);
    mac.verify_slice(expected).is_ok()
}

#[derive(Debug, PartialEq, Eq)]
enum ControlError {
    Io(String),
    Protocol(String),
    Status { code: String, line: String },
}

impl ControlError {
    /// Error text for normal control commands, including Tor's status line.
    fn message(&self) -> String {
        match self {
            Self::Io(message) | Self::Protocol(message) => message.clone(),
            Self::Status { line, .. } => format!("tor control command failed: {line}"),
        }
    }

    /// Error text for authentication commands. Server-supplied text is
    /// omitted so a malformed or hostile reply cannot echo secrets into logs.
    fn redacted(&self) -> String {
        match self {
            Self::Io(message) | Self::Protocol(message) => message.clone(),
            Self::Status { code, .. } => {
                format!("tor control authentication failed (status {code})")
            }
        }
    }
}

/// Authenticate with SAFECOOKIE: ask for supported methods, prove possession
/// of the cookie without sending it, verify Tor's server hash, then send the
/// matching controller hash. Secrets never appear in log or error text.
fn authenticate_safecookie(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    cookie: &[u8; COOKIE_LEN],
    cookie_file: &Path,
) -> Result<(), String> {
    let protocolinfo =
        send_command(stream, reader, "PROTOCOLINFO 1").map_err(|err| err.redacted())?;
    verify_protocolinfo(&protocolinfo, cookie_file)?;

    let mut client_nonce = [0u8; 32];
    getrandom::fill(&mut client_nonce)
        .map_err(|err| format!("generate tor SAFECOOKIE client nonce: {err}"))?;
    let challenge_command = format!("AUTHCHALLENGE SAFECOOKIE {}", hex_encode(&client_nonce));
    let challenge_reply =
        send_command(stream, reader, &challenge_command).map_err(|err| err.redacted())?;
    let (server_hash, server_nonce) = parse_authchallenge(&challenge_reply)?;

    if !verify_safe_cookie_hmac(
        SAFECOOKIE_SERVER_HASH_CONSTANT,
        cookie,
        &client_nonce,
        &server_nonce,
        &server_hash,
    ) {
        return Err("tor SAFECOOKIE server hash verification failed".to_string());
    }

    let client_hash = safe_cookie_hmac(
        SAFECOOKIE_CLIENT_HASH_CONSTANT,
        cookie,
        &client_nonce,
        &server_nonce,
    );
    let authenticate_command = format!("AUTHENTICATE {}", hex_encode(&client_hash));
    send_command(stream, reader, &authenticate_command).map_err(|err| err.redacted())?;
    Ok(())
}

fn send_command(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    command: &str,
) -> Result<Vec<String>, ControlError> {
    stream
        .write_all(format!("{command}\r\n").as_bytes())
        .map_err(|err| ControlError::Io(format!("write tor control command: {err}")))?;
    stream
        .flush()
        .map_err(|err| ControlError::Io(format!("flush tor control command: {err}")))?;

    let mut lines = Vec::new();
    loop {
        if lines.len() >= MAX_REPLY_LINES {
            return Err(ControlError::Protocol(
                "tor control reply has too many lines".to_string(),
            ));
        }
        let line = read_reply_line(reader)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 4 {
            return Err(ControlError::Protocol(
                "malformed tor control reply".to_string(),
            ));
        }
        let (code, rest) = trimmed.split_at(3);
        if !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ControlError::Protocol(
                "malformed tor control reply code".to_string(),
            ));
        }
        let separator = rest.as_bytes()[0] as char;
        if separator == '+' {
            return Err(ControlError::Protocol(
                "tor control multiline data replies are not supported".to_string(),
            ));
        }
        if separator != ' ' && separator != '-' {
            return Err(ControlError::Protocol(
                "malformed tor control reply separator".to_string(),
            ));
        }
        lines.push(rest[1..].to_string());
        if separator == ' ' {
            if code != "250" {
                return Err(ControlError::Status {
                    code: code.to_string(),
                    line: trimmed.to_string(),
                });
            }
            return Ok(lines);
        }
    }
}

/// Read one control reply line without allowing unbounded memory use.
fn read_reply_line(reader: &mut BufReader<TcpStream>) -> Result<String, ControlError> {
    let mut line = String::new();
    let limit = MAX_REPLY_LINE_BYTES as u64 + 2;
    let read = reader
        .take(limit)
        .read_line(&mut line)
        .map_err(|err| ControlError::Io(format!("read tor control reply: {err}")))?;
    if read == 0 {
        return Err(ControlError::Io(
            "tor control connection closed".to_string(),
        ));
    }
    if line.len() > MAX_REPLY_LINE_BYTES {
        return Err(ControlError::Protocol(
            "tor control reply line is too long".to_string(),
        ));
    }
    Ok(line)
}

type KeyValueToken = (String, Option<Vec<u8>>);

/// Parse a control reply fragment into key/value tokens. Bare keywords have a
/// `None` value. Quoted values follow control-spec QuotedString/CString rules:
/// backslash escapes `n`, `t`, `r`, and up to three octal digits are decoded
/// as raw bytes; any other backslash escapes the following character
/// literally. Values are kept as bytes because CString escapes can represent
/// arbitrary (including non-UTF-8) path bytes.
fn parse_key_value_tokens(input: &str) -> Result<Vec<KeyValueToken>, String> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }

        let key_start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && bytes[index] != b'='
            && bytes[index] != b'"'
        {
            index += 1;
        }
        let key = std::str::from_utf8(&bytes[key_start..index])
            .map_err(|_| "malformed tor control reply token".to_string())?
            .to_string();
        if key.is_empty() || (index < bytes.len() && bytes[index] == b'"') {
            return Err("malformed tor control reply token".to_string());
        }

        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            if index >= bytes.len() {
                return Err("missing value in tor control reply".to_string());
            }
            if bytes[index] == b'"' {
                index += 1;
                let mut value = Vec::new();
                let mut closed = false;
                while index < bytes.len() {
                    match bytes[index] {
                        b'"' => {
                            index += 1;
                            closed = true;
                            break;
                        }
                        b'\\' => {
                            index += 1;
                            if index >= bytes.len() {
                                return Err("unterminated escape in tor control reply".to_string());
                            }
                            let escaped = bytes[index];
                            index += 1;
                            match escaped {
                                b'n' => value.push(b'\n'),
                                b't' => value.push(b'\t'),
                                b'r' => value.push(b'\r'),
                                b'0'..=b'7' => {
                                    let mut octal = (escaped - b'0') as u32;
                                    let mut digits = 1;
                                    while digits < 3
                                        && index < bytes.len()
                                        && (b'0'..=b'7').contains(&bytes[index])
                                    {
                                        octal = octal * 8 + (bytes[index] - b'0') as u32;
                                        index += 1;
                                        digits += 1;
                                    }
                                    if octal > 255 {
                                        return Err(
                                            "octal escape out of range in tor control reply"
                                                .to_string(),
                                        );
                                    }
                                    value.push(octal as u8);
                                }
                                other => value.push(other),
                            }
                        }
                        other => {
                            value.push(other);
                            index += 1;
                        }
                    }
                }
                if !closed {
                    return Err("unterminated quoted string in tor control reply".to_string());
                }
                if index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                    return Err(
                        "unexpected characters after quoted string in tor control reply"
                            .to_string(),
                    );
                }
                tokens.push((key, Some(value)));
            } else {
                let value_start = index;
                while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                    if bytes[index] == b'"' {
                        return Err("unexpected quote in tor control reply".to_string());
                    }
                    index += 1;
                }
                tokens.push((key, Some(bytes[value_start..index].to_vec())));
            }
        } else {
            tokens.push((key, None));
        }
    }
    Ok(tokens)
}

/// Parse PROTOCOLINFO and require SAFECOOKIE and a matching COOKIEFILE.
fn verify_protocolinfo(lines: &[String], expected_cookie_file: &Path) -> Result<(), String> {
    let Some(first) = lines.first() else {
        return Err("tor PROTOCOLINFO reply is empty".to_string());
    };
    let mut first_parts = first.split_whitespace();
    if first_parts.next() != Some("PROTOCOLINFO") || first_parts.next() != Some("1") {
        return Err("unexpected tor PROTOCOLINFO reply".to_string());
    }

    let mut auth_seen = false;
    let mut supports_safecookie = false;
    let mut methods_seen = false;
    let mut reported_cookie_file: Option<PathBuf> = None;
    let mut cookie_file_seen = false;

    for line in lines.iter().skip(1) {
        let tokens = parse_key_value_tokens(line)?;
        let Some((keyword, _)) = tokens.first() else {
            continue;
        };
        if keyword != "AUTH" {
            continue;
        }
        if auth_seen {
            return Err("duplicate tor PROTOCOLINFO AUTH line".to_string());
        }
        auth_seen = true;
        for (key, value) in tokens.iter().skip(1) {
            match key.as_str() {
                "METHODS" => {
                    if methods_seen {
                        return Err("duplicate tor PROTOCOLINFO METHODS field".to_string());
                    }
                    methods_seen = true;
                    let value = value
                        .as_deref()
                        .ok_or_else(|| "tor PROTOCOLINFO METHODS has no value".to_string())?;
                    let value = std::str::from_utf8(value)
                        .map_err(|_| "malformed tor PROTOCOLINFO METHODS value".to_string())?;
                    supports_safecookie = value.split(',').any(|m| m == "SAFECOOKIE");
                }
                "COOKIEFILE" => {
                    if cookie_file_seen {
                        return Err("duplicate tor PROTOCOLINFO COOKIEFILE field".to_string());
                    }
                    cookie_file_seen = true;
                    let value = value
                        .as_deref()
                        .ok_or_else(|| "tor PROTOCOLINFO COOKIEFILE has no value".to_string())?;
                    reported_cookie_file = Some(PathBuf::from(OsStr::from_bytes(value)));
                }
                _ => {}
            }
        }
    }

    if !auth_seen {
        return Err("tor PROTOCOLINFO reply missing AUTH line".to_string());
    }
    if !methods_seen {
        return Err("tor PROTOCOLINFO reply missing METHODS field".to_string());
    }
    if !supports_safecookie {
        return Err("tor control does not advertise SAFECOOKIE authentication".to_string());
    }
    let Some(reported_cookie_file) = reported_cookie_file else {
        return Err("tor PROTOCOLINFO reply missing COOKIEFILE".to_string());
    };
    if reported_cookie_file != expected_cookie_file {
        return Err(
            "tor control cookie file path does not match configured cookie file".to_string(),
        );
    }
    Ok(())
}

fn parse_authchallenge(lines: &[String]) -> Result<([u8; 32], [u8; 32]), String> {
    if lines.len() != 1 {
        return Err("malformed tor AUTHCHALLENGE reply".to_string());
    }
    let tokens = parse_key_value_tokens(&lines[0])?;
    let Some((keyword, _)) = tokens.first() else {
        return Err("malformed tor AUTHCHALLENGE reply".to_string());
    };
    if keyword != "AUTHCHALLENGE" {
        return Err("unexpected tor AUTHCHALLENGE reply".to_string());
    }

    let mut server_hash: Option<String> = None;
    let mut server_nonce: Option<String> = None;
    for (key, value) in tokens.iter().skip(1) {
        match key.as_str() {
            "SERVERHASH" => {
                if server_hash.is_some() {
                    return Err("duplicate SERVERHASH in tor AUTHCHALLENGE reply".to_string());
                }
                let value = value
                    .as_deref()
                    .ok_or_else(|| "tor AUTHCHALLENGE SERVERHASH has no value".to_string())?;
                let value = std::str::from_utf8(value)
                    .map_err(|_| "invalid SERVERHASH in tor AUTHCHALLENGE reply".to_string())?;
                server_hash = Some(value.to_string());
            }
            "SERVERNONCE" => {
                if server_nonce.is_some() {
                    return Err("duplicate SERVERNONCE in tor AUTHCHALLENGE reply".to_string());
                }
                let value = value
                    .as_deref()
                    .ok_or_else(|| "tor AUTHCHALLENGE SERVERNONCE has no value".to_string())?;
                let value = std::str::from_utf8(value)
                    .map_err(|_| "invalid SERVERNONCE in tor AUTHCHALLENGE reply".to_string())?;
                server_nonce = Some(value.to_string());
            }
            _ => {}
        }
    }

    let server_hash =
        server_hash.ok_or_else(|| "tor AUTHCHALLENGE reply missing SERVERHASH".to_string())?;
    let server_nonce =
        server_nonce.ok_or_else(|| "tor AUTHCHALLENGE reply missing SERVERNONCE".to_string())?;
    let server_hash = hex_decode_32(&server_hash)
        .map_err(|_| "invalid SERVERHASH in tor AUTHCHALLENGE reply".to_string())?;
    let server_nonce = hex_decode_32(&server_nonce)
        .map_err(|_| "invalid SERVERNONCE in tor AUTHCHALLENGE reply".to_string())?;
    Ok((server_hash, server_nonce))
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
    fn read_cookie_requires_exactly_32_bytes() {
        let path = unique_temp_file("cookie-size");
        fs::write(&path, [0u8; 31]).unwrap();
        assert!(read_cookie(&path).unwrap_err().contains("32 bytes"));
        fs::write(&path, [0u8; 33]).unwrap();
        assert!(read_cookie(&path).unwrap_err().contains("32 bytes"));
        fs::write(&path, [0x5a; 32]).unwrap();
        assert_eq!(read_cookie(&path).unwrap(), [0x5a; 32]);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn read_cookie_rejects_symlink() {
        let target = unique_temp_file("cookie-target");
        fs::write(&target, [0x5a; COOKIE_LEN]).unwrap();
        let link = unique_temp_file("cookie-link");
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = read_cookie(&link).unwrap_err();
        assert!(err.contains("cookie file"), "{err}");
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
    }

    #[test]
    fn read_cookie_rejects_fifo_without_blocking() {
        let path = unique_temp_file("cookie-fifo");
        fs::remove_file(&path).unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .expect("create fifo");
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_path = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_cookie(&fifo_path));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("read_cookie blocked on a FIFO");
        assert!(result.unwrap_err().contains("is not a regular file"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn rejects_protocolinfo_with_mismatched_cookie_file() {
        let cookie = [0x5a; COOKIE_LEN];
        let cookie_path = write_cookie("cookie-path-mismatch", &cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            stream
                .write_all(
                    b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"/tmp/other-cookie\"\r\n250 OK\r\n",
                )
                .unwrap();
        });

        let checker = checker_for(port, cookie_path.clone());
        let err = checker.check().unwrap_err();
        assert!(err.contains("cookie file path"), "{err}");
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    #[test]
    fn parse_key_value_tokens_handles_quotes_and_escapes() {
        let tokens = parse_key_value_tokens(
            r#"AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/tmp/a\"b\\c\td\101""#,
        )
        .unwrap();
        assert_eq!(
            tokens,
            vec![
                ("AUTH".to_string(), None),
                ("METHODS".to_string(), Some(b"COOKIE,SAFECOOKIE".to_vec())),
                ("COOKIEFILE".to_string(), Some(b"/tmp/a\"b\\c\tdA".to_vec())),
            ]
        );
    }

    #[test]
    fn octal_escapes_decode_to_raw_bytes_for_cookie_path_matching() {
        // Tor C-escapes non-ASCII path bytes as octal: \303\251 is UTF-8 "é".
        let tokens = parse_key_value_tokens(r#"COOKIEFILE="/tmp/caf\303\251""#).unwrap();
        assert_eq!(
            tokens,
            vec![("COOKIEFILE".to_string(), Some(b"/tmp/caf\xc3\xa9".to_vec()))]
        );

        let expected = PathBuf::from(OsStr::from_bytes(b"/tmp/caf\xc3\xa9"));
        let lines = vec![
            "PROTOCOLINFO 1".to_string(),
            r#"AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/tmp/caf\303\251""#.to_string(),
        ];
        assert!(verify_protocolinfo(&lines, &expected).is_ok());

        // Non-UTF-8 bytes also round-trip instead of turning into replacement
        // characters or multi-byte encodings.
        let non_utf8 = PathBuf::from(OsStr::from_bytes(b"/tmp/caf\xff"));
        let lines = vec![
            "PROTOCOLINFO 1".to_string(),
            r#"AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/tmp/caf\377""#.to_string(),
        ];
        assert!(verify_protocolinfo(&lines, &non_utf8).is_ok());
    }

    #[test]
    fn safe_cookie_hmac_matches_tor_vectors() {
        // Independent vector computed with Python's hmac/hashlib for
        // key = fixed constant and message = cookie || client_nonce || server_nonce.
        let cookie: [u8; 32] = std::array::from_fn(|i| i as u8);
        let client_nonce: [u8; 32] = std::array::from_fn(|i| 0x20 + i as u8);
        let server_nonce: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);

        let server_hash = safe_cookie_hmac(
            SAFECOOKIE_SERVER_HASH_CONSTANT,
            &cookie,
            &client_nonce,
            &server_nonce,
        );
        assert_eq!(
            hex_encode(&server_hash),
            "3c8780ab52365c0d080750447e5f64dabc00428c6c434579c2043e18c1f85389"
        );
        let client_hash = safe_cookie_hmac(
            SAFECOOKIE_CLIENT_HASH_CONSTANT,
            &cookie,
            &client_nonce,
            &server_nonce,
        );
        assert_eq!(
            hex_encode(&client_hash),
            "b47642df2d5abb84f69e6d02d41bed6b44aee33e69562528a82166fc98bc0b1e"
        );
        assert!(verify_safe_cookie_hmac(
            SAFECOOKIE_SERVER_HASH_CONSTANT,
            &cookie,
            &client_nonce,
            &server_nonce,
            &server_hash
        ));
        let mut bad_hash = server_hash;
        bad_hash[0] ^= 0x01;
        assert!(!verify_safe_cookie_hmac(
            SAFECOOKIE_SERVER_HASH_CONSTANT,
            &cookie,
            &client_nonce,
            &server_nonce,
            &bad_hash
        ));
    }

    #[test]
    fn tor_checker_authenticates_with_safecookie_from_fake_control() {
        let cookie = [0x5a; COOKIE_LEN];
        let cookie_path = write_cookie("cookie-ok", &cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_cookie_path = cookie_path.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            serve_safecookie_and_status(
                &mut stream,
                &mut reader,
                &cookie,
                &server_cookie_path,
                100,
                true,
            )
            .unwrap();
        });

        let checker = checker_for(port, cookie_path.clone());
        let status = checker.check().expect("fake tor is healthy");
        assert!(status.is_healthy());
        assert_eq!(status.bootstrap_progress, 100);
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    #[test]
    fn rejects_protocolinfo_without_safecookie() {
        let cookie = [0x5a; COOKIE_LEN];
        let cookie_path = write_cookie("cookie-no-safe", &cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_cookie_path = cookie_path.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "PROTOCOLINFO 1");
            stream
                .write_all(
                    format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
                        server_cookie_path.display()
                    )
                    .as_bytes(),
                )
                .unwrap();
        });

        let checker = checker_for(port, cookie_path.clone());
        let err = checker.check().unwrap_err();
        assert!(err.contains("SAFECOOKIE"), "{err}");
        assert!(!err.contains(&hex_encode(&cookie)), "{err}");
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    #[test]
    fn rejects_bad_server_hash_without_leaking_secrets() {
        let cookie = [0x5a; COOKIE_LEN];
        let cookie_path = write_cookie("cookie-bad-hash", &cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_cookie_path = cookie_path.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "PROTOCOLINFO 1");
            stream
                .write_all(
                    format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
                        server_cookie_path.display()
                    )
                    .as_bytes(),
                )
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let command = line.trim();
            let client_nonce_hex = command.strip_prefix("AUTHCHALLENGE SAFECOOKIE ").unwrap();
            let client_nonce = hex_decode_32(client_nonce_hex).unwrap();
            let server_nonce = [0x33; 32];
            let mut wrong_hash = safe_cookie_hmac(
                SAFECOOKIE_SERVER_HASH_CONSTANT,
                &cookie,
                &client_nonce,
                &server_nonce,
            );
            wrong_hash[0] ^= 0xff;
            stream
                .write_all(
                    format!(
                        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                        hex_encode(&wrong_hash),
                        hex_encode(&server_nonce)
                    )
                    .as_bytes(),
                )
                .unwrap();
        });

        let checker = checker_for(port, cookie_path.clone());
        let err = checker.check().unwrap_err();
        assert!(err.contains("server hash"), "{err}");
        assert!(!err.contains(&hex_encode(&cookie)), "{err}");
        assert!(!err.contains("AUTHENTICATE"), "{err}");
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    #[test]
    fn rejects_malformed_server_nonce() {
        let cookie = [0x5a; COOKIE_LEN];
        let cookie_path = write_cookie("cookie-bad-nonce", &cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_cookie_path = cookie_path.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            stream
                .write_all(
                    format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
                        server_cookie_path.display()
                    )
                    .as_bytes(),
                )
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            stream
                .write_all(
                    format!(
                        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE=abcd\r\n",
                        "00".repeat(32)
                    )
                    .as_bytes(),
                )
                .unwrap();
        });

        let checker = checker_for(port, cookie_path.clone());
        let err = checker.check().unwrap_err();
        assert!(err.contains("SERVERNONCE"), "{err}");
        assert!(!err.contains(&hex_encode(&cookie)), "{err}");
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    #[test]
    fn auth_failure_is_redacted() {
        let cookie = [0x5a; COOKIE_LEN];
        let cookie_path = write_cookie("cookie-authfail", &cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_cookie_path = cookie_path.clone();
        let (hash_tx, hash_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            stream
                .write_all(
                    format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
                        server_cookie_path.display()
                    )
                    .as_bytes(),
                )
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let client_nonce = hex_decode_32(
                line.trim()
                    .strip_prefix("AUTHCHALLENGE SAFECOOKIE ")
                    .unwrap(),
            )
            .unwrap();
            let server_nonce = [0x44; 32];
            let server_hash = safe_cookie_hmac(
                SAFECOOKIE_SERVER_HASH_CONSTANT,
                &cookie,
                &client_nonce,
                &server_nonce,
            );
            stream
                .write_all(
                    format!(
                        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                        hex_encode(&server_hash),
                        hex_encode(&server_nonce)
                    )
                    .as_bytes(),
                )
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let expected_client_hash = safe_cookie_hmac(
                SAFECOOKIE_CLIENT_HASH_CONSTANT,
                &cookie,
                &client_nonce,
                &server_nonce,
            );
            let expected_client_hash_hex = hex_encode(&expected_client_hash);
            assert_eq!(
                line.trim(),
                format!("AUTHENTICATE {expected_client_hash_hex}")
            );
            hash_tx.send(expected_client_hash_hex.clone()).unwrap();
            // Deliberately echo sensitive values in the server error text to
            // prove the client does not copy server text into errors.
            stream
                .write_all(
                    format!(
                        "515 Authentication failed: {} {}\r\n",
                        hex_encode(&cookie),
                        expected_client_hash_hex
                    )
                    .as_bytes(),
                )
                .unwrap();
        });

        let checker = checker_for(port, cookie_path.clone());
        let err = checker.check().unwrap_err();
        let client_hash_hex = hash_rx.recv().unwrap();
        assert!(err.contains("authentication failed"), "{err}");
        assert!(err.contains("status 515"), "{err}");
        assert!(!err.contains(&hex_encode(&cookie)), "{err}");
        assert!(!err.contains(&client_hash_hex), "{err}");
        server.join().unwrap();
        let _ = fs::remove_file(&cookie_path);
    }

    fn checker_for(port: u16, cookie_path: std::path::PathBuf) -> TorChecker {
        TorChecker {
            control_host: "127.0.0.1".to_string(),
            control_port: port,
            cookie_file: cookie_path,
            onion_hostname: None,
            onion_hostname_file: unique_temp_file("unused-hostname"),
            timeout: Duration::from_secs(2),
        }
    }

    fn write_cookie(prefix: &str, cookie: &[u8; COOKIE_LEN]) -> std::path::PathBuf {
        let path = unique_temp_file(prefix);
        fs::write(&path, cookie).unwrap();
        path
    }

    /// Minimal fake Tor control server implementing the SAFECOOKIE flow and
    /// the two GETINFO commands used by the supervisor.
    fn serve_safecookie_and_status(
        stream: &mut TcpStream,
        reader: &mut BufReader<TcpStream>,
        cookie: &[u8; COOKIE_LEN],
        cookie_file: &Path,
        bootstrap: u8,
        liveness_up: bool,
    ) -> Result<(), String> {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.trim() != "PROTOCOLINFO 1" {
            return Err("expected PROTOCOLINFO 1".to_string());
        }
        stream
            .write_all(
                format!(
                    "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250-VERSION Tor=\"0.4.9.15\"\r\n250 OK\r\n",
                    cookie_file.display()
                )
                .as_bytes(),
            )
            .unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap();
        let client_nonce_hex = line
            .trim()
            .strip_prefix("AUTHCHALLENGE SAFECOOKIE ")
            .ok_or_else(|| "expected AUTHCHALLENGE".to_string())?;
        let client_nonce =
            hex_decode_32(client_nonce_hex).map_err(|_| "bad client nonce".to_string())?;
        let server_nonce = [0x77; 32];
        let server_hash = safe_cookie_hmac(
            SAFECOOKIE_SERVER_HASH_CONSTANT,
            cookie,
            &client_nonce,
            &server_nonce,
        );
        stream
            .write_all(
                format!(
                    "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                    hex_encode(&server_hash),
                    hex_encode(&server_nonce)
                )
                .as_bytes(),
            )
            .unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap();
        let expected_client_hash = safe_cookie_hmac(
            SAFECOOKIE_CLIENT_HASH_CONSTANT,
            cookie,
            &client_nonce,
            &server_nonce,
        );
        if line.trim() != format!("AUTHENTICATE {}", hex_encode(&expected_client_hash)) {
            stream.write_all(b"515 Authentication failed\r\n").unwrap();
            return Err("client hash mismatch".to_string());
        }
        stream.write_all(b"250 OK\r\n").unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap();
        if line.trim() != "GETINFO status/bootstrap-phase" {
            return Err("expected GETINFO status/bootstrap-phase".to_string());
        }
        stream
            .write_all(
                format!(
                    "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={bootstrap} TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n"
                )
                .as_bytes(),
            )
            .unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap();
        if line.trim() != "GETINFO network-liveness" {
            return Err("expected GETINFO network-liveness".to_string());
        }
        let state = if liveness_up { "up" } else { "down" };
        stream
            .write_all(format!("250 network-liveness={state}\r\n").as_bytes())
            .unwrap();
        Ok(())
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
