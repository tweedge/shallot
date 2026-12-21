//! Tiny HTTP/1.1 client used for local health probes.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Maximum response header size we are willing to read.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Perform a minimal HTTP GET and return the numeric status code.
///
/// Resolution uses the standard library resolver (no timeout), so hosts should
/// normally be literal loopback addresses. The timeout bounds connection
/// attempts, socket reads, and socket writes.
pub fn get_status(host: &str, port: u16, path: &str, timeout: Duration) -> io::Result<u16> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("could not resolve {host}:{port}"),
        ));
    }
    let deadline = Instant::now() + timeout;
    let mut last_err = None;
    let mut stream = None;
    for addr in addrs.into_iter().take(4) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("could not resolve {host}:{port}"),
            )
        })
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: shallot-healthcheck\r\n\r\n",
        host_header(host, port)
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    let headers = read_headers(&mut stream)?;
    parse_status_line(&headers)
}

/// Format the Host header, bracketing IPv6 literals.
fn host_header(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Read up to the end of the HTTP response headers, or until EOF.
fn read_headers(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

    loop {
        if find_header_end(&buf).is_some() {
            break;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceed limit",
            ));
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
    }

    let end = find_header_end(&buf).unwrap_or(buf.len());
    String::from_utf8(buf[..end].to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP response"))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Parse the numeric status code out of an HTTP status line.
pub fn parse_status_line(headers: &str) -> io::Result<u16> {
    let line = headers
        .lines()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP response"))?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HTTP status line: {line:?}"),
        ));
    }
    let code = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HTTP status code: {code:?}"),
        ));
    }
    code.parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))
}

/// True when the status code is exactly 200 OK.
pub fn is_ok_status(status: u16) -> bool {
    status == 200
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn host_header_brackets_ipv6_literals() {
        assert_eq!(host_header("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(host_header("::1", 8080), "[::1]:8080");
        assert_eq!(host_header("[::1]", 8080), "[::1]:8080");
    }

    #[test]
    fn parses_ok_status_line() {
        assert_eq!(
            parse_status_line("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n").unwrap(),
            200
        );
        assert_eq!(
            parse_status_line("HTTP/1.0 503 Service Unavailable").unwrap(),
            503
        );
    }

    #[test]
    fn rejects_malformed_status_lines() {
        assert!(parse_status_line("").is_err());
        assert!(parse_status_line("garbage").is_err());
        assert!(parse_status_line("HTTP/1.1").is_err());
        assert!(parse_status_line("HTTP/1.1 20 OK").is_err());
        assert!(parse_status_line("HTTP/1.1 abc OK").is_err());
    }

    #[test]
    fn get_status_reads_status_from_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 512];
            let _ = std::io::Read::read(&mut stream, &mut request);
            std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            )
            .unwrap();
        });

        let status = get_status("127.0.0.1", addr.port(), "/", Duration::from_secs(2)).unwrap();
        assert!(is_ok_status(status));
        server.join().unwrap();
    }

    #[test]
    fn get_status_reports_non_200() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 503 Service Unavailable\r\n\r\nunhealthy",
            )
            .unwrap();
        });

        let status =
            get_status("127.0.0.1", addr.port(), "/health", Duration::from_secs(2)).unwrap();
        assert_eq!(status, 503);
        assert!(!is_ok_status(status));
        server.join().unwrap();
    }
}
