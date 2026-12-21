//! Loopback-safe HTTP health server for orchestration probes.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// How long a health client may take to send a request or read a response.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound on concurrent health connections to avoid resource exhaustion.
const MAX_CONCURRENT_CONNECTIONS: usize = 32;

/// Shared health flag updated by the supervisor and read by the HTTP server.
#[derive(Clone, Debug)]
pub struct HealthState {
    healthy: Arc<AtomicBool>,
}

impl Default for HealthState {
    fn default() -> Self {
        Self::new(false)
    }
}

impl HealthState {
    pub fn new(healthy: bool) -> Self {
        Self {
            healthy: Arc::new(AtomicBool::new(healthy)),
        }
    }

    pub fn set(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::SeqCst);
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::SeqCst)
    }
}

/// Bound health server ready to accept connections.
pub struct HealthServer {
    listener: TcpListener,
    state: HealthState,
    active: Arc<AtomicUsize>,
}

impl HealthServer {
    /// Bind the health listener. Binding happens eagerly so bind failures are
    /// reported before child processes start.
    pub fn bind(host: &str, port: u16, state: HealthState) -> io::Result<Self> {
        let listener = TcpListener::bind((host, port))?;
        Ok(Self {
            listener,
            state,
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    /// Serve health requests forever on a background thread.
    pub fn spawn(self) -> thread::JoinHandle<()> {
        thread::spawn(move || self.serve_forever())
    }

    fn serve_forever(self) {
        for incoming in self.listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let active = Arc::clone(&self.active);
                    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
                        active.fetch_sub(1, Ordering::SeqCst);
                        drop(stream);
                        continue;
                    }
                    let state = self.state.clone();
                    let guard = ActiveGuard(active);
                    let _ = thread::Builder::new()
                        .name("shallot-health".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            let _ = handle_connection(stream, &state);
                        });
                }
                Err(err) => {
                    eprintln!("shallot: health server accept error: {err}");
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}

/// Decrements the active connection counter when a health worker exits,
/// including if the worker could not be spawned.
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn handle_connection(mut stream: TcpStream, state: &HealthState) -> io::Result<()> {
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;

    let path = match read_request_path(&mut stream)? {
        Some(path) => path,
        None => return Ok(()),
    };

    let (code, reason_text, body) = match path.as_str() {
        "/health" | "/livez" => {
            if state.is_healthy() {
                ("200", "OK", "ok")
            } else {
                ("503", "Service Unavailable", "unhealthy")
            }
        }
        _ => ("404", "Not Found", "not found"),
    };

    let response = format!(
        "HTTP/1.1 {code} {reason_text}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

/// Read the request line and return its path. Returns `None` if the request is
/// missing or malformed.
fn read_request_path(stream: &mut TcpStream) -> io::Result<Option<String>> {
    let deadline = std::time::Instant::now() + CLIENT_TIMEOUT;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 8 * 1024 {
            return Ok(None);
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        stream.set_read_timeout(Some(remaining))?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
    }
    let text = match String::from_utf8(buf) {
        Ok(text) => text,
        Err(_) => return Ok(None),
    };
    let line = match text.lines().next() {
        Some(line) => line,
        None => return Ok(None),
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" {
        return Ok(None);
    }
    let path = target.split('?').next().unwrap_or(target);
    Ok(Some(path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(port: u16, path: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn health_endpoints_reflect_state() {
        let state = HealthState::new(false);
        let server = HealthServer::bind("127.0.0.1", 0, state.clone()).unwrap();
        let port = server.local_addr().unwrap().port();
        let _handle = server.spawn();

        let response = request(port, "/health");
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(response.ends_with("unhealthy"));

        state.set(true);
        let response = request(port, "/health");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("ok"));

        let response = request(port, "/livez");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");

        let response = request(port, "/nope");
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }
}
