//! Shared HTTP fixture for the event-stream integration tests: one real
//! `hans serve` listener on a temp dir, Basic/cookie authentication helpers
//! and a minimal SSE client.
//!
//! Included with `#[path = "support/http_fixture.rs"] mod http_fixture;` -
//! `tests/support/` is not a test binary of its own.

use base64::Engine;
use hans::config::{load_config, Config};
use hans::events_http::PING_INTERVAL;
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Longer than the SSE ping interval, so a quiet live stream never trips the
/// read timeout before its heartbeat.
pub const READ_TIMEOUT: Duration = Duration::from_secs(PING_INTERVAL.as_secs() + 5);

/// Upper bound for one event frame: shorter than the ping interval, so a
/// stream that only delivers heartbeats fails instead of hanging forever.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(PING_INTERVAL.as_secs() - 5);

pub struct TestServer {
    pub port: u16,
    /// The same bus the listener serves: tests fill a ring directly when the
    /// HTTP routes that publish are deliberately rate-limited.
    pub events: Arc<hans::events::EventBus>,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    /// Stops and joins the listener thread, then removes the temp dir. The
    /// asserted removal catches a leaked path, but it proves nothing about
    /// in-flight work: `serve_listener` spawns one thread per connection (and
    /// a reaper), and only the listener itself is joined here.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("server listener thread");
        }
        std::fs::remove_dir_all(&self.dir).expect("remove test dir");
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-events-http-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

/// Writes a file that is private from its first byte (no chmod afterwards).
fn write_private(path: &std::path::Path, contents: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    file.write_all(contents).unwrap();
}

/// Fixed low-cost scrypt hashes (cost 16 instead of the production 16384):
/// `verify_password` reads the cost from the encoded string, so tests skip
/// the deliberately expensive hashing at startup without changing what the
/// production verifier does.
///
/// Plaintexts are `alice-password` and `bob-password` (as passed to
/// [`login`]), salted with `hans-events-alice` / `hans-events-bob`, with
/// r=8, p=1 and a 32-byte key. Regenerate with Python's hashlib, then paste as
/// `scrypt$16$<salt>$<digest>`:
///
/// ```text
/// base64.urlsafe_b64encode(
///     hashlib.scrypt(b"alice-password", salt=b"hans-events-alice",
///                    n=16, r=8, p=1, dklen=32)
/// ).rstrip(b"=").decode()
/// ```
const ALICE_HASH: &str = "scrypt$16$hans-events-alice$Hl251NZzYViXFJcTKfdiLUndGBv_-jA7OZ1Abj8eQ6c";
const BOB_HASH: &str = "scrypt$16$hans-events-bob$8IZxOt7UaKsVQn-nFkSi4sX-T12SiEnphPltP3AJMug";

pub fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": ALICE_HASH, "role": "admin"},
            {"username": "bob", "passwordHash": BOB_HASH, "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 32000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 5},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000}
    });
    let config_file = dir.join("hans.json");
    write_private(
        &config_file,
        serde_json::to_string_pretty(&value).unwrap().as_bytes(),
    );
    let config: Config = load_config(&config_file).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let events = app.events.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        events,
        shutdown,
        dir,
        handle: Some(handle),
    }
}

pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// One HTTP round trip with explicit headers, returning the whole response.
pub fn request_with(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let body = body.unwrap_or("");
    let extra: String = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

pub fn status_body(response: &str) -> (u16, String) {
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or(("", response));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

/// Authenticate once with Basic (one scrypt verification) and return the
/// signed session cookie: re-verifying the password on every request would
/// dominate long loops in a debug build.
pub fn login(port: u16, user: &str, password: &str) -> String {
    let response = request_with(
        port,
        "GET",
        "/api/models",
        &[("Authorization", &basic(user, password))],
        None,
    );
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    let token = response
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: hans_session="))
        .and_then(|rest| rest.split(';').next())
        .expect("session cookie");
    format!("hans_session={token}")
}

pub fn create_session(port: u16, headers: &[(&str, &str)], title: &str) -> String {
    let response = request_with(
        port,
        "POST",
        "/api/sessions",
        headers,
        Some(&json!({"title": title}).to_string()),
    );
    let (status, body) = status_body(&response);
    assert_eq!(status, 201, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A complete `GET /api/events` round trip for responses that close the
/// connection (`401`/`429`); a `200` would be an endless SSE stream.
pub fn events_response(port: u16, headers: &[(&str, &str)]) -> String {
    request_with(port, "GET", "/api/events", headers, None)
}

/// Reads only the response head of an authenticated `GET /api/events`, then
/// drops the connection (a `200` starts an SSE stream we do not consume).
pub fn probe(port: u16, headers: &[(&str, &str)]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let extra: String = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    let req = format!("GET /api/events HTTP/1.1\r\nHost: localhost\r\n{extra}\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "connection closed before the response head");
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

pub fn retry_after(response: &str) -> u64 {
    response
        .lines()
        .find_map(|line| line.strip_prefix("retry-after: "))
        .expect("retry-after header")
        .trim()
        .parse()
        .expect("retry-after seconds")
}

/// One open SSE connection; each connection is its own consumer.
pub struct Sse {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl Sse {
    pub fn open(port: u16, headers: &[(&str, &str)], since: Option<u64>) -> Sse {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        let path = match since {
            Some(seq) => format!("/api/events?since={seq}"),
            None => "/api/events".to_string(),
        };
        let extra: String = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n{extra}\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut sse = Sse {
            stream,
            pending: Vec::new(),
        };
        let head = sse.read_frame("\r\n\r\n", Instant::now() + READ_TIMEOUT);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        sse
    }

    /// Reads raw bytes until `marker` is complete, failing when `deadline`
    /// passes. The deadline bounds the whole frame, not one read: a trickling
    /// stream cannot extend it. The buffer stays bytes: decoding per TCP chunk
    /// would corrupt a multibyte sequence split across reads.
    fn read_frame(&mut self, marker: &str, deadline: Instant) -> String {
        let marker = marker.as_bytes();
        loop {
            if let Some(at) = self
                .pending
                .windows(marker.len())
                .position(|window| window == marker)
            {
                let end = at + marker.len();
                let frame = String::from_utf8_lossy(&self.pending[..end]).into_owned();
                self.pending.drain(..end);
                return frame;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "no frame within the deadline while waiting for {:?}; pending: {:?}",
                String::from_utf8_lossy(marker),
                String::from_utf8_lossy(&self.pending)
            );
            self.stream.set_read_timeout(Some(remaining)).unwrap();
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => panic!(
                    "stream closed while waiting for {:?}; pending: {:?}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&self.pending)
                ),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    panic!(
                        "no frame within the deadline while waiting for {:?}; pending: {:?}",
                        String::from_utf8_lossy(marker),
                        String::from_utf8_lossy(&self.pending)
                    )
                }
                Err(error) => panic!(
                    "read failed while waiting for {:?}: {error}; pending: {:?}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&self.pending)
                ),
            }
        }
    }

    /// Next event frame as JSON (skips `: ping` comment frames), failing after
    /// [`FRAME_TIMEOUT`]: a lost event must not hang on heartbeats.
    pub fn next_event(&mut self) -> Value {
        let deadline = Instant::now() + FRAME_TIMEOUT;
        loop {
            let frame = self.read_frame("\n\n", deadline);
            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    self.stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
                    return serde_json::from_str(data).unwrap();
                }
            }
        }
    }

    /// Reads until the socket stays quiet for `window`, appending whatever
    /// arrives to the buffer, then restores [`READ_TIMEOUT`]. Returns the
    /// buffer index where the window started: callers assert only on bytes
    /// that arrived during it, never on older, already-consumed frames.
    fn read_for(&mut self, window: Duration) -> usize {
        let start = self.pending.len();
        let deadline = Instant::now() + window;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            self.stream.set_read_timeout(Some(remaining)).unwrap();
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => panic!("stream closed while draining for {window:?}"),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(error) => panic!("read failed: {error}"),
            }
        }
        self.stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        start
    }

    /// Asserts that no `data:` frame arrives within a short window; heartbeat
    /// comments are tolerated. Used to prove a foreign owner's event is not
    /// delivered.
    ///
    /// Timing assumption: this proves absence only for what the server would
    /// have sent within the 400 ms window. Every publish it guards against is
    /// synchronous (the HTTP request returns after the bus insert) and runs on
    /// loopback, so a delivered frame arrives far sooner. A ping comment can
    /// arrive inside the window and is harmless - only `data:` frames count.
    pub fn assert_no_event(&mut self, context: &str) {
        let start = self.read_for(Duration::from_millis(400));
        let pending = &self.pending[start..];
        assert!(
            !pending.windows(5).any(|window| window == b"data:"),
            "{context}: unexpected frame: {:?}",
            String::from_utf8_lossy(pending)
        );
    }

    /// Drains for the same short window and fails only on frames naming a
    /// `foreign` id; same-owner frames stay tolerated because one request may
    /// publish several events.
    ///
    /// Timing assumption: this proves absence only for what the server would
    /// have sent within the 400 ms window. Every publish it guards against is
    /// synchronous (the HTTP request returns after the bus insert) and runs on
    /// loopback, so a delivered frame arrives far sooner. A ping comment can
    /// arrive inside the window and carries no id, so it is harmless.
    pub fn assert_no_foreign_event(&mut self, foreign: &[&str], context: &str) {
        let start = self.read_for(Duration::from_millis(400));
        let pending = String::from_utf8_lossy(&self.pending[start..]);
        for id in foreign {
            assert!(
                !pending.contains(id),
                "{context}: foreign id {id} in {pending:?}"
            );
        }
    }
}
