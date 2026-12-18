//! #109/#114: the owner-scoped event bus over HTTP - one bus and ring per
//! owner, fanned out to several independent SSE connections, with replay,
//! resync, subscription caps and rate limits exercised end to end.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{load_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Longer than the 15 s SSE ping interval, so a quiet live stream never trips
/// the read timeout before its heartbeat.
const READ_TIMEOUT: Duration = Duration::from_secs(20);
/// The bus keeps the last 2048 envelopes per owner (`docs/events.md`); one
/// more evicts seq 1 so `since=0` can no longer be replayed.
const RING_EVENTS: usize = 2049;

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    /// Stops and joins the listener thread, then removes the temp dir. The
    /// asserted removal catches a leaked path or a still-running writer.
    fn stop(mut self) {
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

/// scrypt is deliberately expensive; hash each fixture password once per test
/// process instead of once per server.
fn alice_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("alice-password").unwrap())
}

fn bob_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("bob-password").unwrap())
}

fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": alice_hash(), "role": "admin"},
            {"username": "bob", "passwordHash": bob_hash(), "role": "user"}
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
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        handle: Some(handle),
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// One HTTP round trip with explicit headers, returning the whole response.
fn request_with(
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

fn status_body(response: &str) -> (u16, String) {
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
fn login(port: u16, user: &str, password: &str) -> String {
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

fn create_session(port: u16, headers: &[(&str, &str)], title: &str) -> String {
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
fn events_response(port: u16, headers: &[(&str, &str)]) -> String {
    request_with(port, "GET", "/api/events", headers, None)
}

/// Reads only the response head of an authenticated `GET /api/events`, then
/// drops the connection (a `200` starts an SSE stream we do not consume).
fn probe(port: u16, headers: &[(&str, &str)]) -> String {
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

fn retry_after(response: &str) -> u64 {
    response
        .lines()
        .find_map(|line| line.strip_prefix("retry-after: "))
        .expect("retry-after header")
        .trim()
        .parse()
        .expect("retry-after seconds")
}

/// One open SSE connection; each connection is its own consumer.
struct Sse {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl Sse {
    fn open(port: u16, headers: &[(&str, &str)], since: Option<u64>) -> Sse {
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
        let head = sse.read_frame("\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        sse
    }

    /// Reads raw bytes until `marker` is complete. The buffer stays bytes:
    /// decoding per TCP chunk would corrupt a multibyte sequence split across
    /// reads.
    fn read_frame(&mut self, marker: &str) -> String {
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
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => panic!(
                    "stream closed while waiting for {:?}; pending: {:?}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&self.pending)
                ),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error) => panic!(
                    "read failed while waiting for {:?}: {error}; pending: {:?}",
                    String::from_utf8_lossy(marker),
                    String::from_utf8_lossy(&self.pending)
                ),
            }
        }
    }

    /// Next event frame as JSON (skips `: ping` comment frames).
    fn next_event(&mut self) -> Value {
        loop {
            let frame = self.read_frame("\n\n");
            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    return serde_json::from_str(data).unwrap();
                }
            }
        }
    }

    /// Asserts that no `data:` frame arrives within a short window; heartbeat
    /// comments are tolerated. Used to prove a foreign owner's event is not
    /// delivered.
    fn assert_no_event(&mut self, context: &str) {
        let deadline = Instant::now() + Duration::from_millis(400);
        loop {
            assert!(
                !self.pending.windows(5).any(|window| window == b"data:"),
                "{context}: unexpected frame: {:?}",
                String::from_utf8_lossy(&self.pending)
            );
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            self.stream.set_read_timeout(Some(remaining)).unwrap();
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(error) => panic!("{context}: read failed: {error}"),
            }
        }
        self.stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
    }
}

#[test]
fn two_connections_of_one_owner_receive_every_event_independently() {
    let server = start("two-connections");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    let mut first = Sse::open(server.port, &auth, None);
    let mut second = Sse::open(server.port, &auth, None);
    let first_id = create_session(server.port, &auth, "one");
    // Both open connections of the same user see the same event, and its
    // payload is exactly the ids/status contract - never the session title.
    for sse in [&mut first, &mut second] {
        let event = sse.next_event();
        assert_eq!(event["type"], "session.created", "{event}");
        assert_eq!(
            event["data"],
            json!({"sessionId": first_id, "agent": "general"}),
            "{event}"
        );
    }
    // Closing one connection never affects the other.
    drop(first);
    let second_id = create_session(server.port, &auth, "two");
    let event = second.next_event();
    assert_eq!(event["type"], "session.created", "{event}");
    assert_eq!(
        event["data"],
        json!({"sessionId": second_id, "agent": "general"}),
        "{event}"
    );
    drop(second);
    server.stop();
}

#[test]
fn event_streams_are_owner_scoped_and_need_authentication() {
    let server = start("owner-scope");
    let alice_cookie = login(server.port, "alice", "alice-password");
    let bob_cookie = login(server.port, "bob", "bob-password");
    let alice_auth = [("Cookie", alice_cookie.as_str())];
    let bob_auth = [("Cookie", bob_cookie.as_str())];
    let mut alice_stream = Sse::open(server.port, &alice_auth, None);
    let mut bob_stream = Sse::open(server.port, &bob_auth, None);
    let alice_id = create_session(server.port, &alice_auth, "alice-only");
    let event = alice_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": alice_id, "agent": "general"}),
        "{event}"
    );
    let bob_id = create_session(server.port, &bob_auth, "bob-only");
    let event = bob_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_id, "agent": "general"}),
        "{event}"
    );
    // The other direction: bob's event never reaches alice's stream.
    alice_stream.assert_no_event("bob's event must not reach alice");
    // ... and alice's stream is still healthy afterwards.
    let third_id = create_session(server.port, &alice_auth, "alice-again");
    let event = alice_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": third_id, "agent": "general"}),
        "{event}"
    );
    // No credentials, a wrong password and a malformed Basic header all get
    // the full 401 status line, never an SSE frame.
    let wrong = basic("alice", "wrong-password");
    for response in [
        events_response(server.port, &[]),
        events_response(server.port, &[("Authorization", wrong.as_str())]),
        events_response(server.port, &[("Authorization", "Basic not-base64!")]),
    ] {
        assert!(
            response.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "{response}"
        );
        assert!(response.contains("www-authenticate: Basic"), "{response}");
        assert!(!response.contains("data:"), "{response}");
    }
    drop(alice_stream);
    drop(bob_stream);
    server.stop();
}

#[test]
fn since_and_last_event_id_replay_missed_events_from_the_owner_ring() {
    let server = start("replay");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    let mut live = Sse::open(server.port, &auth, None);
    let first_id = create_session(server.port, &auth, "first");
    let first = live.next_event();
    assert_eq!(
        first["data"],
        json!({"sessionId": first_id, "agent": "general"}),
        "{first}"
    );
    let seq = first["seq"].as_u64().expect("seq");
    let second_id = create_session(server.port, &auth, "second");
    // Collect every live frame for the second create instead of assuming
    // exactly one event per request.
    let mut live_seqs = Vec::new();
    loop {
        let event = live.next_event();
        live_seqs.push(event["seq"].as_u64().expect("seq"));
        if event["data"] == json!({"sessionId": second_id, "agent": "general"}) {
            break;
        }
    }
    assert!(!live_seqs.is_empty());
    // A late connection with `since` replays everything after that seq...
    let mut late = Sse::open(server.port, &auth, Some(seq));
    for expected in &live_seqs {
        let replayed = late.next_event();
        assert_eq!(replayed["seq"].as_u64(), Some(*expected), "{replayed}");
    }
    // ... and the `Last-Event-ID` header is the same cursor.
    let seq_text = seq.to_string();
    let mut by_header = Sse::open(
        server.port,
        &[
            ("Cookie", cookie.as_str()),
            ("Last-Event-ID", seq_text.as_str()),
        ],
        None,
    );
    let replayed = by_header.next_event();
    assert_eq!(replayed["seq"].as_u64(), Some(live_seqs[0]), "{replayed}");
    drop(live);
    drop(late);
    drop(by_header);
    server.stop();
}

#[test]
fn replay_uses_the_requesting_owners_ring_only() {
    let server = start("cross-owner-replay");
    let alice_cookie = login(server.port, "alice", "alice-password");
    let bob_cookie = login(server.port, "bob", "bob-password");
    let alice_auth = [("Cookie", alice_cookie.as_str())];
    let bob_auth = [("Cookie", bob_cookie.as_str())];
    let alice_first = create_session(server.port, &alice_auth, "alice-1");
    let alice_second = create_session(server.port, &alice_auth, "alice-2");
    let bob_first = create_session(server.port, &bob_auth, "bob-1");
    let bob_second = create_session(server.port, &bob_auth, "bob-2");
    let bob_third = create_session(server.port, &bob_auth, "bob-3");
    // Bob reconnects with alice's latest seq (2): per-owner sequences mean he
    // only replays his own ring - his seq 3, never alice's events.
    let mut bob_stream = Sse::open(server.port, &bob_auth, Some(2));
    let event = bob_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_third, "agent": "general"}),
        "{event}"
    );
    for alice_id in [&alice_first, &alice_second] {
        assert!(!event.to_string().contains(alice_id), "{event}");
    }
    // Alice's ring maps the same seqs to her own events, not bob's.
    let mut alice_stream = Sse::open(server.port, &alice_auth, Some(1));
    let event = alice_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": alice_second, "agent": "general"}),
        "{event}"
    );
    for bob_id in [&bob_first, &bob_second, &bob_third] {
        assert!(!event.to_string().contains(bob_id), "{event}");
    }
    drop(bob_stream);
    drop(alice_stream);
    server.stop();
}

#[test]
fn ring_gap_over_http_requests_a_resync() {
    let server = start("ring-gap");
    let cookie = login(server.port, "alice", "alice-password");
    // Several creators fill the ring faster than one round trip at a time;
    // the bus assigns sequence numbers under one lock, so order is irrelevant.
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let cookie = cookie.clone();
            std::thread::spawn(move || {
                let auth = [("Cookie", cookie.as_str())];
                for _ in 0..RING_EVENTS.div_ceil(8) {
                    create_session(server.port, &auth, "gap");
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let auth = [("Cookie", cookie.as_str())];
    let mut late = Sse::open(server.port, &auth, Some(0));
    let event = late.next_event();
    assert_eq!(event["type"], "resync_required", "{event}");
    assert_eq!(event["data"], json!({}), "{event}");
    drop(late);
    server.stop();
}

#[test]
fn ninth_concurrent_connection_is_rejected_with_retry_after() {
    let server = start("sub-cap");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(Sse::open(server.port, &auth, None));
    }
    let response = events_response(server.port, &auth);
    assert!(
        response.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
        "{response}"
    );
    // The subscription cap always asks for a full minute.
    assert_eq!(retry_after(&response), 60, "{response}");
    drop(held);
    server.stop();
}

#[test]
fn event_connections_are_rate_limited_per_minute() {
    let server = start("rate-limit");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    // Hold the 8 subscriptions so later probes are answered by the cap, but
    // every probe still consumes a token of the 30/min limiter (checked
    // first). The limiter hints the remaining fraction of its window, while
    // the subscription cap always says exactly 60 s.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(Sse::open(server.port, &auth, None));
    }
    let mut per_minute = None;
    for _ in 0..40 {
        let head = probe(server.port, &auth);
        if !head.starts_with("HTTP/1.1 429") {
            continue;
        }
        let retry = retry_after(&head);
        if retry < 60 {
            per_minute = Some(retry);
            break;
        }
    }
    assert!(
        per_minute.is_some(),
        "the 30/min event limiter never rejected a connection"
    );
    drop(held);
    server.stop();
}
