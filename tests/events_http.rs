//! #109: one owner-scoped event stream per user, fanned out to several
//! concurrent SSE connections with independent lifecycles.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{load_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-events-http-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ))
}

fn start(name: &str) -> TestServer {
    let dir = temp_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1", "port": 8787,
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 32000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 5},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000}
    });
    let config_file = dir.join("hans.json");
    std::fs::write(&config_file, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config: Config = load_config(&config_file).unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn alice() -> String {
    basic("alice", "alice-password")
}

fn bob() -> String {
    basic("bob", "bob-password")
}

fn request(port: u16, method: &str, path: &str, auth: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

/// One open SSE connection; each connection is its own consumer.
struct Sse {
    stream: TcpStream,
    pending: String,
}

impl Sse {
    fn open(port: u16, auth: Option<&str>, since: Option<u64>) -> Sse {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let path = match since {
            Some(seq) => format!("/api/events?since={seq}"),
            None => "/api/events".to_string(),
        };
        let auth_line = auth
            .map(|auth| format!("Authorization: {auth}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n{auth_line}\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut sse = Sse {
            stream,
            pending: String::new(),
        };
        let head = sse.read_frame("\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        sse
    }

    fn rejected_head(port: u16) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    fn read_frame(&mut self, marker: &str) -> String {
        loop {
            if let Some(at) = self.pending.find(marker) {
                let out = self.pending[..at + marker.len()].to_string();
                self.pending.drain(..at + marker.len());
                return out;
            }
            let mut buf = [0u8; 4096];
            let n = self.stream.read(&mut buf).expect("read timed out");
            assert!(n > 0, "stream closed: {:?}", self.pending);
            self.pending.push_str(&String::from_utf8_lossy(&buf[..n]));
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
}

#[test]
fn two_connections_of_one_owner_receive_every_event_independently() {
    let server = start("two-connections");
    let mut first = Sse::open(server.port, Some(&alice()), None);
    let mut second = Sse::open(server.port, Some(&alice()), None);
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "one"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    // Both open connections of the same user see the same event.
    for sse in [&mut first, &mut second] {
        let event = sse.next_event();
        assert_eq!(event["type"], "session.created", "{event}");
        assert!(event["data"].to_string().contains(&id), "{event}");
    }
    // Closing one connection never affects the other.
    drop(first);
    let (status, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "two"}).to_string()),
    );
    assert_eq!(status, 201);
    let event = second.next_event();
    assert_eq!(event["type"], "session.created", "{event}");
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn event_streams_are_owner_scoped_and_need_authentication() {
    let server = start("owner-scope");
    let mut alice_stream = Sse::open(server.port, Some(&alice()), None);
    let mut bob_stream = Sse::open(server.port, Some(&bob()), None);
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "alice-only"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let alice_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let event = alice_stream.next_event();
    assert_eq!(event["type"], "session.created", "{event}");
    // Bob's stream must not have received alice's event: his first event is
    // his own session, created afterwards.
    let (status, body) = request(
        server.port,
        "POST",
        "/api/sessions",
        &bob(),
        Some(&json!({"title": "bob-only"}).to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let bob_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let event = bob_stream.next_event();
    assert_eq!(event["type"], "session.created", "{event}");
    assert!(event["data"].to_string().contains(&bob_id), "{event}");
    assert!(!event["data"].to_string().contains(&alice_id), "{event}");
    // No credentials, no stream.
    let head = Sse::rejected_head(server.port);
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn since_replays_missed_events_from_the_owner_ring() {
    let server = start("replay");
    let mut live = Sse::open(server.port, Some(&alice()), None);
    let (status, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "first"}).to_string()),
    );
    assert_eq!(status, 201);
    let first = live.next_event();
    let seq = first["seq"].as_u64().expect("seq");
    let (status, _) = request(
        server.port,
        "POST",
        "/api/sessions",
        &alice(),
        Some(&json!({"title": "second"}).to_string()),
    );
    assert_eq!(status, 201);
    let second = live.next_event();
    let second_seq = second["seq"].as_u64().expect("seq");
    assert_eq!(second_seq, seq + 1);
    // A late connection with `since` replays everything after that seq.
    let mut late = Sse::open(server.port, Some(&alice()), Some(seq));
    let replayed = late.next_event();
    assert_eq!(replayed["type"], "session.created", "{replayed}");
    assert_eq!(replayed["seq"].as_u64(), Some(second_seq));
    let _ = std::fs::remove_dir_all(&server.dir);
}
