//! Wave 0 routes: `GET /api/models` catalogue and `GET /api/events` SSE.

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static SERVER_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TestServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    events: Arc<hans::events::EventBus>,
    dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn config(dir: &Path) -> Config {
    let password = hash_password("alice-password").unwrap();
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": password, "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        "provider": {"type": "fake", "model": "wave0-model"}
    });
    validate_config(&value, "test").unwrap()
}

fn start() -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-wave0-http-{}-{}-{}",
        std::process::id(),
        hans::db::now_ms(),
        SERVER_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let app = App::create(config(&dir), &mut |_| {}).unwrap();
    let events = app.events.clone();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    std::thread::spawn(move || serve_listener(app, listener, flag));
    TestServer {
        port,
        shutdown,
        events,
        dir,
    }
}

fn basic() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:alice-password")
    )
}

fn request(port: u16, method: &str, path: &str, auth: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n"
    );
    if let Some(auth) = auth {
        text.push_str(&format!("Authorization: {auth}\r\n"));
    }
    text.push_str("\r\n");
    stream.write_all(text.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn models_route_requires_auth_and_returns_catalogue() {
    let server = start();
    let (status, _) = request(server.port, "GET", "/api/models", None);
    assert_eq!(status, 401);
    let (status, body) = request(server.port, "GET", "/api/models", Some(&basic()));
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["default"], "wave0-model");
    assert_eq!(parsed["data"][0]["id"], "wave0-model");
    assert_eq!(parsed["data"][0]["providerName"], "fake");
    assert!(!body.contains("apiKey"));
    let (status, _) = request(server.port, "POST", "/api/models", Some(&basic()));
    assert_eq!(status, 405);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn events_route_requires_auth_and_streams_published_event() {
    let server = start();
    let (status, _) = request(server.port, "GET", "/api/events", None);
    assert_eq!(status, 401);

    server.events.publish(
        "alice",
        "session.created",
        json!({"sessionId": "ses_wave0"}),
    );
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let text = format!(
        "GET /api/events?since=0 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAuthorization: {}\r\n\r\n",
        basic()
    );
    stream.write_all(text.as_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut received = String::new();
    let mut buffer = [0u8; 4096];
    while Instant::now() < deadline && !received.contains("session.created") {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => received.push_str(&String::from_utf8_lossy(&buffer[..count])),
            Err(_) => continue,
        }
    }
    assert!(received.contains(": hans events"), "{received}");
    assert!(received.contains("id: 1"), "{received}");
    assert!(
        received.contains("\"sessionId\":\"ses_wave0\"")
            || received.contains("\"sessionId\": \"ses_wave0\""),
        "{received}"
    );
    drop(stream);
    let _ = std::fs::remove_dir_all(&server.dir);
}
