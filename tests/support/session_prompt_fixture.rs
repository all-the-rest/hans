//! Shared server fixture for the #108 session-prompt integration tests.
//!
//! Included with `#[path = "support/session_prompt_fixture.rs"] mod fixture;`
//! from `tests/session_prompt.rs` and `tests/session_prompt_limits.rs`, so the
//! validation/limit tests can live in their own binary without duplicating the
//! scaffolding.
#![allow(dead_code)]

use base64::Engine;
use hans::auth::hash_password;
use hans::config::validate_config;
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct TestServer {
    pub port: u16,
    shutdown: Arc<AtomicBool>,
    pub dir: PathBuf,
    pub app: App,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-session-prompt-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_value(dir: &Path) -> Value {
    json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"},
            {"username": "bob", "passwordHash": hash_password("bob-password").unwrap(), "role": "user"}
        ],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 29000},
        "provider": {"type": "fake", "script": []},
        "agent": {"maxSteps": 2, "historyMessages": 10, "maxSubagentDepth": 2},
        "limits": {"messagesPerMinute": 1000, "loginPerMinute": 1000, "toolCallsPerMinute": 1000},
        "sharing": {"enabled": true, "allowPublic": false, "allowedUsers": ["bob"]}
    })
}

pub fn start(name: &str) -> TestServer {
    start_with(name, |_| {})
}

pub fn start_with(name: &str, edit: impl FnOnce(&mut Value)) -> TestServer {
    let dir = temp_dir(name);
    let mut value = config_value(&dir);
    edit(&mut value);
    let config = validate_config(&value, "session-prompt-test").unwrap();
    let app = App::create(config, &mut |_| {}).unwrap();
    let (listener, port) = bind("127.0.0.1", 0).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let served = app.clone();
    std::thread::spawn(move || serve_listener(served, listener, flag));
    TestServer {
        port,
        shutdown,
        dir,
        app,
    }
}

pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

pub fn exchange(
    port: u16,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> (u16, String, Value) {
    let payload = body.unwrap_or("");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(raw.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (
        status,
        head.to_string(),
        serde_json::from_str(payload).unwrap_or(Value::Null),
    )
}

pub fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> (u16, Value) {
    let (status, _, body) = exchange(port, method, path, auth, body);
    (status, body)
}

pub fn create(server: &TestServer, auth: &str, body: Value) -> (u16, Value) {
    request(
        server.port,
        "POST",
        "/api/sessions",
        auth,
        Some(&body.to_string()),
    )
}

pub fn patch(server: &TestServer, auth: &str, id: &str, body: Value) -> (u16, Value) {
    request(
        server.port,
        "PATCH",
        &format!("/api/sessions/{id}"),
        auth,
        Some(&body.to_string()),
    )
}

/// The exact `retry-after` seconds of a response head, so an assertion can
/// never be satisfied by a longer value sharing the prefix (`2` vs `20`).
pub fn retry_after(head: &str) -> Option<u64> {
    head.lines()
        .find_map(|line| line.strip_prefix("retry-after: "))
        .map(|value| value.trim().parse().expect("retry-after seconds"))
}
