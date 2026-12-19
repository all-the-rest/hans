//! Shared helpers for the user-provisioning integration tests (#131).
#![allow(dead_code)]

use base64::Engine;
use hans::auth::hash_password;
use hans::config::{validate_config, Config};
use hans::http::{bind, serve_listener, App};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub struct TestServer {
    pub port: u16,
    shutdown: Arc<AtomicBool>,
    pub dir: PathBuf,
    /// Shared handle of the served app (every field is an `Arc`), for tests
    /// that inspect in-memory owner state.
    pub app: App,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

pub fn header_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let body = body.unwrap_or("");
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes()).unwrap();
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
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    (status, body.to_string(), headers)
}

pub fn request(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String, Vec<(String, String)>) {
    let headers: Vec<(String, String)> = auth
        .map(|auth| vec![("Authorization".to_string(), auth.to_string())])
        .unwrap_or_default();
    header_request(port, method, path, &headers, body)
}

pub fn sso(port: u16, name: &str) -> u16 {
    let headers = [("X-Forwarded-User".to_string(), name.to_string())];
    header_request(port, "GET", "/api/me", &headers, None).0
}

pub fn json_body(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

pub fn cookie_from(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .find(|(name, _)| name == "set-cookie")
        .and_then(|(_, value)| value.split(';').next())
        .unwrap_or_default()
        .to_string()
}

pub fn user(name: &str, password: &str, role: &str) -> Value {
    json!({"username": name, "passwordHash": hash_password(password).unwrap(), "role": role})
}

pub fn merge(base: &mut Value, extra: Value) {
    match (base, extra) {
        (Value::Object(base), Value::Object(extra)) => {
            for (key, value) in extra {
                match base.get_mut(&key) {
                    Some(slot) => merge(slot, value),
                    None => {
                        base.insert(key, value);
                    }
                }
            }
        }
        (slot, value) => *slot = value,
    }
}

pub fn start(name: &str, users: Value, extra: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-user-hardening-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let mut value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "host": "127.0.0.1",
        "port": 8787,
        "db": dir.join("hans.db"),
        "users": users,
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 20000,
                    "commandTimeoutMs": 10000, "maxOutputBytes": 65536,
                    "codeTimeoutMs": 5000, "codeMaxOutputBytes": 65536, "codeMaxHeapBytes": 33554432},
        "provider": {"type": "fake"},
        "agent": {"maxSteps": 4, "historyMessages": 20},
        "limits": {"loginPerMinute": 1000},
        "sso": {}
    });
    merge(&mut value, extra);
    // The legacy `provider` block is mutually exclusive with the
    // `providers`/`models` shapes used by the allowlist tests.
    if value.get("providers").is_some() || value.get("models").is_some() {
        if let Some(object) = value.as_object_mut() {
            object.remove("provider");
        }
    }
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut config: Config = validate_config(&value, "test").unwrap();
    config.config_path = Some(path);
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

pub fn admin(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let (status, body, _) = request(
        port,
        method,
        path,
        Some(&basic("alice", "alice-password")),
        body,
    );
    (status, body)
}

pub fn db(dir: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(dir.join("hans.db")).unwrap();
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    conn
}
