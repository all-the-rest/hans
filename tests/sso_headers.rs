//! HTTP-level tests for configurable SSO proxy header names (issue #33).
//! A trusted proxy may use any configured name, but exactly one name may
//! appear exactly once; ambiguity is rejected before any credential fallback.

use base64::engine::general_purpose::STANDARD;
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

fn config(dir: &Path, sso: Value) -> Config {
    let value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [
            {"username": "alice", "passwordHash": hash_password("alice-password").unwrap(), "role": "admin"}
        ],
        "sandbox": {
            "runtime": "local",
            "dataDir": dir.join("sandboxes"),
            "uidBase": 20000
        },
        "provider": {"type": "fake"},
        "sso": sso
    });
    validate_config(&value, "test").unwrap()
}

fn start(name: &str, sso: Value) -> TestServer {
    let dir = std::env::temp_dir().join(format!(
        "hans-sso-headers-{name}-{}-{}",
        std::process::id(),
        hans::db::now_ms()
    ));
    let app = App::create(config(&dir, sso), &mut |_| {}).unwrap();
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

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

fn basic(user: &str, password: &str) -> (String, String) {
    header(
        "Authorization",
        &format!("Basic {}", STANDARD.encode(format!("{user}:{password}"))),
    )
}

fn request(port: u16, headers: &[(String, String)]) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut raw = "GET /api/me HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n".to_string();
    for (name, value) in headers {
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).unwrap();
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

fn assert_sso_success(port: u16, headers: &[(String, String)]) {
    let (status, body) = request(port, headers);
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["username"], "alice");
    assert_eq!(parsed["auth"], "sso");
}

fn two_names() -> Value {
    json!({
        "mode": "header",
        "headers": ["X-Forwarded-User", "Remote-User"],
        "trustedProxies": ["127.0.0.1/32"]
    })
}

#[test]
fn first_configured_header_name_authenticates() {
    let server = start("first", two_names());
    assert_sso_success(server.port, &[header("X-Forwarded-User", "alice")]);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn second_configured_header_name_authenticates_regardless_of_order() {
    let mut sso = two_names();
    sso["headers"] = json!(["Remote-User", "X-Forwarded-User"]);
    let server = start("second", sso);
    assert_sso_success(server.port, &[header("remote-user", "alice")]);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn two_configured_headers_are_rejected_even_with_valid_basic_auth() {
    let mut sso = two_names();
    sso["allowBasicAuth"] = json!(true);
    let server = start("ambiguous", sso);
    let (status, body) = request(
        server.port,
        &[
            header("X-Forwarded-User", "mallory"),
            header("Remote-User", "alice"),
            basic("alice", "alice-password"),
        ],
    );
    assert_eq!(
        status, 401,
        "ambiguous headers must not fall back to Basic: {body}"
    );
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn header_not_in_the_configured_list_is_not_trusted() {
    let server = start("unknown", two_names());
    let (status, _) = request(server.port, &[header("X-Other-User", "alice")]);
    assert_eq!(status, 401);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn configured_header_from_an_untrusted_peer_is_rejected() {
    let mut sso = two_names();
    sso["trustedProxies"] = json!(["10.0.0.0/8"]);
    let server = start("untrusted", sso);
    let (status, _) = request(server.port, &[header("Remote-User", "alice")]);
    assert_eq!(status, 401);
    let _ = std::fs::remove_dir_all(&server.dir);
}

#[test]
fn legacy_single_header_still_authenticates() {
    let server = start(
        "legacy",
        json!({
            "mode": "header",
            "header": "X-Forwarded-User",
            "trustedProxies": ["127.0.0.1/32"]
        }),
    );
    assert_sso_success(server.port, &[header("x-forwarded-user", "alice")]);
    let _ = std::fs::remove_dir_all(&server.dir);
}
